#!/usr/bin/env python3
"""Detection-only triage for TeamViewer CVE-2026-125690.

`CVE-2026-125690` is a critical vulnerability chain in TeamViewer
clients (`CVSS 3.1 10.0`, `AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H`),
reported through TeamViewer's bug bounty programme on `4 Dec 2026`
and disclosed in security bulletin `TV-2026-1017` on `7 Dec 2026`.
Successful exploitation could let an unauthenticated attacker run
code on an affected device over a network, with no user interaction.
TeamViewer says there is no indication it has been exploited and
was not publicly known before the bulletin. Technical details are
being withheld for now, so there is no exploit signature, no public
proof of concept and no IOC list to hunt.

This tool grades a TeamViewer client version against the fixed
versions in `TV-2026-1017`, reads the version out of a local
install, and (optionally) does a bare TCP connect to a host's
TeamViewer port to show the service is listening. It sends no
payloads, no handshake bytes and no exploit traffic of any kind:
the remote check is a bare connect that proves reachability only,
and it can never grade a version, because the TeamViewer protocol
does not disclose one to an unauthenticated peer.

Exit codes: `0` patched / not affected / not exposed,
`1` vulnerable or a listening service found, `2` unknown,
`3` usage error. A listening service exits `1` because the
client is exposed until its version is confirmed on the box,
even though the remote verdict itself is `UNKNOWN`.
"""

import argparse
import json
import os
import plistlib
import re
import shutil
import socket
import subprocess
import sys
from pathlib import Path

VERSION = "1.0.0"
CVE = "CVE-2026-125690"
CVSS = "10.0"
BULLETIN = "TV-2026-1017"

# Desktop fixed floors, from TV-2026-1017. (major, minor) -> fixed tuple.
DESKTOP_FIXED = {
    (15, 84): (15, 84, 7),
    (15, 64): (15, 64, 12),
    (14, 7): (14, 7, 48883),
}
# v13.2 has a different fixed build per platform.
V132_FIXED = {
    "windows": (13, 2, 36233),
    "linux": (13, 2, 154025),
    "macos": (13, 2, 154024),
}
# Mobile fixed floors, from TV-2026-1017. Product key -> fixed tuple.
MOBILE_FIXED = {
    "quicksupport-android": (15, 84, 325),
    "quicksupport-ios": (15, 84, 419),
    "host-android": (15, 84, 326),
    "assist-ar-android": (15, 84, 322),
    "assist-ar-ios": (15, 84, 425),
    "assist-ar-smartglasses": (15, 84, 317),
    "sdk-android": (15, 84, 316),
}
NOT_AFFECTED_PRODUCTS = {"dex", "frontline", "engage"}
DESKTOP_PRODUCTS = {"full", "host", "quicksupport", "portable", "arm"}

PRODUCT_ALIASES = {
    "full-client": "full",
    "fullclient": "full",
    "client": "full",
    "teamviewer": "full",
    "quick-support": "quicksupport",
    "qs": "quicksupport",
    "windows-arm": "arm",
    "arm-client": "arm",
    "qs-android": "quicksupport-android",
    "quicksupport-android": "quicksupport-android",
    "qs-ios": "quicksupport-ios",
    "quicksupport-ios": "quicksupport-ios",
    "host-android": "host-android",
    "assist-ar": "assist-ar-android",
    "assist-ar-android": "assist-ar-android",
    "assist-ar-ios": "assist-ar-ios",
    "assist-ar-smartglasses": "assist-ar-smartglasses",
    "smartglasses": "assist-ar-smartglasses",
    "sdk": "sdk-android",
    "teamviewersdk": "sdk-android",
    "android-sdk": "sdk-android",
    "teamviewer-dex": "dex",
    "teamviewer-frontline": "frontline",
    "teamviewer-engage": "engage",
}

TEAMVIEWER_PORT = 5938

VERSION_RE = re.compile(r"(\d+(?:\.\d+){1,3})")


def parse_version(text):
    """Return the version tuple from a string, or None.

    Accepts `15.84.7`, `v15.84.7`, `TeamViewer 15.84.7` and
    `15.84.325 (build 12345)`. A bare `15` or `15.84` returns None:
    the patch level is what decides the verdict, and a bare
    version cannot be graded.
    """
    if not text:
        return None
    match = VERSION_RE.search(str(text))
    if not match:
        return None
    parts = tuple(int(p) for p in match.group(1).split("."))
    if len(parts) < 3:
        return None
    return parts


def _pad(a, b):
    n = max(len(a), len(b))
    return a + (0,) * (n - len(a)), b + (0,) * (n - len(b))


def version_tuple_str(parts):
    return ".".join(str(p) for p in parts)


def normalise_product(product):
    if not product:
        return "full"
    key = str(product).strip().lower().replace(" ", "-").replace("_", "-")
    return PRODUCT_ALIASES.get(key, key)


def normalise_platform(platform):
    if not platform:
        return None
    key = str(platform).strip().lower()
    if key in ("win", "win32", "win64"):
        return "windows"
    if key in ("osx", "mac", "darwin"):
        return "macos"
    if key in ("windows", "linux", "macos", "android", "ios"):
        return key
    return None


def grade(version_text, product="full", platform=None):
    """Grade one TeamViewer version.

    Returns `(verdict, detail)` where verdict is one of
    `PATCHED`, `VULNERABLE`, `UNKNOWN` or `NOT_AFFECTED`.
    """
    product = normalise_product(product)
    platform = normalise_platform(platform)

    if product in NOT_AFFECTED_PRODUCTS:
        return (
            "NOT_AFFECTED",
            "TeamViewer %s is not affected by %s per %s."
            % (product, CVE, BULLETIN),
        )

    parts = parse_version(version_text)
    if parts is None:
        return (
            "UNKNOWN",
            "Version %r has no patch level to grade; TeamViewer "
            "versions carry three parts (for example 15.84.7 or "
            "15.84.325)."
            % (version_text,),
        )

    if product in MOBILE_FIXED:
        return _grade_mobile(parts, product)

    if product not in DESKTOP_PRODUCTS:
        return (
            "UNKNOWN",
            "Product %r is not in the %s fixed-version table; pass "
            "one of full, host, quicksupport, portable, arm, a "
            "mobile product, or dex / frontline / engage."
            % (product, BULLETIN),
        )

    return _grade_desktop(parts, platform)


def _grade_mobile(parts, product):
    floor = MOBILE_FIXED[product]
    line = parts[:2]
    if line < (15, 84):
        return (
            "VULNERABLE",
            "%s %s is below the 15.84 mobile line; the fix is %s "
            "or later for %s."
            % (
                product,
                version_tuple_str(parts),
                version_tuple_str(floor),
                product,
            ),
        )
    if line == (15, 84):
        # Mobile builds are three-part, like the desktop ones;
        # only the build number is larger (15.84.325, not 15.84.7).
        # A desktop-style 15.84.7 passed for a mobile product is
        # simply an early 15.84 mobile build, below the fix.
        a, b = _pad(parts, floor)
        if a >= b:
            return (
                "PATCHED",
                "%s %s is at or above the fixed build %s."
                % (product, version_tuple_str(parts), version_tuple_str(floor)),
            )
        return (
            "VULNERABLE",
            "%s %s is below the fixed build %s; update the app "
            "from the store (or rebuild against SDK %s for apps "
            "bundling it)."
            % (
                product,
                version_tuple_str(parts),
                version_tuple_str(floor),
                version_tuple_str(MOBILE_FIXED["sdk-android"]),
            ),
        )
    # Newer than the 15.84 line: the fix is in the line already.
    return (
        "PATCHED",
        "%s %s is newer than the 15.84 line fixed in %s."
        % (product, version_tuple_str(parts), version_tuple_str(floor)),
    )


def _grade_desktop(parts, platform):
    line = parts[:2]
    if line == (15, 64) and platform in ("linux", "macos"):
        return (
            "UNKNOWN",
            "The 15.64 line is the Windows 7 & 8 line per %s; "
            "there is no published 15.64 fixed build for %s, so "
            "%s cannot be graded."
            % (BULLETIN, platform, version_tuple_str(parts)),
        )
    if line == (13, 2):
        if platform is None:
            return (
                "UNKNOWN",
                "v13.2 has a different fixed build per platform "
                "(Windows 13.2.36233, Linux 13.2.154025, macOS "
                "13.2.154024); pass --platform to grade %s."
                % version_tuple_str(parts),
            )
        floor = V132_FIXED[platform]
        # The build numbers are not one numbering scheme: Windows
        # builds are five digits (36233), Linux and macOS six
        # (154025 / 154024). A Linux build number on Windows, or
        # the reverse, means the platform flag is wrong, and a
        # numeric comparison across schemes would lie.
        if (parts[2] >= 100000) != (floor[2] >= 100000):
            return (
                "UNKNOWN",
                "%s on %s carries a build number from another "
                "platform's numbering (%s is the %s fixed build); "
                "check --platform and re-grade."
                % (
                    version_tuple_str(parts),
                    platform,
                    version_tuple_str(floor),
                    platform,
                ),
            )
        a, b = _pad(parts, floor)
        if a >= b:
            return (
                "PATCHED",
                "v13.2 %s on %s is at or above the fixed build %s."
                % (
                    version_tuple_str(parts),
                    platform,
                    version_tuple_str(floor),
                ),
            )
        return (
            "VULNERABLE",
            "v13.2 %s on %s is below the fixed build %s; update "
            "to the fixed build or to 15.84.7."
            % (
                version_tuple_str(parts),
                platform,
                version_tuple_str(floor),
            ),
        )
    if line in DESKTOP_FIXED:
        floor = DESKTOP_FIXED[line]
        a, b = _pad(parts, floor)
        if a >= b:
            return (
                "PATCHED",
                "%s is at or above the fixed version %s for its line."
                % (version_tuple_str(parts), version_tuple_str(floor)),
            )
        return (
            "VULNERABLE",
            "%s is below the fixed version %s for its line; update now."
            % (version_tuple_str(parts), version_tuple_str(floor)),
        )
    if _pad(parts, (15, 84, 7))[0] >= _pad(parts, (15, 84, 7))[1]:
        return (
            "PATCHED",
            "%s is newer than the 15.84.7 fix."
            % version_tuple_str(parts),
        )
    return (
        "VULNERABLE",
        "%s is below 15.84.7 and has no fixed build on its own "
        "line; update to 15.84.7 (or the latest version)."
        % version_tuple_str(parts),
    )


# ---------------------------------------------------------------- local

def _run_capture(argv):
    try:
        proc = subprocess.run(
            argv, capture_output=True, text=True, timeout=15
        )
    except (OSError, subprocess.SubprocessError):
        return None
    out = (proc.stdout or "") + "\n" + (proc.stderr or "")
    return out.strip() or None


def _read_plist_version(app_path):
    plist = Path(app_path) / "Contents" / "Info.plist"
    if not plist.is_file():
        return None
    try:
        with plist.open("rb") as fh:
            data = plistlib.load(fh)
    except (OSError, ValueError, plistlib.InvalidFileException):
        return None
    version = data.get("CFBundleShortVersionString") or data.get(
        "CFBundleVersion"
    )
    return str(version) if version else None


def detect_local():
    """Find TeamViewer installs on this machine.

    Returns a list of dicts with `source`, `product` and `version`.
    An empty list means no install was found, not that the machine
    is clean: TeamViewer Portable leaves no registry entry and a
    mobile install cannot be read from a desktop.
    """
    found = []

    # Windows registry: HKLM\SOFTWARE\TeamViewer\Version.
    try:
        import winreg
    except ImportError:
        winreg = None
    if winreg is not None:
        for root, sub in (
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\TeamViewer"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\TeamViewer"),
        ):
            try:
                with winreg.OpenKey(root, sub) as key:
                    version, _ = winreg.QueryValueEx(key, "Version")
            except OSError:
                continue
            if version:
                found.append(
                    {
                        "source": "registry %s" % sub,
                        "product": None,
                        "version": str(version),
                    }
                )

    # Linux / macOS: the teamviewer binary reports its own version.
    exe = shutil.which("teamviewer")
    if exe:
        out = _run_capture([exe, "--version"])
        if out:
            version = parse_version(out)
            if version is not None:
                found.append(
                    {
                        "source": "teamviewer --version",
                        "product": None,
                        "version": version_tuple_str(version),
                    }
                )

    # Debian / Ubuntu package database.
    if shutil.which("dpkg-query"):
        out = _run_capture(
            ["dpkg-query", "-W", "-f=${Version}", "teamviewer"]
        )
        if out:
            version = parse_version(out)
            if version is not None:
                found.append(
                    {
                        "source": "dpkg teamviewer",
                        "product": None,
                        "version": version_tuple_str(version),
                    }
                )

    # RHEL / Fedora package database.
    if shutil.which("rpm"):
        out = _run_capture(
            ["rpm", "-q", "--queryformat", "%{VERSION}", "teamviewer"]
        )
        if out and "is not installed" not in out:
            version = parse_version(out)
            if version is not None:
                found.append(
                    {
                        "source": "rpm teamviewer",
                        "product": None,
                        "version": version_tuple_str(version),
                    }
                )

    # macOS app bundles.
    for app, product in (
        ("/Applications/TeamViewer.app", "full"),
        ("/Applications/TeamViewerHost.app", "host"),
        ("/Applications/TeamViewerQuickSupport.app", "quicksupport"),
    ):
        version = _read_plist_version(app)
        if version:
            found.append(
                {"source": app, "product": product, "version": version}
            )

    # Deduplicate identical (product, version) pairs.
    seen = set()
    unique = []
    for item in found:
        key = (item.get("product"), item["version"])
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique


# ---------------------------------------------------------------- remote

def probe_host(host, port=TEAMVIEWER_PORT, timeout=5):
    """Bare TCP connect to a TeamViewer port. No bytes are sent.

    Returns `(state, detail)` where state is `LISTENING`,
    `CLOSED`, `TIMEOUT` or `ERROR`. Listening proves the client
    is reachable; it says nothing about the version.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
    except ConnectionRefusedError:
        return "CLOSED", "Nothing is listening on %s:%d." % (host, port)
    except socket.timeout:
        return "TIMEOUT", "No answer from %s:%d within %ds." % (
            host,
            port,
            timeout,
        )
    except (socket.gaierror, OSError) as exc:
        return "ERROR", "Could not reach %s:%d: %s." % (host, port, exc)
    finally:
        sock.close()
    return (
        "LISTENING",
        "Something is listening on %s:%d. That proves the "
        "TeamViewer service is reachable; it does not prove the "
        "version, which this tool cannot read remotely."
        % (host, port),
    )


# ---------------------------------------------------------------- inventory

def grade_row(row):
    """Grade one inventory row dict with version/product/platform."""
    version = row.get("version")
    product = row.get("product", "full")
    platform = row.get("platform")
    verdict, detail = grade(version, product, platform)
    out = {
        "name": row.get("name") or row.get("host") or version,
        "version": version,
        "product": normalise_product(product),
        "platform": normalise_platform(platform),
        "verdict": verdict,
        "detail": detail,
    }
    return out


def load_inventory(path):
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if isinstance(data, dict):
        data = data.get("hosts") or data.get("inventory") or []
    if not isinstance(data, list):
        raise ValueError("inventory JSON must be a list of rows")
    return data


def load_version_file(path):
    rows = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            cells = [c.strip() for c in line.split(",")]
            row = {"version": cells[0]}
            if len(cells) > 1 and cells[1]:
                row["product"] = cells[1]
            if len(cells) > 2 and cells[2]:
                row["platform"] = cells[2]
            rows.append(row)
    return rows


# ---------------------------------------------------------------- output

FIXED_TABLE = """Fixed versions per {bulletin} ({cve}, CVSS {cvss}):

  Desktop (Full Client, Host, QuickSupport, Portable, Windows ARM)
    Windows, Linux, macOS ............ 15.84.7
  Mobile
    QuickSupport Android ............. 15.84.325
    QuickSupport iOS ................. 15.84.419
    Host Android ..................... 15.84.326
    Assist AR (Pilot) Android ........ 15.84.322
    Assist AR (Pilot) iOS ............ 15.84.425
    Assist AR Smartglasses Android ... 15.84.317
    Android TeamViewerSDK ............ 15.84.316
  Legacy
    v15.64 (Windows 7 & 8) ........... 15.64.12
    v14.7 (Windows, Linux, macOS) .... 14.7.48883
    v13.2 Windows .................... 13.2.36233
    v13.2 Linux ...................... 13.2.154025
    v13.2 macOS ...................... 13.2.154024

Not affected: TeamViewer DEX, TeamViewer Frontline, TeamViewer Engage.
""".format(
    bulletin=BULLETIN, cve=CVE, cvss=CVSS
)


def print_result(result, as_json=False):
    if as_json:
        print(json.dumps(result, indent=2))
        return
    verdict = result["verdict"]
    print("[%s] %s" % (verdict, result.get("name") or result.get("version", "")))
    print("  %s" % result["detail"])
    if result.get("version"):
        print("  version: %s  product: %s" % (result["version"], result["product"]))
    if result.get("platform"):
        print("  platform: %s" % result["platform"])
    if result.get("state"):
        print("  state: %s" % result["state"])


def exit_for(results):
    verdicts = [r["verdict"] for r in results]
    if "VULNERABLE" in verdicts:
        return 1
    # A listening TeamViewer service is exposed until its version
    # is confirmed on the box; that is worth flagging even though
    # the version itself is UNKNOWN.
    if any(r.get("state") == "LISTENING" for r in results):
        return 1
    if "UNKNOWN" in verdicts:
        return 2
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Detection-only triage for TeamViewer %s (%s, "
        "CVSS %s). Grades a TeamViewer client version against the "
        "fixed versions in bulletin %s. Sends no payloads."
        % (CVE, BULLETIN, CVSS, BULLETIN)
    )
    parser.add_argument("--version", help="TeamViewer version to grade, e.g. 15.84.7")
    parser.add_argument(
        "--product",
        default="full",
        help="Product: full, host, quicksupport, portable, arm, "
        "quicksupport-android, quicksupport-ios, host-android, "
        "assist-ar-android, assist-ar-ios, assist-ar-smartglasses, "
        "sdk-android, dex, frontline, engage (default: full)",
    )
    parser.add_argument(
        "--platform",
        help="Platform: windows, linux, macos, android, ios "
        "(only v13.2 desktop needs it)",
    )
    parser.add_argument("--version-file", help="File with one version per line")
    parser.add_argument(
        "--inventory-json", help="JSON file with a list of version rows"
    )
    parser.add_argument(
        "--local", action="store_true", help="Grade the TeamViewer install on this machine"
    )
    parser.add_argument("--host", help="Host to probe for a listening TeamViewer service")
    parser.add_argument(
        "--port",
        type=int,
        default=TEAMVIEWER_PORT,
        help="TeamViewer port for --host (default: 5938)",
    )
    parser.add_argument("--list", action="store_true", help="Print the fixed-version table")
    parser.add_argument("--json", action="store_true", help="Machine-readable output")
    args = parser.parse_args(argv)

    if args.list:
        print(FIXED_TABLE)
        return 0

    results = []

    if args.version:
        verdict, detail = grade(args.version, args.product, args.platform)
        results.append(
            {
                "name": args.version,
                "version": args.version,
                "product": normalise_product(args.product),
                "platform": normalise_platform(args.platform),
                "verdict": verdict,
                "detail": detail,
            }
        )

    if args.version_file:
        for row in load_version_file(args.version_file):
            results.append(grade_row(row))

    if args.inventory_json:
        for row in load_inventory(args.inventory_json):
            results.append(grade_row(row))

    if args.local:
        found = detect_local()
        if not found:
            results.append(
                {
                    "name": "local",
                    "version": None,
                    "product": normalise_product(args.product),
                    "platform": None,
                    "verdict": "UNKNOWN",
                    "detail": "No TeamViewer install found on this "
                    "machine (registry, teamviewer --version, dpkg, "
                    "rpm and the macOS app bundles all came back "
                    "empty). That is not a clean bill of health: "
                    "TeamViewer Portable leaves no install record, "
                    "and a mobile install cannot be read from here.",
                }
            )
        for item in found:
            product = item.get("product") or args.product
            verdict, detail = grade(item["version"], product, args.platform)
            results.append(
                {
                    "name": "local (%s)" % item["source"],
                    "version": item["version"],
                    "product": normalise_product(product),
                    "platform": normalise_platform(args.platform),
                    "verdict": verdict,
                    "detail": detail,
                }
            )

    if args.host:
        state, detail = probe_host(args.host, args.port)
        if state == "CLOSED":
            verdict = "NOT_EXPOSED"
        else:
            # LISTENING proves exposure, not a version; TIMEOUT and
            # ERROR prove nothing at all.
            verdict = "UNKNOWN"
        results.append(
            {
                "name": "%s:%d" % (args.host, args.port),
                "version": None,
                "product": normalise_product(args.product),
                "platform": None,
                "verdict": verdict,
                "state": state,
                "detail": "%s %s" % (state, detail),
            }
        )

    if not results:
        parser.print_usage(sys.stderr)
        print(
            "error: give --version, --version-file, --inventory-json, "
            "--local, --host or --list",
            file=sys.stderr,
        )
        return 3

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for result in results:
            print_result(result)
            print()

    return exit_for(results)


if __name__ == "__main__":
    sys.exit(main())

# `teamviewer-scanner`

Detection-only triage for `TeamViewer` `CVE-2026-125690` (`CVSS 10.0`, bulletin `TV-2026-1017`).

## `the flaw`

A vulnerability chain in `TeamViewer` clients, reported through the bug bounty programme on `4 Dec 2026` and disclosed on `7 Dec 2026`. An unauthenticated attacker could run code on an affected device over a network, with no user interaction and no privileges needed. `TeamViewer` says there is no indication it has been exploited and it was not publicly known before the bulletin. Technical details are being withheld for now, so there is no public proof of concept, no exploit signature and no IOC list to hunt.

Affected: `TeamViewer Remote`, `TeamViewer Tensor` and `TeamViewer ONE` clients. Not affected: `TeamViewer DEX`, `TeamViewer Frontline`, `TeamViewer Engage`.

## `what this does`

- grades a `TeamViewer` client version against the fixed versions in `TV-2026-1017`
- reads the version out of a local install (`--local`)
- grades a whole fleet from a JSON inventory (`--inventory-json`)
- probes a host for a listening `TeamViewer` service with a bare TCP connect (`--host`)

It sends no payloads, no handshake bytes and no exploit traffic. The remote check is a bare connect that proves reachability only: the `TeamViewer` protocol does not disclose a version to an unauthenticated peer, so a remote verdict is always `UNKNOWN` and the version has to be confirmed on the box.

## `fixed versions`

| product | fixed in |
| --- | --- |
| `Full Client`, `Host`, `QuickSupport`, `Portable`, `Windows ARM` (Windows, Linux, macOS) | `15.84.7` |
| `QuickSupport` Android | `15.84.325` |
| `QuickSupport` iOS | `15.84.419` |
| `Host` Android | `15.84.326` |
| `Assist AR (Pilot)` Android | `15.84.322` |
| `Assist AR (Pilot)` iOS | `15.84.425` |
| `Assist AR Smartglasses` Android | `15.84.317` |
| `Android TeamViewerSDK` | `15.84.316` |
| `v15.64` (Windows 7 & 8) | `15.64.12` |
| `v14.7` (Windows, Linux, macOS) | `14.7.48883` |
| `v13.2` Windows | `13.2.36233` |
| `v13.2` Linux | `13.2.154025` |
| `v13.2` macOS | `13.2.154024` |

## `traps this catches`

- `the Dec 3 update trap` — `15.84.0` shipped on `3 Dec`. If you updated that day, check again: only `15.84.7` closes the chain. `15.84.6` is still vulnerable.
- `the one-patch-behind trap` — `15.84.6`, `15.64.11` and `14.7.48882` are all still vulnerable.
- `the legacy-line trap` — `15.30`, `14.6`, `13.1` and older have no fixed build on their own line. The only move is up to `15.84.7`.
- `the v13.2 build trap` — `v13.2` has a different fixed build per platform. The Windows build (`13.2.36233`) is not the Linux fix (`13.2.154025`) and the build numbers are different schemes, so a crossed pair grades `UNKNOWN`, not `PATCHED`. Pass `--platform`.
- `the mobile build trap` — mobile builds are three-part like the desktop ones, only the build number is larger (`15.84.325`, not `15.84.7`). A desktop-style `15.84.7` passed for a mobile product is an early `15.84` mobile build, below the fix.
- `the server-side mitigation trap` — `TeamViewer` now only lets unpatched devices accept connections from partners that have connected before. That slows an attacker down; it does not fix the flaw. Update anyway.
- `the bare-version trap` — `15.84` with no patch level grades `UNKNOWN`. The patch level is the whole verdict.
- `the Portable trap` — `TeamViewer Portable` leaves no install record, so `--local` cannot see it. Grade it by hand with `--version`.

## `usage`

```bash
# grade one version
python3 teamviewer_scanner.py --version 15.84.6

# grade a legacy build (platform matters for v13.2)
python3 teamviewer_scanner.py --version 13.2.36233 --platform windows

# grade a mobile build
python3 teamviewer_scanner.py --version 15.84.325 --product quicksupport-android

# grade the install on this machine
python3 teamviewer_scanner.py --local

# grade a fleet inventory
python3 teamviewer_scanner.py --inventory-json fleet.example.json

# check whether a host has TeamViewer listening (bare connect, no bytes)
python3 teamviewer_scanner.py --host 10.0.0.12

# print the fixed-version table
python3 teamviewer_scanner.py --list

# machine-readable output
python3 teamviewer_scanner.py --version 15.84.7 --json
```

`--local` reads the version from the Windows registry, `teamviewer --version`, the `dpkg` / `rpm` database, or a macOS app bundle's `Info.plist`. `--version-file` takes one version per line, optionally as `version,product,platform`. `--inventory-json` takes a list of `{"name", "version", "product", "platform"}` rows; see `fleet.example.json`.

## `exit codes`

- `0` — patched, not affected, or nothing listening
- `1` — vulnerable, or a listening service found (exposed until the version is confirmed on the box)
- `2` — unknown (bare version, missing platform, no install found, unreachable host)
- `3` — usage error

## `verdicts`

- `PATCHED` — at or above the fixed version for its line
- `VULNERABLE` — below the fixed version, or on a line with no fix (upgrade to `15.84.7`)
- `NOT_AFFECTED` — `DEX`, `Frontline` or `Engage`
- `NOT_EXPOSED` — nothing listening on the probed port
- `UNKNOWN` — cannot be graded from what was given; the detail says why

## `sources`

- TeamViewer security bulletin `TV-2026-1017` (`7 Dec 2026`) — the fixed-version table, the `10.0` score, the no-exploitation statement and the server-side mitigation. Primary source for everything graded here.
- `CVE-2026-125690` record, published `7 Dec 2026 09:57 UTC` — agrees on the `10.0` score; vector `AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H`.
- No `nuclei` template for `CVE-2026-125690` exists as of `8 Dec 2026` (canonical path returns `404`), and no dedicated public version-grading scanner was found. Post-exploit detection rules exist (for example a `TeamViewer` process spawning a shell), but those fire after exploitation; this tool grades before it.

## `caveats`

- The bulletin withholds technical details, so no log hunt is possible yet. If `TeamViewer` publishes IOCs in a bulletin update, this tool should grow a `--log` mode.
- A version newer than the `15.84` line (for example `15.85.0` or `16.0.0`) grades `PATCHED` on the assumption the fix carries forward. If a later line reintroduces the flaw, the table needs updating.
- `--host` proves a service is listening, nothing more. A listening `15.84.7` client is patched and still shows up as `LISTENING`.
- `TeamViewer` `DEX`, `Frontline` and `Engage` grade `NOT_AFFECTED` on the product name alone; the tool does not verify the product is really what the operator claims.

## `tests`

```bash
python3 -m unittest discover -s tests
```

`45` tests: every fixed-version row, every trap above, the inventory loaders, the mock-server probe, a fake `teamviewer` binary for `--local`, and the CLI exit codes.

## `Thanks to`

- `TeamViewer` for the bulletin and the full fixed-version table, including the per-platform `v13.2` builds.
- The bug bounty researcher who reported the chain privately on `4 Dec 2026`.

## `disclaimer`

Detection only. This tool reads versions and opens one bare TCP connection; it never sends a payload or exploit traffic. Use it on systems you own or are authorised to assess. Educational and defensive use only.

> Research by `Vineeth Kumar` (`foxcornlab`). Found a bug or want a feature, open an `issue`.

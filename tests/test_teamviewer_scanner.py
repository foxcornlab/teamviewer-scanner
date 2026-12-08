#!/usr/bin/env python3
"""Tests for teamviewer_scanner.py (CVE-2026-125690, TV-2026-1017)."""

import json
import os
import plistlib
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import teamviewer_scanner as tv


class TestParseVersion(unittest.TestCase):
    def test_plain(self):
        self.assertEqual(tv.parse_version("15.84.7"), (15, 84, 7))

    def test_four_part_mobile(self):
        self.assertEqual(tv.parse_version("15.84.325"), (15, 84, 325))

    def test_prefixed(self):
        self.assertEqual(tv.parse_version("TeamViewer 15.84.7"), (15, 84, 7))
        self.assertEqual(tv.parse_version("v15.84.7"), (15, 84, 7))

    def test_trailing_junk(self):
        self.assertEqual(
            tv.parse_version("15.84.7 (build 12345)"), (15, 84, 7)
        )

    def test_bare_is_none(self):
        self.assertIsNone(tv.parse_version("15.84"))
        self.assertIsNone(tv.parse_version("15"))
        self.assertIsNone(tv.parse_version(""))
        self.assertIsNone(tv.parse_version("no version here"))


class TestDesktopGrading(unittest.TestCase):
    def test_current_line_fixed(self):
        self.assertEqual(tv.grade("15.84.7")[0], "PATCHED")

    def test_current_line_one_patch_behind(self):
        verdict, _ = tv.grade("15.84.6")
        self.assertEqual(verdict, "VULNERABLE")

    def test_current_line_dec3_trap(self):
        # 15.84.0 shipped 3 Dec; only 15.84.7 closes the chain.
        self.assertEqual(tv.grade("15.84.0")[0], "VULNERABLE")

    def test_current_line_newer_patch(self):
        self.assertEqual(tv.grade("15.84.8")[0], "PATCHED")

    def test_newer_line(self):
        self.assertEqual(tv.grade("15.85.0")[0], "PATCHED")
        self.assertEqual(tv.grade("16.0.0")[0], "PATCHED")

    def test_older_line_no_fix(self):
        # 15.30 has no fixed build of its own; upgrade to 15.84.7.
        self.assertEqual(tv.grade("15.30.0")[0], "VULNERABLE")
        self.assertEqual(tv.grade("14.6.0")[0], "VULNERABLE")
        self.assertEqual(tv.grade("12.0.0")[0], "VULNERABLE")

    def test_win7_line(self):
        self.assertEqual(tv.grade("15.64.12")[0], "PATCHED")
        self.assertEqual(tv.grade("15.64.11")[0], "VULNERABLE")
        self.assertEqual(tv.grade("15.64.12", platform="windows")[0], "PATCHED")

    def test_win7_line_wrong_platform(self):
        # The 15.64 line is Windows 7 & 8 only per the bulletin.
        verdict, detail = tv.grade("15.64.12", platform="linux")
        self.assertEqual(verdict, "UNKNOWN")
        self.assertIn("15.64", detail)

    def test_v147_line(self):
        self.assertEqual(tv.grade("14.7.48883")[0], "PATCHED")
        self.assertEqual(tv.grade("14.7.48882")[0], "VULNERABLE")

    def test_v132_per_platform(self):
        self.assertEqual(
            tv.grade("13.2.36233", platform="windows")[0], "PATCHED"
        )
        self.assertEqual(
            tv.grade("13.2.36232", platform="windows")[0], "VULNERABLE"
        )
        self.assertEqual(
            tv.grade("13.2.154025", platform="linux")[0], "PATCHED"
        )
        self.assertEqual(
            tv.grade("13.2.154024", platform="macos")[0], "PATCHED"
        )
        self.assertEqual(
            tv.grade("13.2.154023", platform="linux")[0], "VULNERABLE"
        )
        # The Windows build is not the Linux fix and vice versa:
        # the build numbers are different schemes, so a crossed
        # pair grades UNKNOWN, not PATCHED.
        self.assertEqual(
            tv.grade("13.2.36233", platform="linux")[0], "UNKNOWN"
        )
        self.assertEqual(
            tv.grade("13.2.154025", platform="windows")[0], "UNKNOWN"
        )

    def test_v132_needs_platform(self):
        verdict, detail = tv.grade("13.2.36233")
        self.assertEqual(verdict, "UNKNOWN")
        self.assertIn("platform", detail)

    def test_bare_version_unknown(self):
        self.assertEqual(tv.grade("15.84")[0], "UNKNOWN")
        self.assertEqual(tv.grade("15")[0], "UNKNOWN")
        self.assertEqual(tv.grade("garbage")[0], "UNKNOWN")

    def test_all_desktop_products_share_floor(self):
        for product in ("full", "host", "quicksupport", "portable", "arm"):
            self.assertEqual(tv.grade("15.84.7", product)[0], "PATCHED")
            self.assertEqual(tv.grade("15.84.6", product)[0], "VULNERABLE")

    def test_product_aliases(self):
        self.assertEqual(tv.grade("15.84.7", "full-client")[0], "PATCHED")
        self.assertEqual(tv.grade("15.84.7", "quick-support")[0], "PATCHED")
        self.assertEqual(tv.grade("15.84.7", "windows-arm")[0], "PATCHED")


class TestMobileGrading(unittest.TestCase):
    def test_quicksupport_android(self):
        self.assertEqual(
            tv.grade("15.84.325", "quicksupport-android")[0], "PATCHED"
        )
        self.assertEqual(
            tv.grade("15.84.324", "quicksupport-android")[0], "VULNERABLE"
        )

    def test_quicksupport_ios(self):
        self.assertEqual(
            tv.grade("15.84.419", "quicksupport-ios")[0], "PATCHED"
        )
        self.assertEqual(
            tv.grade("15.84.418", "quicksupport-ios")[0], "VULNERABLE"
        )

    def test_host_android(self):
        self.assertEqual(tv.grade("15.84.326", "host-android")[0], "PATCHED")
        self.assertEqual(tv.grade("15.84.325", "host-android")[0], "VULNERABLE")

    def test_assist_ar(self):
        self.assertEqual(
            tv.grade("15.84.322", "assist-ar-android")[0], "PATCHED"
        )
        self.assertEqual(
            tv.grade("15.84.425", "assist-ar-ios")[0], "PATCHED"
        )
        self.assertEqual(
            tv.grade("15.84.317", "assist-ar-smartglasses")[0], "PATCHED"
        )

    def test_sdk(self):
        self.assertEqual(tv.grade("15.84.316", "sdk-android")[0], "PATCHED")
        self.assertEqual(tv.grade("15.84.315", "sdk-android")[0], "VULNERABLE")

    def test_mobile_desktop_style_version_is_vulnerable(self):
        # A 15.84.7-style version passed for a mobile product is an
        # early 15.84 mobile build, below the 15.84.325 fix.
        verdict, _ = tv.grade("15.84.7", "quicksupport-android")
        self.assertEqual(verdict, "VULNERABLE")

    def test_mobile_older_line_vulnerable(self):
        self.assertEqual(
            tv.grade("15.50.3", "quicksupport-android")[0], "VULNERABLE"
        )
        self.assertEqual(tv.grade("14.7.1", "host-android")[0], "VULNERABLE")

    def test_mobile_newer_line(self):
        self.assertEqual(
            tv.grade("15.85.400", "quicksupport-android")[0], "PATCHED"
        )


class TestNotAffected(unittest.TestCase):
    def test_dex_frontline_engage(self):
        for product in ("dex", "frontline", "engage"):
            verdict, _ = tv.grade("15.84.6", product)
            self.assertEqual(verdict, "NOT_AFFECTED")

    def test_unknown_product(self):
        verdict, _ = tv.grade("15.84.7", "mystery-product")
        self.assertEqual(verdict, "UNKNOWN")


class TestInventory(unittest.TestCase):
    def test_grade_row(self):
        row = tv.grade_row(
            {"name": "ws-01", "version": "15.84.6", "product": "host"}
        )
        self.assertEqual(row["verdict"], "VULNERABLE")
        self.assertEqual(row["name"], "ws-01")

    def test_load_version_file(self):
        with tempfile.NamedTemporaryFile(
            "w", suffix=".txt", delete=False
        ) as fh:
            fh.write("# comment\n15.84.7\n15.64.11,full,windows\n")
            path = fh.name
        try:
            rows = tv.load_version_file(path)
        finally:
            os.unlink(path)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0], {"version": "15.84.7"})
        self.assertEqual(
            rows[1],
            {"version": "15.64.11", "product": "full", "platform": "windows"},
        )

    def test_load_inventory(self):
        data = [
            {"name": "a", "version": "15.84.7"},
            {"name": "b", "version": "15.84.6", "product": "host"},
        ]
        with tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False
        ) as fh:
            json.dump(data, fh)
            path = fh.name
        try:
            rows = tv.load_inventory(path)
        finally:
            os.unlink(path)
        self.assertEqual(len(rows), 2)


class TestProbeHost(unittest.TestCase):
    def _free_port(self):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        return port

    def test_listening(self):
        port = self._free_port()
        server = socket.socket()
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", port))
        server.listen(1)

        def accept_one():
            conn, _ = server.accept()
            # The probe must send nothing; just hold the socket briefly.
            conn.close()

        thread = threading.Thread(target=accept_one, daemon=True)
        thread.start()
        try:
            state, _ = tv.probe_host("127.0.0.1", port, timeout=3)
        finally:
            server.close()
        self.assertEqual(state, "LISTENING")

    def test_closed(self):
        port = self._free_port()
        state, _ = tv.probe_host("127.0.0.1", port, timeout=3)
        self.assertEqual(state, "CLOSED")


class TestLocalDetection(unittest.TestCase):
    def test_fake_teamviewer_binary(self):
        # A fake `teamviewer` on PATH that prints a version.
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "teamviewer"
            fake.write_text(
                "#!/bin/sh\necho 'TeamViewer 15.84.6'\n", encoding="utf-8"
            )
            fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
            old_path = os.environ.get("PATH", "")
            os.environ["PATH"] = tmp + os.pathsep + old_path
            try:
                found = tv.detect_local()
            finally:
                os.environ["PATH"] = old_path
        versions = [f["version"] for f in found]
        self.assertIn("15.84.6", versions)

    def test_plist_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / "TeamViewer.app" / "Contents"
            app.mkdir(parents=True)
            with (app / "Info.plist").open("wb") as fh:
                plistlib.dump(
                    {"CFBundleShortVersionString": "15.84.7"}, fh
                )
            version = tv._read_plist_version(str(Path(tmp) / "TeamViewer.app"))
        self.assertEqual(version, "15.84.7")


class TestCli(unittest.TestCase):
    def run_cli(self, *args):
        proc = subprocess.run(
            [sys.executable, str(Path(tv.__file__)), *args],
            capture_output=True,
            text=True,
            timeout=30,
        )
        return proc

    def test_cli_patched(self):
        proc = self.run_cli("--version", "15.84.7")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("[PATCHED]", proc.stdout)

    def test_cli_vulnerable(self):
        proc = self.run_cli("--version", "15.84.6")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("[VULNERABLE]", proc.stdout)

    def test_cli_unknown(self):
        proc = self.run_cli("--version", "15.84")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("[UNKNOWN]", proc.stdout)

    def test_cli_list(self):
        proc = self.run_cli("--list")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("15.84.7", proc.stdout)
        self.assertIn("13.2.154025", proc.stdout)

    def test_cli_json(self):
        proc = self.run_cli("--version", "15.84.7", "--json")
        self.assertEqual(proc.returncode, 0)
        data = json.loads(proc.stdout)
        self.assertEqual(data[0]["verdict"], "PATCHED")

    def test_cli_host_closed(self):
        proc = self.run_cli("--host", "127.0.0.1", "--port", "59991")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("CLOSED", proc.stdout)
        self.assertIn("[NOT_EXPOSED]", proc.stdout)

    def test_cli_host_listening(self):
        # A listening service is exposed (exit 1) even though the
        # version itself cannot be graded remotely (UNKNOWN).
        server = socket.socket()
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        port = server.getsockname()[1]
        server.listen(1)

        def accept_one():
            conn, _ = server.accept()
            conn.close()

        thread = threading.Thread(target=accept_one, daemon=True)
        thread.start()
        try:
            proc = self.run_cli("--host", "127.0.0.1", "--port", str(port))
        finally:
            server.close()
        self.assertEqual(proc.returncode, 1)
        self.assertIn("LISTENING", proc.stdout)
        self.assertIn("[UNKNOWN]", proc.stdout)

    def test_cli_no_args(self):
        proc = self.run_cli()
        self.assertEqual(proc.returncode, 3)

    def test_cli_local_no_install(self):
        # This sandbox has no TeamViewer; the honest answer is UNKNOWN.
        proc = self.run_cli("--local")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("[UNKNOWN]", proc.stdout)


if __name__ == "__main__":
    unittest.main()

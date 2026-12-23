from __future__ import annotations

import glob
import io
import json
import os
import sys
import tarfile
import tempfile
import time
import unittest
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from core.analyzer import analyze_source, parse_line_fast
from core.loader import (
    CacheManager,
    DEFAULT_MAX_CACHE_BYTES,
    discover_source,
)
from core.search import load_rules, search_source


class TestCacheManager(unittest.TestCase):
    def test_default_cap_is_1gib(self) -> None:
        self.assertEqual(DEFAULT_MAX_CACHE_BYTES, 1024 ** 3)

    def test_lru_eviction_and_access_refresh(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cm = CacheManager(cache_dir=tmp, max_bytes=10 * 1024)
            # Create 3 entries of 4 KB each -> oldest must be evicted
            e1 = os.path.join(tmp, "k1")
            _write_bytes(e1, "a.bin", 4096)
            cm.register_entry("k1", "/src/1", e1)
            time.sleep(0.02)
            e2 = os.path.join(tmp, "k2")
            _write_bytes(e2, "b.bin", 4096)
            cm.register_entry("k2", "/src/2", e2)
            time.sleep(0.02)
            # Access k1 to make k2 oldest
            self.assertEqual(cm.get_entry_dir("k1"), os.path.abspath(e1))
            time.sleep(0.02)
            e3 = os.path.join(tmp, "k3")
            _write_bytes(e3, "c.bin", 4096)
            cm.register_entry("k3", "/src/3", e3)
            st = cm.get_stats()
            self.assertLessEqual(st["used_bytes"], 10 * 1024)
            self.assertTrue(os.path.isdir(e1))
            self.assertFalse(os.path.isdir(e2))
            self.assertTrue(os.path.isdir(e3))

    def test_orphan_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cm = CacheManager(cache_dir=tmp, max_bytes=1024 * 1024)
            orphan = os.path.join(tmp, "orphan_dir")
            os.makedirs(orphan, exist_ok=True)
            _write_bytes(orphan, "x.log", 2048)
            cm.get_stats()
            self.assertFalse(os.path.exists(orphan))

    def test_oversized_single_entry_protection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cm = CacheManager(cache_dir=tmp, max_bytes=1024)
            big = os.path.join(tmp, "big")
            _write_bytes(big, "big.bin", 4096)
            cm.register_entry("big", "/src/big", big)
            # Oversized current entry stays alive (must not crash or delete active dir)
            self.assertTrue(os.path.isdir(big))


def _write_bytes(d: str, name: str, size: int) -> None:
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, name), "wb") as fh:
        fh.write(b"A" * size)


class TestDiscoveryAndParsing(unittest.TestCase):
    def test_dynamic_discovery_parent_module_and_nul_and_data(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cm = CacheManager(cache_dir=os.path.join(tmp, "cache"))
            src = os.path.join(tmp, "202612181326")
            os.makedirs(os.path.join(src, "wrapper", "app_brain"))
            os.makedirs(os.path.join(src, "wrapper", "app_custom_xyz"))
            os.makedirs(os.path.join(src, "wrapper", "sr75_can"))
            os.makedirs(os.path.join(src, "wrapper", "Nelog"))
            os.makedirs(os.path.join(src, "wrapper", "app_forward_video"))

            with open(os.path.join(src, "wrapper", "app_brain", "run.log"), "wb") as fh:
                fh.write(b"2026-12-18 05:26:01.100\terror\tota/main.go:10\tPS version group mismatch\x00\n")
            with open(os.path.join(src, "wrapper", "app_custom_xyz", "c.log"), "w", encoding="utf-8") as fh:
                fh.write("2026-12-18 05:26:02.000\tinfo\tx:1\tok\n")
            with open(os.path.join(src, "wrapper", "sr75_can", "can3_0.data"), "w", encoding="utf-8") as fh:
                fh.write("1 2026-12-18 05:26:00.000 0x123 00 01\n")
            with open(os.path.join(src, "wrapper", "Nelog", "Event.data"), "wb") as fh:
                fh.write(b"NEFS\x00\x01\x02\x03")

            # Nested diagnostics tar.gz with path-traversal attempt
            diag_path = os.path.join(src, "wrapper", "app_forward_video", "frontdiagnostics_1.tar.gz")
            with tarfile.open(diag_path, "w:gz") as tf:
                summary = b"trigger_reason=ping-failed\nusb_device_reset_lines=12\nusb0_carrier_changes=8\n"
                ti = tarfile.TarInfo("frontdiagnostics_1/SUMMARY.txt")
                ti.size = len(summary)
                tf.addfile(ti, io.BytesIO(summary))
                evil = b"pwned"
                ti2 = tarfile.TarInfo("../evil.txt")
                ti2.size = len(evil)
                tf.addfile(ti2, io.BytesIO(evil))

            meta, mods = discover_source(src, cache_manager=cm)
            mod_names = {m.name for m in mods}
            self.assertIn("app_brain", mod_names)
            self.assertIn("app_custom_xyz", mod_names)
            self.assertIn("sr75_can", mod_names)
            self.assertIn("Nelog", mod_names)
            self.assertIn("app_forward_video", mod_names)
            self.assertFalse(os.path.exists(os.path.join(tmp, "evil.txt")))

            by_rel = {f.rel_path: f for m in mods for f in m.files}
            self.assertEqual(by_rel["sr75_can/can3_0.data"].kind, "canfd")
            self.assertEqual(by_rel["Nelog/Event.data"].kind, "binary")
            self.assertTrue(by_rel["app_brain/run.log"].has_nul)
            self.assertTrue(any("::" in k and k.endswith("SUMMARY.txt") for k in by_rel))

    def test_leaf_module_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cm = CacheManager(cache_dir=os.path.join(tmp, "cache"))
            leaf = os.path.join(tmp, "app_brain")
            os.makedirs(leaf)
            with open(os.path.join(leaf, "a.log"), "w", encoding="utf-8") as fh:
                fh.write("2026-12-18 05:26:01.000\tinfo\tm:1\thello\n")
            _meta, mods = discover_source(leaf, cache_manager=cm)
            self.assertEqual([m.name for m in mods], ["app_brain"])

    def test_parse_ros_numeric_prefix_and_utc_to_cst(self) -> None:
        lvl, st, msg, cst, pre = parse_line_fast("1766035561.123456[ERROR][1][sdf map] out of bounds")
        self.assertEqual(lvl, "ERROR")
        self.assertEqual(st, "sdf map")
        self.assertIn("out of bounds", msg)
        self.assertFalse(pre)
        self.assertTrue(cst.endswith(".123"))

        lvl2, _st2, _msg2, cst2, pre2 = parse_line_fast("2023-11-21 00:00:05.007\tinfo\tota:1\tboot")
        self.assertEqual(lvl2, "INFO")
        self.assertTrue(pre2)
        self.assertEqual(cst2, "2023-11-21 08:00:05.007")


class TestSearchAndAnalyzer(unittest.TestCase):
    def test_search_or_and_regex_exclude_noise_and_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cm = CacheManager(cache_dir=os.path.join(tmp, "cache"))
            src = os.path.join(tmp, "s")
            os.makedirs(os.path.join(src, "app_brain"))
            os.makedirs(os.path.join(src, "app_planner"))
            with open(os.path.join(src, "app_brain", "b.log"), "w", encoding="utf-8") as fh:
                fh.write(
                    "2026-12-18 05:26:01.000\terror\tota:1\tPS version group mismatch target=8.0.0\n"
                    "2026-12-18 05:26:02.000\tinfo\tnet:1\tlink ok err=0% error=none\n"
                    "2026-12-18 05:26:03.000\terror\tota:2\tcode: 422 upgrade rejected\n"
                )
            with open(os.path.join(src, "app_planner", "p.log"), "w", encoding="utf-8") as fh:
                fh.write(
                    "1766035561.000000[ERROR][1][sdf map] grid fail alpha beta\n"
                    "1766035562.000000[INFO][1][FSM] normal heartbeat\n"
                )
            meta, mods = discover_source(src, cache_manager=cm)
            rules = load_rules()

            # Zero-value noise suppression
            hits = search_source(meta, mods, "err", suppress_noise=True, rules=rules)
            self.assertFalse(any("err=0%" in h.text for h in hits))
            self.assertTrue(any("mismatch" in h.text or "422" in h.text or "grid fail" in h.text for h in hits))

            # OR + inline exclude
            hits_or = search_source(meta, mods, "mismatch 422 -rejected", suppress_noise=False, rules=rules)
            self.assertEqual(len(hits_or), 1)
            self.assertIn("mismatch", hits_or[0].text)

            # AND mode
            hits_and = search_source(meta, mods, "grid alpha", and_mode=True, suppress_noise=False, rules=rules)
            self.assertEqual(len(hits_and), 1)
            self.assertEqual(hits_and[0].module, "app_planner")

            # Regex + module scope
            hits_rx = search_source(meta, mods, r"code:\s*4\d\d", regex=True, scope_modules={"app_brain"}, rules=rules)
            self.assertEqual(len(hits_rx), 1)

            # File scope
            hits_file = search_source(meta, mods, "fail", scope_file="app_planner/p.log", rules=rules)
            self.assertEqual(len(hits_file), 1)

    def test_drain3_level_separation_splice_snapshot_and_canfd(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cm = CacheManager(cache_dir=os.path.join(tmp, "cache"))
            src = os.path.join(tmp, "syn")
            os.makedirs(os.path.join(src, "app_brain"))
            os.makedirs(os.path.join(src, "app_log"))
            os.makedirs(os.path.join(src, "snapshot", "20261217_100000"))
            os.makedirs(os.path.join(src, "snapshot", "20261217_100100"))
            os.makedirs(os.path.join(src, "snapshot", "20261217_100200"))
            os.makedirs(os.path.join(src, "sr75_can"))

            lines = [f"2026-12-17 02:00:{i%60:02d}.000\tinfo\tcore:1\theartbeat seq={i} ok\n" for i in range(120)]
            lines[30] = "2026-12-17 02:00:30.000\tinfo\tota:1\tapp upgrade success\n"
            lines[60] = "2026-12-17 02:01:00.000\terror\tota:2\tapp upgrade failed code: 422\n"
            lines[80] = "partial payload before power loss2026-12-17 02:02:00.000\tinfo\tboot:1\trestarted\n"
            with open(os.path.join(src, "app_brain", "b.log"), "w", encoding="utf-8") as fh:
                fh.writelines(lines)

            with open(os.path.join(src, "app_log", "g.log"), "w", encoding="utf-8") as fh:
                for i in range(15):
                    fh.write(f"2026-12-17 02:00:{i:02d}.000 1 1 [E] gpio.cpp(12) spam error {i}\n")

            # Snapshot: /root-ro 92% must be ignored; 1 PID change -> crash; 6 PID changes -> reboot
            def write_snap(ts: str, pids: dict) -> None:
                d = os.path.join(src, "snapshot", ts)
                with open(os.path.join(d, "system.txt"), "w", encoding="utf-8") as fh:
                    fh.write("Filesystem Size Used Avail Use% Mounted on\n")
                    fh.write("/dev/mmcblk0p1 10G 9.2G 0.8G 92% /root-ro\n")
                    fh.write("/dev/mmcblk0p2 10G 2G 8G 20% /userdata\n")
                for pname, pid in pids.items():
                    with open(os.path.join(d, f"{pname}.txt"), "w", encoding="utf-8") as fh:
                        fh.write(f"h1\nh2\nh3\nroot {pid} 0.1 0.2 {pname}\n")

            base = {f"svc{i}": 1000 + i for i in range(6)}
            write_snap("20261217_100000", base)
            crash = dict(base)
            crash["svc0"] = 2000
            write_snap("20261217_100100", crash)
            reboot = {f"svc{i}": 3000 + i for i in range(6)}
            write_snap("20261217_100200", reboot)

            # CANFD error frame + >2s dropout
            with open(os.path.join(src, "sr75_can", "can3_0.data"), "w", encoding="utf-8") as fh:
                fh.write("1 2026-12-17 02:00:00.000 Rx 0x100 00 01\n")
                fh.write("2 2026-12-17 02:00:00.100 错误帧\n")
                fh.write("3 2026-12-17 02:00:05.500 Rx 0x100 00 02\n")

            meta, mods = discover_source(src, cache_manager=cm)
            res = analyze_source(meta, mods)

            # INFO app upgrade success must NOT be flagged HIGH/CRITICAL
            self.assertFalse(
                any("app upgrade success" in a.sample and a.severity in ("high", "critical") for a in res.anomalies),
                f"False positive on success line: {[a.title for a in res.anomalies]}",
            )
            self.assertTrue(any("422" in a.sample for a in res.anomalies))
            self.assertTrue(any("截断拼接" in a.title for a in res.anomalies))
            self.assertTrue(any("[折叠 ×15]" in a.title for a in res.anomalies))
            self.assertFalse(any("/root-ro" in a.title for a in res.anomalies))
            self.assertTrue(any(a.sub_tag == "pid_restart" for a in res.anomalies))
            self.assertTrue(any(a.sub_tag == "reboot" for a in res.anomalies))
            self.assertTrue(any(a.sub_tag == "canfd_err" for a in res.anomalies))
            self.assertTrue(any(a.sub_tag == "canfd_drop" for a in res.anomalies))


class TestRealLogs(unittest.TestCase):
    def test_tanway_202612181326(self) -> None:
        p = "/home/hzh/DSH-WS/192.168.111.204/202612181326"
        if not os.path.isdir(p):
            self.skipTest("sample dir not found")
        with tempfile.TemporaryDirectory() as tmp:
            cm = CacheManager(cache_dir=tmp)
            meta, mods = discover_source(p, cache_manager=cm)
            res = analyze_source(meta, mods)
            joined = "\n".join(f"{a.severity}|{a.title}|{a.sample}" for a in res.anomalies)
            self.assertIn("PS version group mismatch", joined)
            self.assertIn("422", joined)
            self.assertIn("Tanway upgrade rejected", joined)
            self.assertFalse(
                any("app upgrade success" in a.sample and a.severity in ("high", "critical") for a in res.anomalies)
            )
            print(f"\n[REAL] 202612181326: {len(res.anomalies)} anomalies in {res.elapsed_sec:.2f}s")

    def test_real_planner_dir_and_1gib_cache_cap(self) -> None:
        p = "/home/hzh/无人机日志/2026-10-16 16_05_00_2026-10-16 16_08_04_UAV100161_planner_uav"
        if not os.path.isdir(p):
            self.skipTest("sample planner dir not found")
        with tempfile.TemporaryDirectory() as tmp:
            cm = CacheManager(cache_dir=tmp, max_bytes=1024 ** 3)
            t0 = time.monotonic()
            meta, mods = discover_source(p, cache_manager=cm)
            res = analyze_source(meta, mods)
            dt = time.monotonic() - t0
            st = cm.get_stats()
            self.assertLessEqual(st["used_bytes"], 1024 ** 3)
            self.assertGreater(len(mods), 0)
            self.assertLess(res.elapsed_sec, 60.0)
            print(
                f"\n[REAL DIR] UAV100161_planner: {len(mods)} mods, {meta.text_files} text files, "
                f"{meta.total_text_bytes/1048576:.1f}MB, {len(res.anomalies)} anomalies, "
                f"total={dt:.2f}s (analyze={res.elapsed_sec:.2f}s), cache={st['used_bytes']/1048576:.1f}MB"
            )
            # Also verify fast grep search across real multi-module logs
            t1 = time.monotonic()
            hits = search_source(meta, mods, "error fail", max_hits=500, rules=load_rules())
            print(f"[REAL SEARCH] 'error fail': {len(hits)} hits in {time.monotonic()-t1:.2f}s")
            self.assertGreater(len(hits), 0)

    def test_real_zip_uav100161_cache_lru(self) -> None:
        zp = "/home/hzh/无人机日志/2026-10-16 16_05_00_2026-10-16 16_08_04_UAV100161_planner_uav.zip"
        if not os.path.isfile(zp):
            self.skipTest("sample zip not found")
        with tempfile.TemporaryDirectory() as tmp:
            cm = CacheManager(cache_dir=tmp, max_bytes=1024 ** 3)
            t0 = time.monotonic()
            meta, mods = discover_source(zp, cache_manager=cm)
            res = analyze_source(meta, mods)
            dt = time.monotonic() - t0
            st = cm.get_stats()
            self.assertLessEqual(st["used_bytes"], 1024 ** 3)
            self.assertGreater(len(res.anomalies), 0)
            print(
                f"\n[REAL ZIP] UAV100161_planner.zip: {len(mods)} mods, {meta.text_files} text files, "
                f"{len(res.anomalies)} anomalies, total={dt:.2f}s (analyze={res.elapsed_sec:.2f}s), "
                f"cache={st['used_bytes']/1048576:.1f}MB"
            )


class TestHeadlessGUI(unittest.TestCase):
    def test_gui_smoke_and_prefs(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt5.QtWidgets import QApplication
        from ui.main_window import MainWindow

        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = os.path.join(tmp, "cache")
            prefs_path = os.path.join(tmp, "prefs.json")
            src = os.path.join(tmp, "sample")
            os.makedirs(os.path.join(src, "app_planner"))
            with open(os.path.join(src, "app_planner", "p.log"), "w", encoding="utf-8") as fh:
                fh.write("1766035561.000000[ERROR][1][sdf map] collision check failed\n")
                fh.write("1766035562.000000[ERROR][1][FSM] state stuck error\n")

            win = MainWindow(cache_dir=cache_dir, prefs_path=prefs_path)
            self.assertEqual(win._detail_pt, 13)
            win.load_source(src)
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline and (win._result is None or win._thread is not None):
                app.processEvents()
                time.sleep(0.02)
            self.assertIsNotNone(win._result)
            self.assertGreaterEqual(len(win._result.anomalies), 1)
            self.assertEqual(win._res_mode, 0)

            # Tag filter
            win._mod_filter.setCurrentIndex(win._mod_filter.findData("app_planner"))
            app.processEvents()
            tag_idx = win._tag_filter.findData("sdf map")
            self.assertGreaterEqual(tag_idx, 1)
            win._tag_filter.setCurrentIndex(tag_idx)
            app.processEvents()
            self.assertTrue(all(a.sub_tag == "sdf map" for a in win._filtered_anoms))

            # Reset filters and test stepping
            win._tag_filter.setCurrentIndex(0)
            app.processEvents()
            win._step_anomaly(1)
            app.processEvents()

            # Switch to search mode
            win.run_search("collision")
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline and (not win._search_hits or win._thread is not None):
                app.processEvents()
                time.sleep(0.02)
            self.assertGreaterEqual(len(win._search_hits), 1)
            self.assertEqual(win._res_mode, 1)

            # Zoom detail font + persistence
            win.zoom_detail_font(2)
            self.assertEqual(win._detail_pt, 15)
            with open(prefs_path, "r", encoding="utf-8") as fh:
                saved = json.load(fh)
            self.assertEqual(saved["detail_font_pt"], 15)

            # Theme toggle
            old_theme = win._theme
            win.toggle_theme()
            self.assertNotEqual(win._theme, old_theme)

            win.close()
            app.processEvents()

            # Reload prefs
            win2 = MainWindow(cache_dir=cache_dir, prefs_path=prefs_path)
            self.assertEqual(win2._detail_pt, 15)
            self.assertNotEqual(win2._theme, old_theme)
            win2.close()
            app.processEvents()


if __name__ == "__main__":
    unittest.main(verbosity=2)

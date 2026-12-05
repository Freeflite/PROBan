#!/usr/bin/env python3
"""Unit tests for the ProBAN engine package (proban.*).

Imports the package directly and drives the functions with a Cfg object and
controlled timestamps -- deterministic, no pf, no wall clock (enforce() runs in
dry_run, which skips pfctl).

Run:  python -m unittest discover -s tests      (or: python tests/test_engine.py)
"""
import os
import json
import queue
import select
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
import xml.etree.ElementTree as ElementTree
from unittest.mock import patch

sys.path.insert(0, os.path.normpath(os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "..", "src", "opnsense", "scripts", "OPNsense", "Parabolic")))

from proban import aggregate, config, enforce, ingest, rules, store   # noqa: E402
import engine   # noqa: E402


def make_cfg(**overrides):
    d = {
        "enabled": True, "dry_run": True,
        "db": ":memory:", "fwlog": "", "eve": "", "wan_if": "vtnet1",
        "pf_table": "parabolic_block", "pf_table_drop": "parabolic_drop", "pf_table6": "parabolic_block6",
        "allowlist": "", "grace_hits": 1, "step_secs": 30, "multiplier": 1.5,
        "max_ban_secs": 2592000, "decay_amount": 30, "decay_interval": 60,
        "event_retention_days": 14, "offender_amnesia_days": 30,
        "sources": {"firewall": True, "suricata": True},
        "action": "drop", "tarpit_ip": "", "tarpit_ports": "", "protected_ports": "",
        "tarpit_ip6": "", "v6_aggregate": 4,
        "post_max_action": "hold", "blackhole_hours": 12, "blackhole_decay": 7200,
    }
    d.update(overrides)
    return config.Cfg(d)


class ScanDetection(unittest.TestCase):
    def test_scan_defaults_are_conservative_and_configurable(self):
        cfg = config.Cfg({})
        self.assertEqual((cfg.scan_threshold, cfg.scan_window), (5, 60))
        self.assertTrue(cfg.detect_syn)
        self.assertFalse(cfg.detect_udp)
        self.assertFalse(cfg.detect_tcp_scan)
        self.assertFalse(cfg.detect_tcp_invalid)
        self.assertFalse(cfg.detect_portscan)
        self.assertFalse(cfg.detect_v6_rotation)
        self.assertEqual((cfg.v6_rotation_sources, cfg.v6_rotation_hits,
                  cfg.v6_rotation_window, cfg.v6_rotation_secs), (8, 40, 300, 600))
        self.assertEqual((cfg.portscan_threshold, cfg.portscan_window), (10, 60))
        custom = config.Cfg({"scan_threshold": 12, "scan_window": 120,
                     "portscan_threshold": 20, "portscan_window": 90})
        self.assertEqual((custom.scan_threshold, custom.scan_window), (12, 120))
        self.assertEqual((custom.portscan_threshold, custom.portscan_window), (20, 90))

    def test_scan_model_defaults_match_engine_defaults(self):
        root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
        model = ElementTree.parse(os.path.join(root, "src", "opnsense", "mvc", "app", "models",
                                               "OPNsense", "ProBAN", "General.xml"))
        expected = {"detect_syn": "1", "detect_udp": "0", "detect_tcp_scan": "0",
                    "detect_tcp_invalid": "0", "detect_portscan": "0",
                    "detect_v6_rotation": "0", "v6_rotation_sources": "8",
                    "v6_rotation_hits": "40", "v6_rotation_window": "300", "v6_rotation_secs": "600",
                    "portscan_threshold": "10", "portscan_window": "60",
                    "scan_threshold": "5", "scan_window": "60", "suricata_priority": "0",
                    "suricata_priority_severity": "1", "suricata_priority_secs": "1800"}
        for field, value in expected.items():
            with self.subTest(field=field):
                self.assertEqual(model.findtext(f"items/{field}/Default"), value)

    def test_default_scan_threshold_requires_five_recent_hits_per_source(self):
        cfg = make_cfg()
        connection = store.db(cfg)
        self.addCleanup(connection.close)
        for source in ("udp", "tcp-scan"):
            address = "203.0.113.7" if source == "udp" else "203.0.113.8"
            for timestamp in (900, 1000, 1001, 1002, 1003):
                self.assertFalse(store.record_batch(cfg, connection, address, source, "blocked probe", timestamp, 1))
            self.assertEqual(connection.execute("SELECT ban_secs FROM offenders WHERE ip=?", (address,)).fetchone()[0], 0)
            self.assertTrue(store.record_batch(cfg, connection, address, source, "blocked probe", 1004, 1))
            reasons = connection.execute("SELECT reasons FROM offenders WHERE ip=?", (address,)).fetchone()[0]
            self.assertIn("5 probes in 60s (threshold 5)", reasons)

    @staticmethod
    def line(protocol="tcp", flags="S", port=23, version=4, action="block", source=None,
             destination=None, timestamp="2026-11-04T12:00:00+00:00"):
        source = source or ("203.0.113.7" if version == 4 else "2001:db8:bad::7")
        destination = destination or ("192.0.2.1" if version == 4 else "2001:db8::1")
        header = ["21", "", "", "trk", "vtnet1", "match", action, "in", str(version)]
        number = "6" if protocol == "tcp" else "17"
        if version == 4:
            fields = header + ["0x0", "", "64", "1", "0", "DF", number, protocol, "60",
                               source, destination, "54321", str(port), "0"]
        else:
            fields = header + ["0x00", "0x0", "64", protocol, number, "60",
                               source, destination, "54321", str(port), "0"]
        if protocol == "tcp":
            fields += [flags, "", ""]
        return f"x {timestamp} h [x] " + ",".join(fields) + "\n"

    def ingest_lines(self, lines, **overrides):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "filter.log")
            with open(path, "w") as handle:
                handle.writelines(lines)
            cfg = make_cfg(fwlog=path, **overrides)
            connection = store.db(cfg)
            self.addCleanup(connection.close)
            pending = set()
            count = ingest.ingest_fwlog(cfg, connection, 1793793600, pending)
            return count, connection, pending

    def test_syn_detection_can_be_disabled(self):
        count, connection, pending = self.ingest_lines([self.line()], detect_syn=False)
        self.assertEqual(count, 0)
        self.assertEqual(pending, set())

    def test_udp_detection_is_opt_in_and_respects_protected_ports(self):
        for version in (4, 6):
            for enabled in (False, True):
                with self.subTest(version=version, enabled=enabled):
                    lines = [self.line("udp", port=53, version=version),
                             self.line("udp", port=1194, version=version)]
                    count, connection, pending = self.ingest_lines(
                        lines, detect_udp=enabled, protected_ports="1194", scan_threshold=1)
                    self.assertEqual(count, int(enabled))
                    self.assertEqual(len(pending), int(enabled))

    def test_fin_null_and_xmas_scans_are_opt_in(self):
        for enabled in (False, True):
            with self.subTest(enabled=enabled):
                lines = [self.line(flags=flags) for flags in ("F", "", "FPU", "A", "R", "SA")]
                count, connection, pending = self.ingest_lines(
                    lines, detect_tcp_scan=enabled, scan_threshold=1)
                self.assertEqual(count, 3 if enabled else 0)
                self.assertEqual(len(pending), int(enabled))

    def test_scan_threshold_uses_recent_hits_without_losing_history(self):
        cfg = make_cfg(scan_threshold=3, scan_window=60)
        connection = store.db(cfg)
        self.addCleanup(connection.close)
        for source in ("udp", "tcp-scan"):
            address = "203.0.113.7" if source == "udp" else "203.0.113.8"
            for timestamp in (900, 1000, 1001):
                self.assertFalse(store.record_batch(cfg, connection, address, source, "blocked probe", timestamp, 1))
            row = connection.execute("SELECT hits,ban_secs FROM offenders WHERE ip=?", (address,)).fetchone()
            self.assertEqual(row, (3, 0))
            self.assertTrue(store.record_batch(cfg, connection, address, source, "blocked probe", 1002, 1))
            self.assertEqual(connection.execute("SELECT SUM(hits) FROM events WHERE ip=?", (address,)).fetchone()[0], 4)
            self.assertIn("3 probes in 60s", connection.execute("SELECT reasons FROM offenders WHERE ip=?", (address,)).fetchone()[0])

    def test_conflicting_tcp_flags_are_independently_opt_in(self):
        for version in (4, 6):
            for enabled in (False, True):
                with self.subTest(version=version, enabled=enabled):
                    lines = [self.line(flags=flags, version=version)
                             for flags in ("SF", "SR", "SFA", "SRA", "SFR", "SA", "A", "R", "FA")]
                    count, connection, pending = self.ingest_lines(
                        lines, detect_syn=False, detect_tcp_invalid=enabled, scan_threshold=1)
                    self.assertEqual(count, 5 if enabled else 0)
                    self.assertEqual(len(pending), int(enabled))
                    if enabled:
                        reasons = " ".join(row[0] for row in connection.execute("SELECT reason FROM events"))
                        self.assertIn("TCP SYN+FIN", reasons)
                        self.assertIn("TCP SYN+RST", reasons)

    def test_conflicting_flags_require_the_scan_threshold(self):
        for amount in (4, 5):
            with self.subTest(amount=amount):
                count, connection, pending = self.ingest_lines(
                    [self.line(flags="SF")] * amount, detect_tcp_invalid=True)
                self.assertEqual(count, amount)
                self.assertEqual(bool(pending), amount == 5)

    def test_portscan_is_opt_in_and_counts_distinct_ports(self):
        for protocol in ("tcp", "udp"):
            for enabled in (False, True):
                with self.subTest(protocol=protocol, enabled=enabled):
                    lines = [self.line(protocol=protocol, port=port) for port in (21, 21, 22, 23)]
                    count, connection, pending = self.ingest_lines(
                        lines, detect_syn=False, detect_portscan=enabled, portscan_threshold=3)
                    self.assertEqual(count, 4 if enabled else 0)
                    self.assertEqual(len(pending), int(enabled))
                    if enabled:
                        self.assertEqual(connection.execute("SELECT SUM(hits) FROM events").fetchone()[0], 4)
                        self.assertIn("3 distinct", connection.execute("SELECT reasons FROM offenders").fetchone()[0])

    def test_repeated_hits_on_one_port_do_not_trigger_portscan(self):
        count, connection, pending = self.ingest_lines(
            [self.line(port=23)] * 12, detect_syn=False, detect_portscan=True, portscan_threshold=3)
        self.assertEqual(count, 12)
        self.assertEqual(pending, set())
        self.assertEqual(connection.execute("SELECT ban_secs FROM offenders").fetchone()[0], 0)

    def test_portscan_is_separate_per_source_target_and_protocol(self):
        lines = [self.line(port=21), self.line(port=22), self.line(protocol="udp", port=23),
                 self.line(port=23, source="203.0.113.8"), self.line(port=23, destination="192.0.2.2"),
                 self.line(flags="A", port=24), self.line(flags="R", port=25),
                 self.line(port=1194), self.line(source="203.0.113.9", port=26),
                 self.line(protocol="udp", action="pass", port=27)]
        count, connection, pending = self.ingest_lines(
            lines, detect_syn=False, detect_portscan=True, portscan_threshold=3,
            protected_ports="1194", allowlist="203.0.113.9")
        self.assertEqual(count, 5)
        self.assertEqual(pending, set())

    def test_portscan_window_excludes_old_ports(self):
        lines = [self.line(port=21, timestamp="2026-11-04T11:58:00+00:00"),
                 self.line(port=22), self.line(port=23)]
        count, connection, pending = self.ingest_lines(
            lines, detect_syn=False, detect_portscan=True, portscan_threshold=3, portscan_window=60)
        self.assertEqual(count, 3)
        self.assertEqual(pending, set())

    def test_packet_and_portscan_detection_do_not_double_count_hits(self):
        count, connection, pending = self.ingest_lines(
            [self.line(protocol="udp", port=port) for port in (21, 22, 23)],
            detect_udp=True, scan_threshold=10, detect_portscan=True, portscan_threshold=3)
        self.assertEqual(count, 3)
        self.assertEqual(len(pending), 1)
        self.assertEqual(connection.execute("SELECT SUM(hits) FROM events").fetchone()[0], 3)
        self.assertIn("3 distinct", connection.execute("SELECT reasons FROM offenders").fetchone()[0])

    def test_ipv6_rotation_bans_observed_sources_below_individual_thresholds(self):
        addresses = {f"2001:db8:bad::{number}" for number in range(1, 5)}
        lines = [self.line(version=6, source=address, port=port)
                 for address in sorted(addresses) for port in (22, 23)]
        count, connection, pending = self.ingest_lines(
            lines, detect_syn=False, grace_hits=10, detect_v6_rotation=True,
            v6_rotation_sources=4, v6_rotation_hits=8, v6_rotation_secs=600)
        self.assertEqual(count, 8)
        self.assertEqual(pending, addresses)
        self.assertEqual(connection.execute("SELECT SUM(hits) FROM events").fetchone()[0], 8)
        for address, hits, ban, reasons in connection.execute("SELECT ip,hits,ban_secs,reasons FROM offenders"):
            self.assertIn(address, addresses)
            self.assertEqual(hits, 2)
            self.assertGreater(ban, 0)
            self.assertIn("IPv6 source rotation", reasons)
        self.assertEqual(enforce.enforce(make_cfg(), connection, 1793793600)[2], ["2001:db8:bad::/64"])

    def test_ipv6_rotation_requires_both_source_and_hit_thresholds(self):
        for addresses, hits_per_address in ((1, 12), (4, 1), (3, 4), (4, 2)):
            with self.subTest(addresses=addresses, hits_per_address=hits_per_address):
                lines = [self.line(version=6, source=f"2001:db8:bad::{address}")
                         for address in range(1, addresses + 1) for hit in range(hits_per_address)]
                count, connection, pending = self.ingest_lines(
                    lines, detect_syn=False, detect_v6_rotation=True,
                    v6_rotation_sources=4, v6_rotation_hits=8)
                self.assertEqual(count, addresses * hits_per_address)
                self.assertEqual(bool(pending), addresses >= 4 and count >= 8)
                self.assertEqual(connection.execute("SELECT SUM(hits) FROM events").fetchone()[0], count)

    def test_ipv6_rotation_is_disabled_by_default_and_does_not_change_syn_detection(self):
        lines = [self.line(version=6, source=f"2001:db8:bad::{address}")
                 for address in range(1, 5) for hit in range(2)]
        count, connection, pending = self.ingest_lines(lines, detect_syn=False)
        self.assertEqual((count, pending), (0, set()))
        self.assertEqual(connection.execute("SELECT COUNT(*) FROM v6_rotation").fetchone()[0], 0)
        count, connection, pending = self.ingest_lines(lines)
        self.assertEqual(count, 8)
        self.assertEqual(len(pending), 4)
        self.assertEqual(connection.execute("SELECT COUNT(*) FROM v6_rotation").fetchone()[0], 0)

    def test_ipv6_rotation_excludes_ipv4_udp_allowed_packets_and_non_probe_tcp(self):
        lines = [self.line(source=f"203.0.113.{address}") for address in range(1, 9)]
        for address in range(1, 9):
            lines.extend([self.line(version=6, source=f"2001:db8:bad::{address}", protocol="udp"),
                          self.line(version=6, source=f"2001:db8:bad::{address}", action="pass"),
                          self.line(version=6, source=f"2001:db8:bad::{address}", flags="A"),
                          self.line(version=6, source=f"2001:db8:bad::{address}", flags="R"),
                          self.line(version=6, source=f"2001:db8:bad::{address}", flags="SA"),
                          self.line(version=6, source=f"2001:db8:bad::{address}").replace(",vtnet1,", ",lagg0,")])
        count, connection, pending = self.ingest_lines(
            lines, detect_syn=False, detect_v6_rotation=True,
            v6_rotation_sources=4, v6_rotation_hits=8)
        self.assertEqual((count, pending), (0, set()))
        self.assertEqual(connection.execute("SELECT COUNT(*) FROM v6_rotation").fetchone()[0], 0)

    def test_ipv6_rotation_excludes_protected_ports_and_allowlisted_sources(self):
        lines = [self.line(version=6, source=f"2001:db8:bad::{address}", port=port)
                 for address in range(1, 5) for port in (22, 1194)]
        count, connection, pending = self.ingest_lines(
            lines, detect_syn=False, detect_v6_rotation=True, protected_ports="1194",
            allowlist="2001:db8:bad::4", v6_rotation_sources=4, v6_rotation_hits=4)
        self.assertEqual((count, pending), (3, set()))
        self.assertEqual(connection.execute("SELECT SUM(hits) FROM v6_rotation").fetchone()[0], 3)

    def test_ipv6_rotation_does_not_combine_different_prefixes_or_expired_probes(self):
        lines = [self.line(version=6, source=f"2001:db8:{prefix}::{address}")
                 for prefix in ("bad", "bee") for address in (1, 2) for hit in range(2)]
        count, connection, pending = self.ingest_lines(
            lines, detect_syn=False, detect_v6_rotation=True,
            v6_rotation_sources=4, v6_rotation_hits=8)
        self.assertEqual((count, pending), (8, set()))
        lines = [self.line(version=6, source=f"2001:db8:bad::{address}", timestamp=timestamp)
                 for timestamp, addresses in (("2026-11-04T11:59:00+00:00", (1, 2)),
                                               ("2026-11-04T12:00:00+00:00", (3, 4)))
                 for address in addresses for hit in range(2)]
        count, connection, pending = self.ingest_lines(
            lines, detect_syn=False, detect_v6_rotation=True,
            v6_rotation_sources=4, v6_rotation_hits=8, v6_rotation_window=60)
        self.assertEqual((count, pending), (8, set()))
        store.decay_pass(make_cfg(v6_rotation_window=60), connection, 1793793600)
        self.assertEqual(connection.execute("SELECT SUM(hits) FROM v6_rotation").fetchone()[0], 4)
        self.assertEqual(connection.execute("SELECT SUM(hits) FROM events").fetchone()[0], 8)

    def test_ipv6_rotation_preserves_allowlist_overlap_and_disabled_aggregation(self):
        addresses = {f"2001:db8:bad::{address}" for address in range(1, 5)}
        lines = [self.line(version=6, source=address) for address in sorted(addresses) for hit in range(2)]
        count, connection, pending = self.ingest_lines(
            lines, detect_syn=False, detect_v6_rotation=True, allowlist="2001:db8:bad::99/128",
            v6_rotation_sources=4, v6_rotation_hits=8)
        self.assertEqual((count, pending), (8, addresses))
        for cfg in (make_cfg(allowlist="2001:db8:bad::99/128"), make_cfg(v6_aggregate=0)):
            self.assertEqual(set(enforce.enforce(cfg, connection, 1793793600)[2]), addresses)

    def test_ipv6_rotation_window_survives_reopen_and_rolls_back_with_events(self):
        with tempfile.TemporaryDirectory() as directory:
            cfg = make_cfg(db=os.path.join(directory, "offenders.db"), detect_v6_rotation=True,
                           v6_rotation_sources=4, v6_rotation_hits=8)
            timestamp = 1000
            target = ("2001:db8::1", "tcp", 22)
            connection = store.db(cfg)
            store.record_many(cfg, connection, [(f"2001:db8:bad::{address}", "ipv6-rotation", "probe", timestamp, 0, target)
                                                for address in range(1, 4) for hit in range(2)])
            connection.commit()
            connection.close()
            connection = store.db(cfg)
            self.addCleanup(connection.close)
            pending = set()
            final = [("2001:db8:bad::4", "ipv6-rotation", "probe", timestamp, 0, target)] * 2
            store.record_many(cfg, connection, final, pending)
            self.assertEqual(len(pending), 4)
            connection.rollback()
            self.assertEqual(connection.execute("SELECT SUM(hits) FROM events").fetchone()[0], 6)
            self.assertEqual(connection.execute("SELECT SUM(hits) FROM v6_rotation").fetchone()[0], 6)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM offenders WHERE ban_secs>0").fetchone()[0], 0)
            pending.clear()
            store.record_many(cfg, connection, final, pending)
            self.assertEqual(len(pending), 4)
            self.assertEqual(connection.execute("SELECT SUM(hits) FROM events").fetchone()[0], 8)

    def test_ipv6_rotation_minimum_uses_real_seconds_and_does_not_shorten_existing_bans(self):
        lines = [self.line(version=6, source=f"2001:db8:bad::{address}")
                 for address in range(1, 5) for hit in range(2)]
        count, connection, pending = self.ingest_lines(
            lines, detect_syn=False, detect_v6_rotation=True, decay_amount=10, decay_interval=90,
            v6_rotation_sources=4, v6_rotation_hits=8, v6_rotation_secs=600)
        self.assertEqual(count, 8)
        expiries = connection.execute("SELECT DISTINCT blocked_until FROM offenders").fetchall()
        self.assertEqual(expiries, [(1793794200,)])
        cfg = make_cfg(detect_v6_rotation=True, v6_rotation_sources=4, v6_rotation_hits=8)
        connection.execute("UPDATE offenders SET ban_secs=1200,last_calc=1793793600")
        store.activate_rotation(cfg, connection, "2001:db8:bad::/64", 1793793600, pending)
        self.assertEqual(connection.execute("SELECT MIN(ban_secs) FROM offenders").fetchone()[0], 1200)

    def test_ipv6_rotation_dry_run_and_fast_enforcement_use_existing_pf_safety(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "filter.log")
            cfg = make_cfg(fwlog=path, detect_syn=False, detect_v6_rotation=True,
                           v6_rotation_sources=4, v6_rotation_hits=8,
                           sources={"firewall": True, "suricata": False})
            connection = store.db(cfg)
            self.addCleanup(connection.close)
            with patch("engine.time.time", return_value=1793793600), patch("proban.enforce.synctable") as sync:
                for address in range(1, 5):
                    with open(path, "a") as handle:
                        handle.write(self.line(version=6, source=f"2001:db8:bad::{address}") * 2)
                    with patch("builtins.print"):
                        engine.run_cycle(cfg, connection, maintenance=False)
                sync.assert_not_called()
                cfg.dry_run = False
                enforce.enforce_pending(cfg, connection, 1793793600,
                                        {f"2001:db8:bad::{address}" for address in range(1, 5)})
                sync.assert_called_once()
                self.assertEqual(sync.call_args.args[0], cfg.pf_table6)
                self.assertEqual(set(sync.call_args.args[1]), {"2001:db8:bad::/64"})
                self.assertTrue(sync.call_args.kwargs["additive"])

    def test_ipv6_rotation_respects_max_balance_and_frozen_blackhole(self):
        cfg = make_cfg(detect_v6_rotation=True, v6_rotation_sources=2, v6_rotation_hits=2,
                       max_ban_secs=60, v6_rotation_secs=600)
        connection = store.db(cfg)
        self.addCleanup(connection.close)
        target = ("2001:db8::1", "tcp", 22)
        pending = set()
        store.record_many(cfg, connection, [(f"2001:db8:bad::{address}", "ipv6-rotation", "probe", 1000, 0, target)
                                            for address in (1, 2)], pending)
        self.assertEqual(connection.execute("SELECT DISTINCT ban_secs,blocked_until FROM offenders").fetchall(),
                         [(60, 1120)])
        cfg = make_cfg(detect_v6_rotation=True, v6_rotation_sources=2, v6_rotation_hits=2,
                       action="tarpit", post_max_action="blackhole")
        connection.execute("UPDATE offenders SET blackhole_until=2000")
        previous = connection.execute("SELECT * FROM offenders ORDER BY ip").fetchall()
        events = connection.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        pending.clear()
        store.activate_rotation(cfg, connection, "2001:db8:bad::/64", 1050, pending)
        self.assertEqual(pending, set())
        self.assertEqual(connection.execute("SELECT * FROM offenders ORDER BY ip").fetchall(), previous)
        self.assertEqual(connection.execute("SELECT COUNT(*) FROM events").fetchone()[0], events)

    def test_ipv6_rotation_old_evidence_does_not_rewind_a_newer_ban_calculation(self):
        cfg = make_cfg(detect_v6_rotation=True, v6_rotation_sources=2, v6_rotation_hits=2)
        connection = store.db(cfg)
        self.addCleanup(connection.close)
        target = ("2001:db8::1", "tcp", 22)
        store.record_many(cfg, connection, [(f"2001:db8:bad::{address}", "ipv6-rotation", "probe", 1000, 0, target)
                                            for address in (1, 2)])
        connection.execute("UPDATE offenders SET ban_secs=900,last_calc=1200,blocked_until=3000")
        store.activate_rotation(cfg, connection, "2001:db8:bad::/64", 1001)
        self.assertEqual(connection.execute("SELECT DISTINCT ban_secs,last_calc,blocked_until FROM offenders").fetchall(),
                         [(900, 1200, 3000)])

    def test_portscan_counts_survive_a_database_reopen(self):
        with tempfile.TemporaryDirectory() as directory:
            cfg = make_cfg(db=os.path.join(directory, "offenders.db"), detect_portscan=True, portscan_threshold=3)
            connection = store.db(cfg)
            store.record_batch(cfg, connection, "203.0.113.7", "portscan", "TCP probe", 1000, 1,
                               scan_target=("192.0.2.1", "tcp", 21))
            connection.commit()
            connection.close()
            connection = store.db(cfg)
            try:
                self.assertFalse(store.record_batch(cfg, connection, "203.0.113.7", "portscan", "TCP probe", 1001, 1,
                                                    scan_target=("192.0.2.1", "tcp", 22)))
                self.assertTrue(store.record_batch(cfg, connection, "203.0.113.7", "portscan", "TCP probe", 1002, 1,
                                                   scan_target=("192.0.2.1", "tcp", 23)))
                self.assertEqual(connection.execute("SELECT SUM(hits) FROM events").fetchone()[0], 3)
            finally:
                connection.close()

    def test_portscan_reaches_fast_enforcement_across_separate_cycles(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "filter.log")
            cfg = make_cfg(fwlog=path, dry_run=False, detect_syn=False, detect_portscan=True,
                           portscan_threshold=3, sources={"firewall": True, "suricata": False})
            connection = store.db(cfg)
            self.addCleanup(connection.close)
            timestamp = ingest.parse_ts("2026-11-04T12:00:00+00:00", 0)
            with patch("engine.time.time", return_value=timestamp), patch("proban.enforce.synctable") as sync:
                for position, port in enumerate((21, 22, 23), 1):
                    with open(path, "a") as handle:
                        handle.write(self.line(port=port))
                    with patch("builtins.print"):
                        engine.run_cycle(cfg, connection, maintenance=False)
                    self.assertEqual(sync.call_count, int(position == 3))
            self.assertEqual(sync.call_args.args[0], cfg.pf_table)
            self.assertEqual(set(sync.call_args.args[1]), {"203.0.113.7"})
            self.assertTrue(sync.call_args.kwargs["additive"])
            self.assertEqual(connection.execute("SELECT SUM(hits) FROM events").fetchone()[0], 3)

    def test_portscan_cleanup_retains_event_history(self):
        cfg = make_cfg(detect_portscan=True)
        connection = store.db(cfg)
        self.addCleanup(connection.close)
        for port, timestamp in ((21, 1000), (22, 1001)):
            store.record_batch(cfg, connection, "203.0.113.7", "portscan", "TCP probe", timestamp, 1,
                               scan_target=("192.0.2.1", "tcp", port))
        store.decay_pass(cfg, connection, 1060)
        self.assertEqual(connection.execute("SELECT port FROM scan_ports").fetchall(), [(22,)])
        self.assertEqual(connection.execute("SELECT SUM(hits) FROM events").fetchone()[0], 2)

    def test_portscan_state_rolls_back_with_the_event(self):
        cfg = make_cfg(detect_portscan=True)
        connection = store.db(cfg)
        self.addCleanup(connection.close)
        with self.assertRaises(RuntimeError):
            with connection:
                store.record_batch(cfg, connection, "203.0.113.7", "portscan", "TCP probe", 1000, 1,
                                   scan_target=("192.0.2.1", "tcp", 21))
                raise RuntimeError("rollback")
        self.assertEqual(connection.execute("SELECT COUNT(*) FROM scan_ports").fetchone()[0], 0)
        self.assertEqual(connection.execute("SELECT COUNT(*) FROM events").fetchone()[0], 0)
        self.assertEqual(connection.execute("SELECT COUNT(*) FROM offenders").fetchone()[0], 0)

    def test_udp_and_tcp_scan_thresholds_do_not_mix(self):
        cfg = make_cfg(scan_threshold=3)
        connection = store.db(cfg)
        self.addCleanup(connection.close)
        for source in ("udp", "tcp-scan"):
            self.assertFalse(store.record_batch(cfg, connection, "203.0.113.7", source, "probe", 1000, 2))
        self.assertEqual(connection.execute("SELECT ban_secs FROM offenders").fetchone()[0], 0)

    def test_pf_updates_retain_the_original_detection_reason(self):
        cfg = make_cfg()
        connection = store.db(cfg)
        self.addCleanup(connection.close)
        store.record(cfg, connection, "203.0.113.7", "firewall", "TCP SYN probe to 192.0.2.1:23", 1000)
        for count in range(1, 10):
            store.record_batch(cfg, connection, "203.0.113.7", "pf", f"{count} more packets blocked", 1000 + count, count)
        reasons = connection.execute("SELECT reasons FROM offenders").fetchone()[0].splitlines()
        self.assertIn("firewall:TCP SYN probe to 192.0.2.1:23", reasons)
        self.assertEqual(sum(reason.startswith("pf:") for reason in reasons), 1)
        self.assertIn("9 more packets blocked", reasons[-1])

    def test_tarpit_udp_drops_are_counted_without_enabling_packet_logs(self):
        for detector in (None, "detect_udp", "detect_portscan"):
            with self.subTest(detector=detector):
                enabled = detector is not None
                cfg = make_cfg(dry_run=False, action="tarpit", tarpit_ip="10.66.66.10",
                               tarpit_ip6="fd00:66::10", detect_udp=detector == "detect_udp",
                               detect_portscan=detector == "detect_portscan")
                connection = store.db(cfg)
                self.addCleanup(connection.close)
                for table in (cfg.pf_table, cfg.pf_table6):
                    store.ss(connection, "pf_counters:" + table, "{}")
                outputs = [subprocess.CompletedProcess([], 0, stdout=PfCounters.output(address, count))
                           for address, count in (("203.0.113.7", 5), ("2001:db8:bad::7", 7))]
                with patch("proban.enforce.subprocess.run", side_effect=outputs) as run:
                    count = enforce.poll_counters(cfg, connection, 1000)
                self.assertEqual(count, 12 if enabled else 0)
                self.assertEqual(run.call_count, 2 if enabled else 0)
                if enabled:
                    self.assertEqual(connection.execute("SELECT SUM(hits) FROM events").fetchone()[0], 12)


class SuricataPriority(unittest.TestCase):
    def ingest_alert(self, severity=1, signature_id=1001, **overrides):
        alert = {"event_type": "alert", "timestamp": "2026-11-04T12:00:00+00:00",
                 "src_ip": "203.0.113.7", "dest_ip": "192.0.2.1", "dest_port": 443, "proto": "TCP",
                 "alert": {"severity": severity, "signature_id": signature_id, "signature": "Example exploit attempt"}}
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "eve.json")
            with open(path, "w") as handle:
                handle.write(json.dumps(alert) + "\n")
            cfg = make_cfg(eve=path, grace_hits=20, **overrides)
            connection = store.db(cfg)
            self.addCleanup(connection.close)
            pending = set()
            ingest.ingest_suricata(cfg, connection, 1793793600, pending)
            row = connection.execute("SELECT ban_secs,reasons,blocked_until FROM offenders WHERE ip='203.0.113.7'").fetchone()
            return row, pending

    def test_priority_minimum_is_wall_clock_time_at_different_decay_rates(self):
        timestamp = ingest.parse_ts("2026-11-04T12:00:00+00:00", 0)
        for amount in (30, 120):
            with self.subTest(decay_amount=amount):
                row, pending = self.ingest_alert(suricata_priority=True, decay_amount=amount, decay_interval=60)
                self.assertEqual(row[2], timestamp + 1800)

    def test_priority_bans_are_opt_in(self):
        for enabled in (False, True):
            with self.subTest(enabled=enabled):
                row, pending = self.ingest_alert(suricata_priority=enabled)
                self.assertEqual(row[0], 900 if enabled else 0)
                self.assertEqual(pending, {"203.0.113.7"} if enabled else set())

    def test_priority_bans_filter_severity_and_signature_ids(self):
        for severity, signature_id, expected in ((1, 1001, 900), (2, 1001, 0), (1, 2002, 0), ("invalid", 1001, 0)):
            with self.subTest(severity=severity, signature_id=signature_id):
                row, pending = self.ingest_alert(severity, signature_id, suricata_priority=True,
                                                 suricata_priority_sids="1001, 1002")
                self.assertEqual(row[0], expected)

    def test_priority_bans_respect_the_configured_maximum(self):
        row, pending = self.ingest_alert(suricata_priority=True, suricata_priority_secs=3600, max_ban_secs=600)
        self.assertEqual(row[0], 600)
        self.assertEqual(pending, {"203.0.113.7"})

    def test_priority_bans_respect_allowlist_and_protected_ports(self):
        row, pending = self.ingest_alert(suricata_priority=True, allowlist="203.0.113.7")
        self.assertIsNone(row)
        self.assertEqual(pending, set())
        row, pending = self.ingest_alert(suricata_priority=True, protected_ports="443")
        self.assertEqual(row[0], 0)
        self.assertEqual(pending, set())

    def test_reason_identifies_signature_severity_destination_and_priority(self):
        row, pending = self.ingest_alert(suricata_priority=True)
        for detail in ("SID 1001", "severity 1", "Example exploit attempt", "TCP", "192.0.2.1:443", "1800s"):
            with self.subTest(detail=detail):
                self.assertIn(detail, row[1])


class PureMath(unittest.TestCase):
    def test_level_of(self):
        self.assertEqual(rules.level_of(0), 0)
        self.assertEqual(rules.level_of(299), 1)
        self.assertEqual(rules.level_of(300), 2)
        self.assertEqual(rules.level_of(3599), 2)
        self.assertEqual(rules.level_of(3600), 3)
        self.assertEqual(rules.level_of(86400), 5)

    def test_decay_linear(self):
        cfg = make_cfg(decay_amount=30, decay_interval=60)
        self.assertEqual(rules.decay_ban(cfg, 1000, 0, 60, 0), 970)      # 60s @ 30/60 -> -30
        self.assertEqual(rules.decay_ban(cfg, 10, 0, 3600, 0), 0.0)      # never below zero
        self.assertEqual(rules.decay_ban(cfg, 500, 100, 100, 0), 500)    # no elapsed time

    def test_decay_blackhole_is_accelerated(self):
        cfg = make_cfg(action="tarpit", tarpit_ip="10.66.66.10",
                       post_max_action="blackhole", blackhole_decay=3600,
                       decay_amount=30, decay_interval=60)
        self.assertTrue(cfg.blackhole_on)
        self.assertEqual(rules.decay_ban(cfg, 10000, 0, 3600, 7200), 10000 - 3600)

    def test_blackhole_off_when_not_tarpit(self):
        self.assertFalse(make_cfg(action="drop", post_max_action="blackhole").blackhole_on)

    def test_wall_until(self):
        cfg = make_cfg(decay_amount=30, decay_interval=60)
        self.assertEqual(rules.wall_until(cfg, 0, 300), 600)
        self.assertEqual(rules.wall_until(cfg, 0, 0), 0)

    def test_is_private_target(self):
        # Canonical reflection-lock contract. The PHP Helper::isPrivateTarget()
        # (library/OPNsense/ProBAN/Helper.php, used by the hook + settings API) and the
        # dashboard's JS isPrivateIp() MUST agree with these -- in particular CGNAT
        # 100.64/10, which PHP filter_var does NOT treat as private, so it needs an
        # explicit range check to match this engine-side rule.
        allow = ["10.0.0.1", "192.168.1.1", "172.16.5.5", "127.0.0.1",
                 "100.64.0.1", "100.127.255.255",     # CGNAT 100.64/10 (VPN / Tailscale)
                 "fd00:66::10", "fc00::1",             # IPv6 ULA
                 "fe80::1", "::1"]                     # link-local, loopback
        for ip in allow:
            self.assertTrue(rules.is_private_target(ip), ip)
        deny = ["8.8.8.8", "1.1.1.1", "93.184.216.34",
                "100.63.255.255", "100.128.0.0",      # just outside CGNAT -> public
                "2606:4700:4700::1111"]               # public IPv6
        for ip in deny:
            self.assertFalse(rules.is_private_target(ip), ip)

    def test_allowlist(self):
        cfg = make_cfg(allowlist="203.0.113.0/24")
        self.assertTrue(rules.allowed(cfg, "203.0.113.50"))   # custom allowlist entry
        self.assertTrue(rules.allowed(cfg, "10.0.0.1"))        # RFC1918 always protected
        self.assertFalse(rules.allowed(cfg, "8.8.8.8"))        # public, not allowlisted


class Aggregation(unittest.TestCase):
    """Evidence-based v6 /128 -> /64 escalation (proban.aggregate)."""

    def test_net64(self):
        self.assertEqual(aggregate.net64("2001:db8:abcd:1234::5"), "2001:db8:abcd:1234::/64")
        self.assertIsNone(aggregate.net64("203.0.113.1"))         # v4 -> None
        self.assertIsNone(aggregate.net64("not-an-ip"))

    def test_shared_64_below_threshold_stays_128(self):
        ips = ["2001:db8:a::1", "2001:db8:a::2"]                   # a couple bad tenants
        out = aggregate.plan_v6(ips, 4)
        self.assertEqual(set(out), set(ips))                       # innocent neighbours spared
        self.assertNotIn("2001:db8:a::/64", out)

    def test_rotation_at_threshold_collapses_to_64(self):
        ips = ["2001:db8:a::1", "2001:db8:a::2", "2001:db8:a::3", "2001:db8:a::4"]
        self.assertEqual(aggregate.plan_v6(ips, 4), ["2001:db8:a::/64"])

    def test_repeats_are_one_distinct_offender(self):
        self.assertEqual(aggregate.plan_v6(["2001:db8:a::1"] * 5, 4), ["2001:db8:a::1"])

    def test_mixed_subnets(self):
        ips = ["2001:db8:a::%d" % i for i in range(4)] + ["2001:db8:b::1", "2001:db8:b::2"]
        out = set(aggregate.plan_v6(ips, 4))
        self.assertIn("2001:db8:a::/64", out)                      # A: 4 distinct -> collapsed
        self.assertIn("2001:db8:b::1", out)                        # B: 2 distinct -> kept
        self.assertIn("2001:db8:b::2", out)
        self.assertNotIn("2001:db8:b::/64", out)

    def test_threshold_zero_disables_aggregation(self):
        ips = ["2001:db8:a::%d" % i for i in range(10)]
        out = aggregate.plan_v6(ips, 0)
        self.assertEqual(len(out), 10)                             # all /128s, nothing collapsed
        self.assertNotIn("2001:db8:a::/64", out)


class BanGrowth(unittest.TestCase):
    def _ban(self, c, ip):
        return c.execute("SELECT ban_secs FROM offenders WHERE ip=?", (ip,)).fetchone()[0]

    def test_grace_and_progressive_growth(self):
        cfg = make_cfg(grace_hits=3, step_secs=30, multiplier=2.0)
        c = store.db(cfg)
        ip = "203.0.113.7"
        store.record(cfg, c, ip, "t", "probe", 1000)              # hit 1 (< grace)
        store.record(cfg, c, ip, "t", "probe", 1001)              # hit 2 (< grace)
        self.assertEqual(self._ban(c, ip), 0.0)
        store.record(cfg, c, ip, "t", "probe", 1002)              # hit 3 -> +30
        self.assertAlmostEqual(self._ban(c, ip), 30.0, places=3)
        store.record(cfg, c, ip, "t", "probe", 1003)              # hit 4 -> +60, minus 1s decay
        self.assertAlmostEqual(self._ban(c, ip), 30 + 60 - (1 / 60) * 30, places=1)

    def test_max_ban_cap(self):
        cfg = make_cfg(grace_hits=1, step_secs=1000000, multiplier=2.0, max_ban_secs=5000)
        c = store.db(cfg)
        store.record(cfg, c, "203.0.113.8", "t", "probe", 2000)
        self.assertLessEqual(self._ban(c, "203.0.113.8"), 5000)

    def test_allowlisted_ip_not_recorded(self):
        cfg = make_cfg(allowlist="203.0.113.0/24")
        c = store.db(cfg)
        store.record(cfg, c, "203.0.113.9", "t", "probe", 1000)
        self.assertIsNone(c.execute("SELECT 1 FROM offenders WHERE ip=?", ("203.0.113.9",)).fetchone())


class StoreIndexes(unittest.TestCase):
    def test_event_queries_use_indexes(self):
        connection = store.db(make_cfg())
        self.addCleanup(connection.close)
        queries = (
            ("SELECT SUM(hits) FROM events WHERE ts >= ? AND ts < ?", (1000, 2000), "events_ts"),
            ("SELECT ts,source,reason,hits FROM events WHERE ip=? ORDER BY ts DESC,rowid DESC LIMIT 100",
             ("203.0.113.7",), "events_ip_ts"),
            ("DELETE FROM events WHERE ts < ?", (1000,), "events_ts"),
        )
        for query, parameters, index in queries:
            with self.subTest(query=query):
                plan = " ".join(row[3] for row in connection.execute("EXPLAIN QUERY PLAN " + query, parameters))
                self.assertIn(index, plan)
                self.assertNotIn("SCAN events", plan)
                self.assertNotIn("TEMP B-TREE", plan)

    def test_existing_database_is_indexed_without_changing_records(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "offenders.db")
            with sqlite3.connect(path) as old:
                old.execute("CREATE TABLE events(ts INT,ip TEXT,source TEXT,reason TEXT)")
                old.execute("INSERT INTO events VALUES(1000,'203.0.113.7','firewall','original')")
                plan = " ".join(row[3] for row in old.execute("EXPLAIN QUERY PLAN SELECT * FROM events WHERE ts > 0"))
                self.assertIn("SCAN events", plan)
            for attempt in range(2):
                connection = store.db(make_cfg(db=path))
                self.assertEqual(connection.execute("SELECT ts,ip,source,reason,hits FROM events").fetchall(),
                                 [(1000, "203.0.113.7", "firewall", "original", 1)])
                indexes = {row[1] for row in connection.execute("PRAGMA index_list(events)")}
                self.assertEqual(indexes, {"events_ts", "events_ip_ts"})
                connection.commit()
                connection.close()


class BatchedHits(unittest.TestCase):
    def test_batch_matches_repeated_hits_and_writes_one_event(self):
        for multiplier in (1.0, 1.5, 2.0):
            with self.subTest(multiplier=multiplier):
                cfg = make_cfg(grace_hits=3, multiplier=multiplier)
                repeated = store.db(cfg)
                batched = store.db(cfg)
                self.addCleanup(repeated.close)
                self.addCleanup(batched.close)
                for connection in (repeated, batched):
                    store.record(cfg, connection, "203.0.113.7", "firewall", "probe", 1000)
                for hit in range(8):
                    store.record(cfg, repeated, "203.0.113.7", "pf", "blocked", 1060)
                store.record_batch(cfg, batched, "203.0.113.7", "pf", "blocked", 1060, 8)
                query = "SELECT hits,ban_secs,last_seen,blocked_until FROM offenders"
                self.assertEqual(repeated.execute(query).fetchone(), batched.execute(query).fetchone())
                self.assertEqual(batched.execute("SELECT COUNT(*) FROM events").fetchone()[0], 2)

    def test_large_batch_is_capped_and_stored_once(self):
        cfg = make_cfg(max_ban_secs=5000)
        connection = store.db(cfg)
        self.addCleanup(connection.close)
        store.record_batch(cfg, connection, "203.0.113.8", "pf", "blocked", 1000, 1000000)
        self.assertEqual(connection.execute("SELECT hits,ban_secs FROM offenders").fetchone(), (1000000, 5000))
        self.assertEqual(connection.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)
        self.assertEqual(connection.execute("SELECT SUM(hits) FROM events").fetchone()[0], 1000000)

    def test_existing_events_are_migrated_without_losing_history(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "offenders.db")
            with sqlite3.connect(path) as old:
                old.execute("CREATE TABLE events(ts INT,ip TEXT,source TEXT,reason TEXT)")
                old.execute("INSERT INTO events VALUES(1000,'203.0.113.7','firewall','original')")
            cfg = make_cfg(db=path)
            connection = store.db(cfg)
            store.record_batch(cfg, connection, "203.0.113.7", "pf", "blocked", 1060, 250)
            self.assertEqual(connection.execute("SELECT COUNT(*),SUM(hits) FROM events").fetchone(), (2, 251))
            connection.commit()
            connection.close()
            connection = store.db(cfg)
            self.assertEqual(connection.execute("SELECT reason,hits FROM events ORDER BY ts").fetchall(),
                             [("original", 1), ("blocked", 250)])
            connection.close()

    def test_batch_respects_blackhole_freeze(self):
        cfg = make_cfg(action="tarpit", post_max_action="blackhole", blackhole_decay=3600)
        connection = store.db(cfg)
        self.addCleanup(connection.close)
        connection.execute("INSERT INTO offenders VALUES(?,?,?,?,?,?,?,?,?,?)",
                           ("203.0.113.9", 10, 1000, 1000, 5000, 1000, 0, 3, "", 2000))
        store.record_batch(cfg, connection, "203.0.113.9", "pf", "blocked", 1060, 100)
        self.assertEqual(connection.execute("SELECT hits,ban_secs FROM offenders").fetchone(), (110, 4940))

    def test_empty_batches_and_allowlisted_addresses_are_ignored(self):
        cfg = make_cfg(allowlist="203.0.113.0/24")
        connection = store.db(cfg)
        self.addCleanup(connection.close)
        store.record_batch(cfg, connection, "203.0.113.10", "pf", "blocked", 1000, 100)
        for count in (0, -1):
            store.record_batch(cfg, connection, "198.51.100.10", "pf", "blocked", 1000, count)
        self.assertEqual(connection.execute("SELECT COUNT(*) FROM offenders").fetchone()[0], 0)
        self.assertEqual(connection.execute("SELECT COUNT(*) FROM events").fetchone()[0], 0)


class PfCounters(unittest.TestCase):
    @staticmethod
    def output(address, count, cleared="Wed Nov 4 11:00:00 2026"):
        return (f"   {address}\n\tCleared: {cleared}\n"
                f"\tIn/Block: [ Packets: {count} Bytes: 1000 ]\n"
                "\tIn/Pass: [ Packets: 9999 Bytes: 1000 ]\n"
                "\tOut/Block: [ Packets: 8888 Bytes: 1000 ]\n")

    def setUp(self):
        self.cfg = make_cfg(dry_run=False)
        self.connection = store.db(self.cfg)
        self.addCleanup(self.connection.close)
        self.outputs = {self.cfg.pf_table: "", self.cfg.pf_table6: ""}
        self.runner = patch("proban.enforce.subprocess.run", side_effect=self.run_pfctl).start()
        self.addCleanup(patch.stopall)

    def run_pfctl(self, command, **kwargs):
        output = self.outputs[command[2]]
        if isinstance(output, Exception):
            raise output
        return subprocess.CompletedProcess(command, 0, stdout=output, stderr="")

    def test_parser_reads_only_incoming_block_packets(self):
        output = self.output("203.0.113.7/32", 12) + self.output("2001:db8::1/128", 34)
        counters = enforce.parse_counters(output)
        self.assertEqual(counters["203.0.113.7"][1], 12)
        self.assertEqual(counters["2001:db8::1"][1], 34)
        self.assertEqual(enforce.parse_counters(""), {})
        with self.assertRaises(ValueError):
            enforce.parse_counters("203.0.113.7\nCleared: now\n")
        with self.assertRaises(ValueError):
            enforce.parse_counters("X 203.0.113.7\nCleared: now\n")

    def test_initial_snapshot_then_delta_are_persisted_once(self):
        self.outputs[self.cfg.pf_table] = self.output("203.0.113.7", 100)
        self.assertEqual(enforce.poll_counters(self.cfg, self.connection, 1000), 0)
        self.outputs[self.cfg.pf_table] = self.output("203.0.113.7", 350)
        self.assertEqual(enforce.poll_counters(self.cfg, self.connection, 1060), 250)
        self.assertEqual(enforce.poll_counters(self.cfg, self.connection, 1120), 0)
        self.assertEqual(self.connection.execute("SELECT hits,last_seen FROM offenders").fetchone(), (250, 1060))
        self.assertEqual(self.connection.execute("SELECT COUNT(*),SUM(hits) FROM events").fetchone(), (1, 250))
        self.assertIn("250 additional incoming packets blocked by PF while the ban is active",
                  self.connection.execute("SELECT reason FROM events").fetchone()[0])

    def test_new_entry_and_counter_resets_are_counted(self):
        enforce.poll_counters(self.cfg, self.connection, 1000)
        self.outputs[self.cfg.pf_table] = self.output("203.0.113.7", 50)
        self.assertEqual(enforce.poll_counters(self.cfg, self.connection, 1060), 50)
        self.outputs[self.cfg.pf_table] = self.output("203.0.113.7", 7)
        self.assertEqual(enforce.poll_counters(self.cfg, self.connection, 1120), 7)
        self.outputs[self.cfg.pf_table] = self.output("203.0.113.7", 20, "Wed Nov 4 11:05:00 2026")
        self.assertEqual(enforce.poll_counters(self.cfg, self.connection, 1180), 20)
        self.assertEqual(self.connection.execute("SELECT hits FROM offenders").fetchone(), (77,))

    def test_disappearing_entry_does_not_reuse_old_counter(self):
        enforce.poll_counters(self.cfg, self.connection, 1000)
        self.outputs[self.cfg.pf_table] = self.output("203.0.113.7", 100)
        enforce.poll_counters(self.cfg, self.connection, 1060)
        self.outputs[self.cfg.pf_table] = ""
        enforce.poll_counters(self.cfg, self.connection, 1120)
        self.outputs[self.cfg.pf_table] = self.output("203.0.113.7", 150)
        self.assertEqual(enforce.poll_counters(self.cfg, self.connection, 1180), 150)

    def test_read_failure_retains_snapshot_and_recovers(self):
        self.outputs[self.cfg.pf_table] = self.output("203.0.113.7", 100)
        enforce.poll_counters(self.cfg, self.connection, 1000)
        self.outputs[self.cfg.pf_table] = subprocess.CalledProcessError(1, "pfctl")
        self.assertEqual(enforce.poll_counters(self.cfg, self.connection, 1060), 0)
        self.assertIn(self.cfg.pf_table, store.gs(self.connection, "counter_error"))
        self.outputs[self.cfg.pf_table] = self.output("203.0.113.7", 200)
        self.assertEqual(enforce.poll_counters(self.cfg, self.connection, 1120), 100)
        self.assertEqual(store.gs(self.connection, "counter_error"), "")

    def test_missing_table_is_empty_not_an_error(self):
        # Issue #13: after a reboot/reload pf may not have the table yet. That must not
        # set counter_error, or the engine skips enforce() and never creates it.
        for returncode in (1, 255):
            with self.subTest(returncode=returncode):
                self.outputs[self.cfg.pf_table] = subprocess.CalledProcessError(
                    returncode, "pfctl", stderr="No ALTQ support in kernel\npfctl: Table does not exist.\n")
                self.outputs[self.cfg.pf_table6] = subprocess.CalledProcessError(
                    returncode, "pfctl", stderr="pfctl: Table does not exist\n")
                self.assertEqual(enforce.poll_counters(self.cfg, self.connection, 1000), 0)
                self.assertEqual(store.gs(self.connection, "counter_error"), "")
        # Once the engine fills it, the first counters are counted as new entries.
        self.outputs[self.cfg.pf_table] = self.output("203.0.113.7", 40)
        self.outputs[self.cfg.pf_table6] = ""
        self.assertEqual(enforce.poll_counters(self.cfg, self.connection, 1060), 40)
        # Any other pfctl failure is still an error.
        self.outputs[self.cfg.pf_table] = subprocess.CalledProcessError(
            255, "pfctl", stderr="pfctl: Permission denied\n")
        enforce.poll_counters(self.cfg, self.connection, 1120)
        self.assertIn(self.cfg.pf_table, store.gs(self.connection, "counter_error"))

    def test_table_without_counters_is_a_warning_not_an_error(self):
        # pfctl -T add recreates a missing table without the counters flag. That must
        # not hold back maintenance (an error does), only skip counting that table.
        self.outputs[self.cfg.pf_table] = "   203.0.113.77\n\tCleared:     Fri Dec  4 03:14:04 2026\n"
        self.assertEqual(enforce.poll_counters(self.cfg, self.connection, 1000), 0)
        self.assertEqual(store.gs(self.connection, "counter_error"), "")
        self.assertIn(self.cfg.pf_table, store.gs(self.connection, "counter_warning"))
        # Counters back (after a filter reload): counted, warning cleared.
        self.outputs[self.cfg.pf_table] = self.output("203.0.113.77", 12)
        self.assertEqual(enforce.poll_counters(self.cfg, self.connection, 1060), 12)
        self.assertEqual(store.gs(self.connection, "counter_warning"), "")

    def test_error_text_includes_pfctl_message(self):
        self.outputs[self.cfg.pf_table] = subprocess.CalledProcessError(
            255, "pfctl", stderr="No ALTQ support in kernel\npfctl: Permission denied\n")
        enforce.poll_counters(self.cfg, self.connection, 1000)
        error = store.gs(self.connection, "counter_error")
        self.assertIn("(pfctl: Permission denied)", error)
        self.assertNotIn("ALTQ", error)

    def test_allowlisted_addresses_do_not_gain_hits(self):
        enforce.poll_counters(self.cfg, self.connection, 1000)
        self.outputs[self.cfg.pf_table] = self.output("10.0.0.1", 100)
        self.assertEqual(enforce.poll_counters(self.cfg, self.connection, 1060), 0)
        self.assertEqual(self.connection.execute("SELECT COUNT(*) FROM offenders").fetchone()[0], 0)

    def test_dry_run_disabled_and_firewall_source_off_do_not_read_pf(self):
        for overrides in ({"dry_run": True}, {"enabled": False}, {"sources": {"firewall": False}}):
            with self.subTest(overrides=overrides):
                cfg = make_cfg(dry_run=False, **overrides) if "dry_run" not in overrides else make_cfg(**overrides)
                self.assertEqual(enforce.poll_counters(cfg, self.connection, 1000), 0)
        self.runner.assert_not_called()

    def test_tarpit_pass_tables_are_not_counted(self):
        cfg = make_cfg(dry_run=False, action="tarpit", tarpit_ip="10.66.66.10", tarpit_ip6="fd00:66::10",
                       post_max_action="blackhole")
        self.outputs = {cfg.pf_table_drop: "", cfg.pf_table_drop6: ""}
        enforce.poll_counters(cfg, self.connection, 1000)
        self.outputs[cfg.pf_table_drop] = self.output("203.0.113.7", 100)
        self.assertEqual(enforce.poll_counters(cfg, self.connection, 1060), 100)
        self.assertEqual({call.args[0][2] for call in self.runner.call_args_list}, set(self.outputs))

    def test_reenabling_collection_starts_with_a_fresh_baseline(self):
        packet_count = 100
        self.outputs[self.cfg.pf_table] = self.output("203.0.113.7", packet_count)
        enforce.poll_counters(self.cfg, self.connection, 1000)
        for overrides in ({"dry_run": True}, {"enabled": False}, {"sources": {"firewall": False}}):
            with self.subTest(overrides=overrides):
                enforce.poll_counters(make_cfg(**overrides), self.connection, 1060)
                packet_count += 900
                self.outputs[self.cfg.pf_table] = self.output("203.0.113.7", packet_count)
                self.assertEqual(enforce.poll_counters(self.cfg, self.connection, 1120), 0)
        self.assertEqual(self.connection.execute("SELECT COUNT(*) FROM offenders").fetchone()[0], 0)

    def test_ipv6_subnet_hits_are_not_invented_for_individual_hosts(self):
        enforce.poll_counters(self.cfg, self.connection, 1000)
        self.outputs[self.cfg.pf_table6] = self.output("2001:db8:bad::/64", 250)
        self.assertEqual(enforce.poll_counters(self.cfg, self.connection, 1060), 250)
        self.assertEqual(self.connection.execute("SELECT ip,hits FROM offenders").fetchall(),
                         [("2001:db8:bad::/64", 250)])
        self.assertIn("subnet total", self.connection.execute("SELECT reason FROM events").fetchone()[0])
        with patch("proban.enforce.synctable") as sync:
            enforce.enforce(self.cfg, self.connection, 1060)
        self.assertIn("2001:db8:bad::/64", sync.call_args_list[2].args[1])

    def test_subnet_overlapping_allowlist_is_protected(self):
        cfg = make_cfg(dry_run=False, allowlist="2001:db8:bad::1/128")
        enforce.poll_counters(cfg, self.connection, 1000)
        self.outputs[cfg.pf_table6] = self.output("2001:db8:bad::/64", 250)
        self.assertEqual(enforce.poll_counters(cfg, self.connection, 1060), 0)

    def test_sync_initializes_new_entry_and_discards_removed_snapshot(self):
        store.ss(self.connection, "pf_counters:" + self.cfg.pf_table,
                 json.dumps({"203.0.113.8": ["old", 500]}))
        with patch("proban.enforce.subprocess.run") as runner:
            runner.side_effect = [subprocess.CompletedProcess([], 0, stdout="203.0.113.8\n"),
                                  subprocess.CompletedProcess([], 0), subprocess.CompletedProcess([], 0)]
            enforce.synctable(self.cfg.pf_table, ["203.0.113.7"], self.connection)
        self.assertEqual(json.loads(store.gs(self.connection, "pf_counters:" + self.cfg.pf_table)),
                         {"203.0.113.7": [None, 0]})
        self.outputs[self.cfg.pf_table] = self.output("203.0.113.7", 30)
        self.assertEqual(enforce.poll_counters(self.cfg, self.connection, 1060), 30)


class PfTableRepair(unittest.TestCase):
    """repair_tables() asks OPNsense to reload the filter when poll_counters() found a
    counted table missing or without counters (issue #13), rate-limited."""

    GOOD = "-pa-r-C\tparabolic_block\n-pa-r-C\tparabolic_block6\n"
    GONE = "-pa-r-C\tparabolic_block6\n"

    def setUp(self):
        self.cfg = make_cfg(dry_run=False)
        self.connection = store.db(self.cfg)
        self.addCleanup(self.connection.close)
        self.flags = self.GOOD   # what `pfctl -sT -v` shows after a reload
        self.reloads = 0
        patch("proban.enforce.subprocess.run", side_effect=self.fake_run).start()
        patch("builtins.print").start()
        self.addCleanup(patch.stopall)

    def fake_run(self, command, **kwargs):
        if command[:2] == ["configctl", "filter"]:
            self.reloads += 1
            return subprocess.CompletedProcess(command, 0, stdout="OK\n", stderr="")
        self.assertEqual(command, ["pfctl", "-sT", "-v"])
        return subprocess.CompletedProcess(command, 0, stdout=self.flags, stderr="")

    def want(self, *tables):
        store.ss(self.connection, "table_repair_wanted", ",".join(tables))

    def test_nothing_wanted_means_no_reload(self):
        self.assertEqual(enforce.repair_tables(self.cfg, self.connection, 1000), [])
        self.assertEqual(self.reloads, 0)

    def test_reload_restores_the_table(self):
        self.want("parabolic_block")
        self.assertEqual(enforce.repair_tables(self.cfg, self.connection, 1000), [])
        self.assertEqual(self.reloads, 1)
        self.assertEqual(store.gs(self.connection, "table_repair"), "")

    def test_reload_is_checked_for_active_and_counters(self):
        for flags in (self.GONE, "-pa-r--\tparabolic_block\n", "-----r-C\tparabolic_block\n"):
            with self.subTest(flags=flags):
                self.connection.execute("DELETE FROM state WHERE k='table_repair_next'")
                self.flags = flags
                self.want("parabolic_block")
                self.assertEqual(enforce.repair_tables(self.cfg, self.connection, 1000), ["parabolic_block"])
                self.assertEqual(store.gs(self.connection, "table_repair"), "parabolic_block")

    def test_reloads_are_rate_limited_and_back_off_when_they_dont_help(self):
        self.flags = self.GONE
        self.want("parabolic_block")
        enforce.repair_tables(self.cfg, self.connection, 1000)
        enforce.repair_tables(self.cfg, self.connection, 1000 + enforce.REPAIR_RETRY)
        self.assertEqual(self.reloads, 1)
        enforce.repair_tables(self.cfg, self.connection, 1000 + enforce.REPAIR_BACKOFF)
        self.assertEqual(self.reloads, 2)

    def test_quick_retry_after_a_reload_that_worked(self):
        self.want("parabolic_block")
        enforce.repair_tables(self.cfg, self.connection, 1000)
        enforce.repair_tables(self.cfg, self.connection, 1000 + enforce.REPAIR_RETRY - 1)
        self.assertEqual(self.reloads, 1)
        enforce.repair_tables(self.cfg, self.connection, 1000 + enforce.REPAIR_RETRY)
        self.assertEqual(self.reloads, 2)

    def test_nothing_happens_when_not_enforcing(self):
        self.want("parabolic_block")
        for overrides in ({"dry_run": True}, {"enabled": False}, {"sources": {"firewall": False}}):
            with self.subTest(overrides=overrides):
                cfg = make_cfg(**overrides) if "dry_run" in overrides else make_cfg(dry_run=False, **overrides)
                self.assertEqual(enforce.repair_tables(cfg, self.connection, 1000), [])
        self.assertEqual(self.reloads, 0)

    def test_poll_flags_missing_and_counterless_tables_only(self):
        outputs = {
            self.cfg.pf_table: subprocess.CalledProcessError(255, "pfctl", stderr="pfctl: Table does not exist.\n"),
            self.cfg.pf_table6: "   2001:db8::1\n\tCleared:     Fri Dec  4 03:14:04 2026\n",
        }

        def run_pfctl(command, **kwargs):
            output = outputs[command[2]]
            if isinstance(output, Exception):
                raise output
            return subprocess.CompletedProcess(command, 0, stdout=output, stderr="")

        with patch("proban.enforce.subprocess.run", side_effect=run_pfctl):
            enforce.poll_counters(self.cfg, self.connection, 1000)
        self.assertEqual(store.gs(self.connection, "table_repair_wanted"),
                         f"{self.cfg.pf_table},{self.cfg.pf_table6}")
        outputs[self.cfg.pf_table] = ""
        outputs[self.cfg.pf_table6] = subprocess.CalledProcessError(1, "pfctl", stderr="pfctl: Permission denied\n")
        with patch("proban.enforce.subprocess.run", side_effect=run_pfctl):
            enforce.poll_counters(self.cfg, self.connection, 1060)
        self.assertEqual(store.gs(self.connection, "table_repair_wanted"), "")


class PfTableSync(unittest.TestCase):
    def test_missing_table_can_remain_empty_or_be_populated(self):
        for returncode, desired, error_output in (
                (1, [], "pfctl: Table does not exist.\n"),
                (1, [], "pfctl: Table does not exist\n"),
                (1, [], "No ALTQ support in kernel\nALTQ related functions disabled\npfctl: Table does not exist.\n"),
                (1, ["203.0.113.7"], "pfctl: Table does not exist.\n"),
                (255, [], "pfctl: Table does not exist.\n"),
                (255, [], "pfctl: Table does not exist\n"),
                (255, [], "No ALTQ support in kernel\nALTQ related functions disabled\npfctl: Table does not exist.\n"),
                (255, ["203.0.113.7"], "pfctl: Table does not exist.\n")):
            with self.subTest(returncode=returncode, desired=desired, error_output=error_output):
                def run_pfctl(command, **kwargs):
                    if command[4] == "show":
                        raise subprocess.CalledProcessError(
                            returncode, command, stderr=error_output)
                    return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

                with patch("proban.enforce.subprocess.run", side_effect=run_pfctl) as runner:
                    enforce.synctable("parabolic_drop", desired)
                self.assertEqual(runner.call_count, 2 if desired else 1)
                if desired:
                    self.assertEqual(runner.call_args.args[0],
                                     ["pfctl", "-t", "parabolic_drop", "-T", "add", "-f", "-"])
                    self.assertEqual(runner.call_args.kwargs["input"], "203.0.113.7\n")

    def test_missing_unused_tables_do_not_rollback_collected_hits(self):
        cfg = make_cfg(dry_run=False, sources={"firewall": True, "suricata": False})
        connection = store.db(cfg)
        self.addCleanup(connection.close)
        key = "pf_counters:" + cfg.pf_table
        cleared = "Wed Nov 4 11:00:00 2026"
        store.ss(connection, key, json.dumps({"203.0.113.7": [cleared, 100]}))
        connection.commit()

        def run_pfctl(command, **kwargs):
            if command[2] in (cfg.pf_table_drop, cfg.pf_table_drop6):
                raise subprocess.CalledProcessError(
                    255, command, stderr="pfctl: Table does not exist.\n")
            self.assertEqual(command[-1], "show")
            output = ""
            if command[2] == cfg.pf_table:
                output = PfCounters.output("203.0.113.7", 125, cleared) if "-v" in command else "203.0.113.7\n"
            return subprocess.CompletedProcess(command, 0, stdout=output, stderr="")

        with patch("proban.enforce.subprocess.run", side_effect=run_pfctl), patch("engine.time.time", return_value=1000):
            with connection:
                engine.run_cycle(cfg, connection)
        self.assertEqual(connection.execute("SELECT hits,last_seen FROM offenders").fetchall(), [(25, 1000)])
        self.assertEqual(connection.execute("SELECT SUM(hits) FROM events").fetchone()[0], 25)
        self.assertEqual(json.loads(store.gs(connection, key)), {"203.0.113.7": [cleared, 125]})
        self.assertFalse(connection.in_transaction)

    def test_large_changes_use_one_batch_per_operation(self):
        current = [f"198.51.{index // 256}.{index % 256}" for index in range(1000)]
        desired = [f"203.0.{index // 256}.{index % 256}" for index in range(1000)]

        def run_pfctl(command, **kwargs):
            output = "\n".join(current) if command[-1] == "show" else ""
            return subprocess.CompletedProcess(command, 0, stdout=output, stderr="")

        with patch("proban.enforce.subprocess.run", side_effect=run_pfctl) as runner:
            enforce.synctable("parabolic_block", desired)
        self.assertEqual(runner.call_count, 3)
        self.assertEqual(runner.call_args_list[0].args[0],
                         ["pfctl", "-t", "parabolic_block", "-T", "show"])
        for call, operation, addresses in zip(runner.call_args_list[1:],
                                              ("add", "delete"), (desired, current)):
            self.assertEqual(call.args[0], ["pfctl", "-t", "parabolic_block", "-T", operation, "-f", "-"])
            self.assertEqual(call.kwargs["input"], "\n".join(sorted(addresses)) + "\n")
        for call in runner.call_args_list:
            self.assertTrue(call.kwargs["check"])
            self.assertTrue(call.kwargs["capture_output"])
            self.assertTrue(call.kwargs["text"])
            self.assertEqual(call.kwargs["timeout"], 10)

    def test_unchanged_table_is_not_rewritten(self):
        with patch("proban.enforce.subprocess.run", return_value=subprocess.CompletedProcess(
                [], 0, stdout="203.0.113.7\n2001:db8::/64\n", stderr="")) as runner:
            enforce.synctable("parabolic_block", ["2001:db8::/64", "203.0.113.7", "203.0.113.7"])
        self.assertEqual(runner.call_count, 1)

    def test_snapshot_preserves_unchanged_counters_and_new_deltas(self):
        cfg = make_cfg(dry_run=False)
        connection = store.db(cfg)
        self.addCleanup(connection.close)
        key = "pf_counters:" + cfg.pf_table
        cleared = "Wed Nov 4 11:00:00 2026"
        store.ss(connection, key, json.dumps({"203.0.113.7": [cleared, 100], "203.0.113.8": [cleared, 500]}))
        with patch("proban.enforce.subprocess.run", return_value=subprocess.CompletedProcess(
                [], 0, stdout="203.0.113.7\n203.0.113.8\n", stderr="")):
            enforce.synctable(cfg.pf_table, ["203.0.113.7", "203.0.113.9"], connection)
        self.assertEqual(json.loads(store.gs(connection, key)),
                         {"203.0.113.7": [cleared, 100], "203.0.113.9": [None, 0]})

        def run_pfctl(command, **kwargs):
            output = (PfCounters.output("203.0.113.7", 125, cleared) + PfCounters.output("203.0.113.9", 40, cleared)
                      if command[2] == cfg.pf_table else "")
            return subprocess.CompletedProcess(command, 0, stdout=output, stderr="")

        with patch("proban.enforce.subprocess.run", side_effect=run_pfctl):
            self.assertEqual(enforce.poll_counters(cfg, connection, 1060), 65)
            self.assertEqual(enforce.poll_counters(cfg, connection, 1120), 0)
        self.assertEqual(connection.execute("SELECT ip,hits FROM offenders ORDER BY ip").fetchall(),
                         [("203.0.113.7", 25), ("203.0.113.9", 40)])

    def test_empty_desired_table_uses_only_delete_batch(self):
        connection = store.db(make_cfg())
        self.addCleanup(connection.close)
        key = "pf_counters:parabolic_block"
        store.ss(connection, key, '{"203.0.113.7":["old",100]}')
        with patch("proban.enforce.subprocess.run", return_value=subprocess.CompletedProcess(
                [], 0, stdout="203.0.113.7\n", stderr="")) as runner:
            enforce.synctable("parabolic_block", [], connection)
        self.assertEqual(runner.call_count, 2)
        self.assertEqual(runner.call_args.args[0], ["pfctl", "-t", "parabolic_block", "-T", "delete", "-f", "-"])
        self.assertEqual(runner.call_args.kwargs["input"], "203.0.113.7\n")
        self.assertEqual(json.loads(store.gs(connection, key)), {})

    def test_ipv6_hosts_and_subnets_are_batched(self):
        addresses = ["2001:db8:bad::/64", "2001:db8::1"]
        with patch("proban.enforce.subprocess.run", return_value=subprocess.CompletedProcess(
                [], 0, stdout="", stderr="")) as runner:
            enforce.synctable("parabolic_block6", addresses)
        self.assertEqual(runner.call_count, 2)
        self.assertEqual(runner.call_args.args[0], ["pfctl", "-t", "parabolic_block6", "-T", "add", "-f", "-"])
        self.assertEqual(runner.call_args.kwargs["input"], "\n".join(sorted(addresses)) + "\n")

    def test_generator_input_is_consumed_once(self):
        with patch("proban.enforce.subprocess.run", return_value=subprocess.CompletedProcess(
                [], 0, stdout="203.0.113.7\n", stderr="")) as runner:
            enforce.synctable("parabolic_block", iter(["203.0.113.7", "203.0.113.9"]))
        self.assertEqual(runner.call_count, 2)
        self.assertEqual(runner.call_args.args[0][4], "add")
        self.assertEqual(runner.call_args.kwargs["input"], "203.0.113.9\n")

    def test_unchanged_table_does_not_write_snapshot(self):
        connection = store.db(make_cfg())
        self.addCleanup(connection.close)
        key = "pf_counters:parabolic_block"
        snapshot = '{"203.0.113.7":["old",100]}'
        store.ss(connection, key, snapshot)
        changes = connection.total_changes
        with patch("proban.enforce.subprocess.run", return_value=subprocess.CompletedProcess(
                [], 0, stdout="203.0.113.7\n", stderr="")):
            enforce.synctable("parabolic_block", ["203.0.113.7"], connection)
        self.assertEqual(connection.total_changes, changes)
        self.assertEqual(store.gs(connection, key), snapshot)

    def test_failed_commands_leave_snapshots_unchanged(self):
        connection = store.db(make_cfg())
        self.addCleanup(connection.close)
        key = "pf_counters:parabolic_block"
        snapshot = '{"203.0.113.8":["old",500]}'
        store.ss(connection, key, snapshot)
        for operation, attempts in (("show", 1), ("add", 2), ("delete", 3)):
            for error in (subprocess.CalledProcessError(1, "pfctl"),
                          subprocess.CalledProcessError(255, "pfctl", stderr="pfctl: /dev/pf: Permission denied\n"),
                          subprocess.TimeoutExpired("pfctl", 10), OSError("pf unavailable")):
                with self.subTest(operation=operation, error=type(error).__name__):
                    def run_pfctl(command, **kwargs):
                        if command[4] == operation:
                            raise error
                        return subprocess.CompletedProcess(command, 0, stdout="203.0.113.8\n", stderr="")

                    with patch("proban.enforce.subprocess.run", side_effect=run_pfctl) as runner:
                        with self.assertRaises(type(error)):
                            enforce.synctable("parabolic_block", ["203.0.113.7"], connection)
                    self.assertEqual(runner.call_count, attempts)
                    self.assertEqual(store.gs(connection, key), snapshot)


class FastEnforcement(unittest.TestCase):
    def setUp(self):
        self.cfg = make_cfg(dry_run=False)
        self.connection = store.db(self.cfg)
        self.addCleanup(self.connection.close)

    def test_additive_sync_retains_existing_table_entries_and_counters(self):
        key = "pf_counters:" + self.cfg.pf_table
        store.ss(self.connection, key, '{"198.51.100.7":["old",100]}')
        with patch("proban.enforce.subprocess.run", return_value=subprocess.CompletedProcess(
                [], 0, stdout="198.51.100.7\n", stderr="")) as runner:
            enforce.synctable(self.cfg.pf_table, ["203.0.113.7"], self.connection, additive=True)
        self.assertEqual(runner.call_count, 2)
        self.assertEqual(runner.call_args.args[0][4], "add")
        self.assertEqual(json.loads(store.gs(self.connection, key)),
                         {"198.51.100.7": ["old", 100], "203.0.113.7": [None, 0]})

    def test_fast_path_adds_only_active_requested_addresses_in_both_families(self):
        for address in ("203.0.113.7", "203.0.113.8", "2001:db8::1"):
            store.record(self.cfg, self.connection, address, "firewall", "probe", 1000)
        requested = {"203.0.113.7", "2001:db8::1", "192.168.1.1", "203.0.113.99"}
        with patch("proban.enforce.synctable") as sync:
            enforce.enforce_pending(self.cfg, self.connection, 1000, requested)
        targets = {call.args[0]: set(call.args[1]) for call in sync.call_args_list}
        self.assertEqual(targets, {self.cfg.pf_table: {"203.0.113.7"}, self.cfg.pf_table6: {"2001:db8::1"}})
        self.assertTrue(all(call.kwargs["additive"] for call in sync.call_args_list))

    def test_fast_path_does_not_apply_expired_or_dry_run_bans(self):
        store.record(self.cfg, self.connection, "203.0.113.7", "firewall", "probe", 1000)
        with patch("proban.enforce.synctable") as sync:
            enforce.enforce_pending(self.cfg, self.connection, 2000, {"203.0.113.7"})
            enforce.enforce_pending(make_cfg(), self.connection, 1000, {"203.0.113.7"})
        sync.assert_not_called()

    def test_fast_path_respects_blackhole_routing(self):
        cfg = make_cfg(dry_run=False, action="tarpit", tarpit_ip="10.66.66.10", tarpit_ip6="fd00:66::10",
                       post_max_action="blackhole")
        for address in ("203.0.113.7", "2001:db8::1"):
            store.record(cfg, self.connection, address, "firewall", "probe", 1000)
        self.connection.execute("UPDATE offenders SET blackhole_until=2000")
        with patch("proban.enforce.synctable") as sync:
            enforce.enforce_pending(cfg, self.connection, 1000, {"203.0.113.7", "2001:db8::1"})
        targets = {call.args[0] for call in sync.call_args_list}
        self.assertEqual(targets, {cfg.pf_table_drop, cfg.pf_table_drop6})

    def test_ipv6_aggregation_does_not_cover_allowlisted_hosts_or_subnets(self):
        addresses = [f"2001:db8:bad::{index}" for index in range(1, 4)]
        for allowlist in ("2001:db8:bad::100/128", "2001:db8:bad::100/120"):
            for fast in (False, True):
                with self.subTest(allowlist=allowlist, fast=fast):
                    cfg = make_cfg(dry_run=False, allowlist=allowlist, v6_aggregate=3)
                    for address in addresses:
                        store.record(cfg, self.connection, address, "firewall", "probe", 1000)
                    with patch("proban.enforce.synctable") as sync:
                        if fast:
                            enforce.enforce_pending(cfg, self.connection, 1000, set(addresses))
                        else:
                            enforce.enforce(cfg, self.connection, 1000)
                    targets = {call.args[0]: set(call.args[1]) for call in sync.call_args_list}
                    self.assertEqual(targets[cfg.pf_table6], set(addresses))
                    self.assertFalse(any(rules.allowed(cfg, address) for address in targets[cfg.pf_table6]))

    def test_safe_ipv6_aggregation_still_collapses_to_subnet(self):
        addresses = [f"2001:db8:bad::{index}" for index in range(1, 4)]
        cfg = make_cfg(dry_run=False, allowlist="2001:db8:beef::1", v6_aggregate=3)
        for address in addresses:
            store.record(cfg, self.connection, address, "firewall", "probe", 1000)
        with patch("proban.enforce.synctable") as sync:
            enforce.enforce_pending(cfg, self.connection, 1000, set(addresses))
        targets = {call.args[0]: set(call.args[1]) for call in sync.call_args_list}
        self.assertEqual(targets[cfg.pf_table6], {"2001:db8:bad::/64"})

    def test_existing_unsafe_subnet_is_replaced_with_individual_hosts(self):
        cfg = make_cfg(dry_run=False, allowlist="2001:db8:bad::100", v6_aggregate=3)
        addresses = {f"2001:db8:bad::{index}" for index in range(1, 4)}
        for address in addresses:
            store.record(cfg, self.connection, address, "firewall", "probe", 1000)
        tables = {cfg.pf_table: set(), cfg.pf_table_drop: set(), cfg.pf_table6: {"2001:db8:bad::/64"},
                  cfg.pf_table_drop6: set()}
        key = "pf_counters:" + cfg.pf_table6
        store.ss(self.connection, key, '{"2001:db8:bad::/64":["old",100]}')

        def run_pfctl(command, **kwargs):
            table = tables[command[2]]
            if command[4] == "show":
                output = "\n".join(sorted(table))
            else:
                incoming = set(kwargs["input"].split())
                if command[4] == "add":
                    table.update(incoming)
                else:
                    table.difference_update(incoming)
                output = ""
            return subprocess.CompletedProcess(command, 0, stdout=output, stderr="")

        with patch("proban.enforce.subprocess.run", side_effect=run_pfctl):
            enforce.enforce(cfg, self.connection, 1000)
        self.assertEqual(tables[cfg.pf_table6], addresses)
        self.assertEqual(set(json.loads(store.gs(self.connection, key))), addresses)

    def test_blackhole_subnet_cannot_override_allowlist(self):
        cfg = make_cfg(dry_run=False, allowlist="2001:db8:bad::100", v6_aggregate=3,
                       action="tarpit", tarpit_ip="10.66.66.10", tarpit_ip6="fd00:66::10",
                       post_max_action="blackhole")
        addresses = {f"2001:db8:bad::{index}" for index in range(1, 4)}
        for address in addresses:
            store.record(cfg, self.connection, address, "firewall", "probe", 1000)
        self.connection.execute("UPDATE offenders SET blackhole_until=2000")
        for fast in (False, True):
            with self.subTest(fast=fast), patch("proban.enforce.synctable") as sync:
                if fast:
                    enforce.enforce_pending(cfg, self.connection, 1000, addresses)
                else:
                    enforce.enforce(cfg, self.connection, 1000)
            targets = {call.args[0]: set(call.args[1]) for call in sync.call_args_list}
            self.assertEqual(targets[cfg.pf_table_drop6], addresses)


class CounterIntegration(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.cfg = make_cfg(db=os.path.join(self.directory.name, "offenders.db"), dry_run=False,
                            sources={"firewall": True, "suricata": False})
        connection = store.db(self.cfg)
        store.record(self.cfg, connection, "203.0.113.7", "firewall", "probe", 1000)
        store.ss(connection, "pf_counters:" + self.cfg.pf_table,
                 json.dumps({"203.0.113.7": ["Wed Nov 4 11:00:00 2026", 0]}))
        connection.commit()
        connection.close()

    def test_engine_renews_ban_before_decay_and_restart_does_not_recount(self):
        def run_pfctl(command, **kwargs):
            output = PfCounters.output("203.0.113.7", 250) if command[2] == self.cfg.pf_table else ""
            return subprocess.CompletedProcess(command, 0, stdout=output, stderr="")
        with patch("engine.config.load", return_value=self.cfg), patch("engine.time.time", return_value=1120), \
                patch("engine.ingest.ingest_fwlog", return_value=0), patch("engine.enforce.synctable"), \
                patch("proban.enforce.subprocess.run", side_effect=run_pfctl), patch("builtins.print"):
            engine.main()
            engine.main()
        connection = store.db(self.cfg)
        self.addCleanup(connection.close)
        hits, ban = connection.execute("SELECT hits,ban_secs FROM offenders").fetchone()
        self.assertEqual(hits, 251)
        self.assertGreater(ban, 0)
        self.assertEqual(connection.execute("SELECT COUNT(*),SUM(hits) FROM events").fetchone(), (2, 251))

    def test_counter_failure_keeps_existing_ban_and_pf_tables(self):
        with patch("engine.config.load", return_value=self.cfg), patch("engine.time.time", return_value=1120), \
                patch("engine.ingest.ingest_fwlog", return_value=0), patch("engine.enforce.synctable") as sync, \
                patch("proban.enforce.subprocess.run", side_effect=OSError("pf unavailable")), patch("builtins.print"):
            engine.main()
        connection = store.db(self.cfg)
        self.addCleanup(connection.close)
        self.assertEqual(connection.execute("SELECT hits,ban_secs FROM offenders").fetchone(), (1, 30))
        self.assertIn("pf unavailable", store.gs(connection, "counter_error"))
        sync.assert_not_called()

    def test_disabled_engine_discards_counter_baselines(self):
        for dry_run in (False, True):
            with self.subTest(dry_run=dry_run):
                connection = store.db(self.cfg)
                store.ss(connection, "pf_counters:" + self.cfg.pf_table, '{"203.0.113.7":[null,100]}')
                connection.commit()
                connection.close()
                cfg = make_cfg(db=self.cfg.db, enabled=False, dry_run=dry_run)
                with patch("engine.config.load", return_value=cfg), patch("engine.enforce.synctable"), \
                        patch("proban.enforce.subprocess.run") as runner, patch("builtins.print"):
                    engine.main()
                connection = store.db(self.cfg)
                self.addCleanup(connection.close)
                self.assertEqual(store.gs(connection, "pf_counters:" + cfg.pf_table, "missing"), "missing")
                runner.assert_not_called()


class RuntimeScheduling(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = os.path.join(self.directory.name, "filter.log")
        with open(self.path, "w") as handle:
            handle.write("")
        self.cfg = make_cfg(db=os.path.join(self.directory.name, "offenders.db"), fwlog=self.path)
        self.loader = patch("engine.config.load", return_value=self.cfg).start()
        self.clock = patch("engine.time.monotonic", return_value=0).start()
        self.cycle = patch("engine.run_cycle", create=True).start()
        self.addCleanup(patch.stopall)

    def test_idle_service_skips_database_cycles_and_reuses_connection(self):
        runtime = engine.Runtime(interval=60)
        self.addCleanup(runtime.close)
        self.assertTrue(runtime.step())
        connection = runtime.connection
        self.clock.return_value = 1
        self.assertFalse(runtime.step())
        self.clock.return_value = 59
        self.assertFalse(runtime.step())
        self.clock.return_value = 60
        self.assertTrue(runtime.step())
        self.assertIs(runtime.connection, connection)
        self.assertEqual(self.cycle.call_count, 2)
        self.assertTrue(all(call.kwargs["maintenance"] for call in self.cycle.call_args_list))

    def test_new_log_data_uses_fast_cycle_with_one_second_cooldown(self):
        runtime = engine.Runtime(interval=60)
        self.addCleanup(runtime.close)
        runtime.step()
        with open(self.path, "a") as handle:
            handle.write("new event\n")
        self.clock.return_value = 0.5
        self.assertFalse(runtime.step())
        self.clock.return_value = 1
        self.assertTrue(runtime.step())
        self.assertFalse(self.cycle.call_args.kwargs["maintenance"])
        self.clock.return_value = 2
        self.assertFalse(runtime.step())

    def test_backlog_keeps_progressing_without_more_file_events(self):
        runtime = engine.Runtime(interval=60)
        self.addCleanup(runtime.close)
        runtime.step()
        store.ss(runtime.connection, "fw_offset_pending", "1")
        runtime.backlog = True
        self.clock.return_value = 1
        self.assertTrue(runtime.step())
        self.assertFalse(self.cycle.call_args.kwargs["maintenance"])

    def test_settings_change_triggers_full_reconciliation(self):
        runtime = engine.Runtime(interval=60)
        self.addCleanup(runtime.close)
        runtime.step()
        self.loader.return_value = make_cfg(db=self.cfg.db, fwlog=self.path, dry_run=False)
        self.clock.return_value = 1
        self.assertTrue(runtime.step())
        self.assertTrue(self.cycle.call_args.kwargs["maintenance"])

    def test_failed_cycle_is_rolled_back_and_retried(self):
        def fail_cycle(cfg, connection, maintenance):
            store.record(cfg, connection, "203.0.113.7", "firewall", "probe", 1000)
            raise OSError("pf unavailable")

        runtime = engine.Runtime(interval=60)
        self.addCleanup(runtime.close)
        self.cycle.side_effect = fail_cycle
        with self.assertRaises(OSError):
            runtime.step()
        self.assertEqual(runtime.connection.execute("SELECT COUNT(*) FROM offenders").fetchone()[0], 0)
        self.assertFalse(runtime.step())
        self.clock.return_value = 1
        self.cycle.side_effect = None
        self.assertTrue(runtime.step())


class RuntimeIntegration(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = os.path.join(self.directory.name, "filter.log")
        with open(self.path, "w") as handle:
            handle.write("")
        self.cfg = make_cfg(db=os.path.join(self.directory.name, "offenders.db"), fwlog=self.path, dry_run=False,
                            sources={"firewall": True, "suricata": False})
        self.tables = {table: set() for table in (self.cfg.pf_table, self.cfg.pf_table_drop,
                                                 self.cfg.pf_table6, self.cfg.pf_table_drop6)}
        self.runner = patch("proban.enforce.subprocess.run", side_effect=self.run_pfctl).start()
        self.loader = patch("engine.config.load", return_value=self.cfg).start()
        self.clock = patch("engine.time.monotonic", return_value=0).start()
        self.wall = patch("engine.time.time", return_value=1000).start()
        self.addCleanup(patch.stopall)
        self.runtime = engine.Runtime(interval=60)
        self.addCleanup(self.runtime.close)

    def run_pfctl(self, command, **kwargs):
        table = self.tables[command[2]]
        if "-v" in command:
            output = "".join(PfCounters.output(address, 0) for address in sorted(table))
        elif command[4] == "show":
            output = "\n".join(sorted(table))
        else:
            addresses = set(kwargs["input"].split())
            if command[4] == "add":
                table.update(addresses)
            else:
                table.difference_update(addresses)
            output = ""
        return subprocess.CompletedProcess(command, 0, stdout=output, stderr="")

    def append_probe(self, address):
        with open(self.path, "a") as handle:
            handle.write(f"x TS h [x] 21,,,trk,vtnet1,match,block,in,4,0x0,,64,1,0,DF,6,tcp,60,{address},192.0.2.1,54321,23,0,S,,\n")

    def test_new_offender_is_blocked_without_waiting_for_maintenance(self):
        with patch("builtins.print"):
            self.runtime.step()
            self.runner.reset_mock()
            self.append_probe("203.0.113.7")
            self.clock.return_value = 1
            self.wall.return_value = 1001
            self.assertTrue(self.runtime.step())
        self.assertIn("203.0.113.7", self.tables[self.cfg.pf_table])
        self.assertEqual(self.runner.call_count, 2)
        self.assertTrue(all("-v" not in call.args[0] for call in self.runner.call_args_list))
        self.assertEqual(self.runtime.next_maintenance, 60)
        self.clock.return_value = 2
        self.runner.reset_mock()
        self.assertFalse(self.runtime.step())
        self.runner.assert_not_called()

    def test_backlog_is_processed_in_bounded_batches_without_new_input(self):
        with patch("builtins.print"):
            self.runtime.step()
            for address in ("203.0.113.7", "203.0.113.8", "203.0.113.9"):
                self.append_probe(address)
            with patch.object(ingest, "MAX_LINES", 1):
                for clock in range(1, 4):
                    self.clock.return_value = clock
                    self.wall.return_value = 1000 + clock
                    self.assertTrue(self.runtime.step())
                    self.assertEqual(len(self.tables[self.cfg.pf_table]), clock)
        self.assertFalse(self.runtime.backlog)
        self.assertEqual(int(store.gs(self.runtime.connection, "fw_offset_backlog")), 0)

    def test_real_daemon_detects_input_and_exits_cleanly_on_sigterm(self):
        configuration = dict(self.cfg.raw, dry_run=True)
        with open(os.path.join(self.directory.name, "config.json"), "w") as handle:
            json.dump(configuration, handle)
        program = (f"import sys; sys.path.insert(0, {os.path.dirname(engine.__file__)!r}); "
                   f"import engine; engine.BASE = {self.directory.name!r}; "
                   "sys.argv = ['engine.py', '--daemon']; engine.cli()")
        process = subprocess.Popen([sys.executable, "-u", "-c", program], stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, text=True)
        lines = queue.Queue()

        def capture_output():
            for line in process.stdout:
                lines.put(line)

        reader = threading.Thread(target=capture_output, daemon=True)
        reader.start()
        try:
            self.assertIn("service started:", lines.get(timeout=5))
            self.assertIn("ingested fw=0", lines.get(timeout=5))
            self.append_probe("203.0.113.7")
            self.assertIn("fast bans=1", lines.get(timeout=5))
            process.terminate()
            self.assertEqual(process.wait(timeout=5), 0)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            reader.join(timeout=5)
            process.stdout.close()


class FileNotifications(unittest.TestCase):
    @unittest.skipUnless(hasattr(select, "kqueue"), "kqueue is BSD-specific")
    def test_native_notifications_detect_appends_and_rotated_files(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "filter.log")
            with open(path, "w") as handle:
                handle.write("")
            watcher = engine.FileWatcher()
            self.addCleanup(watcher.close)
            watcher.watch([path])
            with open(path, "a") as handle:
                handle.write("first event\n")
            self.assertTrue(watcher.wait(0.1, threading.Event()))
            os.rename(path, path + ".old")
            with open(path, "w") as handle:
                handle.write("new file\n")
            watcher.watch([path])
            with open(path, "a") as handle:
                handle.write("second event\n")
            self.assertTrue(watcher.wait(0.1, threading.Event()))

    def test_platform_fallback_waits_without_busy_polling(self):
        with patch.object(engine.select, "kqueue", None, create=True):
            watcher = engine.FileWatcher()
        self.addCleanup(watcher.close)
        stop = threading.Event()
        with patch.object(stop, "wait", return_value=False) as wait:
            self.assertFalse(watcher.wait(1, stop))
        wait.assert_called_once_with(1)

    def test_service_releases_resources_when_stopped(self):
        stop = threading.Event()
        with patch("engine.Runtime") as runtime_factory, patch("engine.FileWatcher") as watcher_factory, \
            patch("builtins.print"):
            runtime = runtime_factory.return_value
            runtime.paths = []
            runtime.next_batch = 0
            runtime.step.side_effect = stop.set
            engine.serve(stop=stop)
        runtime.close.assert_called_once()
        watcher_factory.return_value.close.assert_called_once()


class Blackhole(unittest.TestCase):
    def _insert(self, c, ip, ban, now, bh_until):
        c.execute("INSERT INTO offenders VALUES(?,?,?,?,?,?,?,?,?,?)",
                  (ip, 100, now - 10, now, ban, now, 0, 0, "", bh_until))

    def test_entry_then_release(self):
        cfg = make_cfg(action="tarpit", tarpit_ip="10.66.66.10",
                       post_max_action="blackhole", blackhole_hours=12,
                       blackhole_decay=7200, max_ban_secs=100000)
        self.assertTrue(cfg.blackhole_on)
        c = store.db(cfg)
        now = 1_000_000
        self._insert(c, "203.0.113.10", cfg.maxban, now, 0)       # maxed, not yet blackholed
        store.decay_pass(cfg, c, now)
        bh = c.execute("SELECT blackhole_until FROM offenders WHERE ip=?", ("203.0.113.10",)).fetchone()[0]
        self.assertEqual(bh, now + 12 * 3600)                     # parked in the hole for 12h
        store.decay_pass(cfg, c, now + 12 * 3600 + 1)             # window elapsed
        bh2 = c.execute("SELECT blackhole_until FROM offenders WHERE ip=?", ("203.0.113.10",)).fetchone()[0]
        self.assertEqual(bh2, 0)                                  # released back to the tarpit

    def test_enforce_routes_across_two_tables(self):
        cfg = make_cfg(action="tarpit", tarpit_ip="10.66.66.10", post_max_action="blackhole", dry_run=True)
        c = store.db(cfg)
        now = 2_000_000
        self._insert(c, "203.0.113.20", 500.0, now, now + 3600)   # blackholed -> drop set
        self._insert(c, "203.0.113.21", 500.0, now, 0)            # normal -> tarpit set
        active, drop_set, v6, mode = enforce.enforce(cfg, c, now)
        self.assertEqual(mode, "DRY-RUN")
        self.assertIn("203.0.113.20", drop_set)
        self.assertNotIn("203.0.113.21", drop_set)
        self.assertEqual(set(active), {"203.0.113.20", "203.0.113.21"})


class IngestBudgets(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = os.path.join(self.directory.name, "filter.log")
        self.cfg = make_cfg(fwlog=self.path, wan_if="vtnet1")
        self.connection = store.db(self.cfg)
        self.addCleanup(self.connection.close)
        self.lines = [
            f"x TS h [x] 21,,,trk,vtnet1,match,block,in,4,0x0,,64,1,0,DF,6,tcp,60,203.0.113.{index},192.0.2.1,54321,23,0,S,,\n"
            for index in range(1, 4)
        ]

    def test_line_budget_resumes_without_losing_or_replaying_hits(self):
        with open(self.path, "w") as handle:
            handle.writelines(self.lines)
        with patch.object(ingest, "MAX_LINES", 2, create=True):
            self.assertEqual(ingest.ingest_fwlog(self.cfg, self.connection, 1000), 2)
            self.assertEqual(ingest.ingest_fwlog(self.cfg, self.connection, 1000), 1)
            self.assertEqual(ingest.ingest_fwlog(self.cfg, self.connection, 1000), 0)
        self.assertEqual(self.connection.execute("SELECT SUM(hits) FROM offenders").fetchone()[0], 3)
        self.assertEqual(int(store.gs(self.connection, "fw_offset")), os.path.getsize(self.path))

    def test_partial_line_is_not_consumed_before_newline_arrives(self):
        with open(self.path, "w") as handle:
            handle.write(self.lines[0].rstrip("\n"))
        self.assertEqual(ingest.ingest_fwlog(self.cfg, self.connection, 1000), 0)
        self.assertEqual(int(store.gs(self.connection, "fw_offset", "0")), 0)
        with open(self.path, "a") as handle:
            handle.write("\n")
        self.assertEqual(ingest.ingest_fwlog(self.cfg, self.connection, 1001), 1)
        self.assertEqual(ingest.ingest_fwlog(self.cfg, self.connection, 1002), 0)

    def test_identical_events_are_batched_and_new_bans_are_reported(self):
        with open(self.path, "w") as handle:
            handle.writelines([self.lines[0]] * 100)
        pending = set()
        self.assertEqual(ingest.ingest_fwlog(self.cfg, self.connection, 1000, pending), 100)
        self.assertEqual(pending, {"203.0.113.1"})
        self.assertEqual(self.connection.execute("SELECT COUNT(*),SUM(hits) FROM events").fetchone(), (1, 100))
        self.assertEqual(self.connection.execute("SELECT hits,last_seen FROM offenders").fetchone(), (100, 1000))
        with open(self.path, "a") as handle:
            handle.write(self.lines[0])
        pending.clear()
        self.assertEqual(ingest.ingest_fwlog(self.cfg, self.connection, 1001, pending), 1)
        self.assertEqual(pending, set())

    def test_rotated_larger_file_starts_at_its_beginning(self):
        with open(self.path, "w") as handle:
            handle.write(self.lines[0])
        self.assertEqual(ingest.ingest_fwlog(self.cfg, self.connection, 1000), 1)
        os.rename(self.path, self.path + ".old")
        with open(self.path, "w") as handle:
            handle.writelines(self.lines)
        self.assertEqual(ingest.ingest_fwlog(self.cfg, self.connection, 1001), 3)
        self.assertEqual(self.connection.execute("SELECT SUM(hits) FROM offenders").fetchone()[0], 4)

    def test_missing_log_does_not_leave_an_actionable_backlog(self):
        with open(self.path, "w") as handle:
            handle.writelines(self.lines)
        with patch.object(ingest, "MAX_LINES", 1):
            self.assertEqual(ingest.ingest_fwlog(self.cfg, self.connection, 1000), 1)
        os.unlink(self.path)
        self.assertEqual(ingest.ingest_fwlog(self.cfg, self.connection, 1001), 0)
        self.assertEqual(store.gs(self.connection, "fw_offset_pending"), "0")
        self.assertEqual(store.gs(self.connection, "fw_offset_backlog"), "0")

    def test_grace_threshold_is_preserved_in_fast_detection(self):
        self.cfg = make_cfg(fwlog=self.path, wan_if="vtnet1", grace_hits=3)
        with open(self.path, "w") as handle:
            handle.writelines([self.lines[0]] * 2)
        pending = set()
        self.assertEqual(ingest.ingest_fwlog(self.cfg, self.connection, 1000, pending), 2)
        self.assertEqual(pending, set())
        with open(self.path, "a") as handle:
            handle.write(self.lines[0])
        self.assertEqual(ingest.ingest_fwlog(self.cfg, self.connection, 1001, pending), 1)
        self.assertEqual(pending, {"203.0.113.1"})

    def test_distinct_timestamps_are_not_merged(self):
        with open(self.path, "w") as handle:
            handle.write(self.lines[0].replace("x TS ", "x 2026-11-04T10:00:00+00:00 "))
            handle.write(self.lines[0].replace("x TS ", "x 2026-11-04T10:00:01+00:00 "))
        self.assertEqual(ingest.ingest_fwlog(self.cfg, self.connection, 1000), 2)
        rows = self.connection.execute("SELECT ts,hits FROM events ORDER BY ts").fetchall()
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1][0] - rows[0][0], 1)
        self.assertEqual([row[1] for row in rows], [1, 1])

    def test_byte_budget_stops_between_records(self):
        with open(self.path, "w") as handle:
            handle.writelines(self.lines)
        with patch.object(ingest, "MAX_BYTES", len(self.lines[0].encode()) + 5):
            self.assertEqual(ingest.ingest_fwlog(self.cfg, self.connection, 1000), 1)
            self.assertGreater(int(store.gs(self.connection, "fw_offset_backlog")), 0)
            self.assertEqual(ingest.ingest_fwlog(self.cfg, self.connection, 1001), 1)
            self.assertEqual(ingest.ingest_fwlog(self.cfg, self.connection, 1002), 1)
        self.assertEqual(int(store.gs(self.connection, "fw_offset_backlog")), 0)

    def test_time_budget_yields_before_reading_the_whole_file(self):
        with open(self.path, "w") as handle:
            handle.writelines(self.lines)
        with patch("proban.ingest.time.monotonic", side_effect=[0, 0, 1]):
            self.assertEqual(ingest.ingest_fwlog(self.cfg, self.connection, 1000), 1)
        self.assertEqual(ingest.ingest_fwlog(self.cfg, self.connection, 1001), 2)

    def test_oversized_record_does_not_stall_following_records(self):
        with open(self.path, "w") as handle:
            handle.write("x" * 2000 + "\n" + self.lines[0])
        with patch.object(ingest, "MAX_LINE_BYTES", len(self.lines[0]) + 1), \
                patch.object(ingest, "MAX_BYTES", 256):
            hits = sum(ingest.ingest_fwlog(self.cfg, self.connection, 1000) for cycle in range(20))
        self.assertEqual(hits, 1)
        self.assertEqual(int(store.gs(self.connection, "fw_offset_oversized")), 1)
        self.assertEqual(int(store.gs(self.connection, "fw_offset_backlog")), 0)

    def test_cursor_and_hits_roll_back_together(self):
        with open(self.path, "w") as handle:
            handle.writelines(self.lines)
        self.connection.commit()
        with self.assertRaises(RuntimeError):
            with self.connection:
                ingest.ingest_fwlog(self.cfg, self.connection, 1000)
                raise RuntimeError("failed enforcement")
        self.assertEqual(self.connection.execute("SELECT COUNT(*) FROM offenders").fetchone()[0], 0)
        self.assertEqual(store.gs(self.connection, "fw_offset"), "")
        self.assertEqual(ingest.ingest_fwlog(self.cfg, self.connection, 1001), 3)

    def test_suricata_uses_the_same_budget_and_ignores_invalid_envelopes(self):
        self.cfg.eve = self.path
        records = [[], {"event_type": "alert", "src_ip": "203.0.113.1", "alert": None},
                   {"event_type": "alert", "src_ip": "203.0.113.2", "alert": {"signature": "test"}}]
        with open(self.path, "w") as handle:
            handle.writelines(json.dumps(record) + "\n" for record in records)
        with patch.object(ingest, "MAX_LINES", 2):
            self.assertEqual(ingest.ingest_suricata(self.cfg, self.connection, 1000), 0)
            self.assertEqual(ingest.ingest_suricata(self.cfg, self.connection, 1001), 1)


class IngestV6(unittest.TestCase):
    """IPv6 filter-log parsing: v6 shifts every field after ipversion.
    Supports block (probes) and pass,in (tarpit knocks) when v6 tarpit target is configured.
    Also tests protected_ports and stricter target/port knock matching for both v4/v6.
    """

    def _cfg_with_log(self, csv_lines, **overrides):
        tmp = tempfile.mkdtemp(prefix="proban_test_")
        path = os.path.join(tmp, "filter.log")
        with open(path, "w") as f:
            for csv in csv_lines:
                f.write("x TS h [x] " + csv + "\n")   # "] " + CSV is what the engine parses
        return make_cfg(fwlog=path, wan_if="vtnet1", **overrides)

    def test_v6_syn_is_recorded(self):
        v6syn = "21,,,trk,vtnet1,match,block,in,6,0x00,0x00000,64,tcp,6,60,2001:db8:bad::1,2601:0:0::1,44321,23,40,S,,"
        cfg = self._cfg_with_log([v6syn])
        c = store.db(cfg)
        self.assertEqual(ingest.ingest_fwlog(cfg, c, 1000), 1)
        row = c.execute("SELECT ban_secs FROM offenders WHERE ip=?", ("2001:db8:bad::1",)).fetchone()
        self.assertIsNotNone(row)
        self.assertGreater(row[0], 0)

    def test_icmpv6_is_ignored(self):
        ra = "21,,,trk,vtnet1,match,pass,in,6,0x00,0x00000,255,ipv6-icmp,58,32,fe80::21c:73ff:fe00:99,fe80::be24:11ff:fe70:269a,datalength=32"
        cfg = self._cfg_with_log([ra])
        c = store.db(cfg)
        self.assertEqual(ingest.ingest_fwlog(cfg, c, 1000), 0)
        self.assertIsNone(c.execute("SELECT 1 FROM offenders").fetchone())

    def test_v6_linklocal_is_safe(self):
        ll = "21,,,trk,vtnet1,match,block,in,6,0x00,0x00000,64,tcp,6,60,fe80::dead,2601:0:0::1,44321,23,40,S,,"
        cfg = self._cfg_with_log([ll])
        c = store.db(cfg)
        self.assertEqual(ingest.ingest_fwlog(cfg, c, 1000), 0)

    def test_protected_ports_skipped(self):
        # pass,in that would normally be a tarpit knock, but port is protected
        knock_line = "21,,,trk,vtnet1,match,pass,in,4,0x0,,64,1,0,DF,6,tcp,60,203.0.113.99,10.66.66.10,54321,443,0,S,,"
        cfg = self._cfg_with_log([knock_line], action="tarpit", tarpit_ip="10.66.66.10", tarpit_ports="443", protected_ports="443")
        c = store.db(cfg)
        self.assertEqual(ingest.ingest_fwlog(cfg, c, 1000), 0)
        self.assertIsNone(c.execute("SELECT 1 FROM offenders").fetchone())

    def test_knock_only_on_matching_tarpit_port_and_target(self):
        # pass,in on tarpit port + target -> knock
        good_knock = "21,,,trk,vtnet1,match,pass,in,4,0x0,,64,1,0,DF,6,tcp,60,203.0.113.77,10.66.66.10,12345,443,0,S,,"
        cfg = self._cfg_with_log([good_knock], action="tarpit", tarpit_ip="10.66.66.10", tarpit_ports="443")
        c = store.db(cfg)
        self.assertEqual(ingest.ingest_fwlog(cfg, c, 1000), 1)
        row = c.execute("SELECT reasons FROM offenders").fetchone()
        self.assertIn("tarpit knock", row[0])

        # different target -> not knock
        bad_target = "21,,,trk,vtnet1,match,pass,in,4,0x0,,64,1,0,DF,6,tcp,60,203.0.113.77,10.0.0.1,12345,443,0,S,,"
        cfg = self._cfg_with_log([bad_target], action="tarpit", tarpit_ip="10.66.66.10", tarpit_ports="443")
        c = store.db(cfg)
        self.assertEqual(ingest.ingest_fwlog(cfg, c, 1000), 0)

        # different port -> not knock (when ports specified)
        bad_port = "21,,,trk,vtnet1,match,pass,in,4,0x0,,64,1,0,DF,6,tcp,60,203.0.113.77,10.66.66.10,12345,80,0,S,,"
        cfg = self._cfg_with_log([bad_port], action="tarpit", tarpit_ip="10.66.66.10", tarpit_ports="443")
        c = store.db(cfg)
        self.assertEqual(ingest.ingest_fwlog(cfg, c, 1000), 0)

    def test_protected_port_skips_probe(self):
        probe_line = "21,,,trk,vtnet1,match,block,in,4,0x0,,64,1,0,DF,6,tcp,60,203.0.113.88,1.2.3.4,54321,443,0,S,,"
        cfg = self._cfg_with_log([probe_line], protected_ports="443")
        c = store.db(cfg)
        self.assertEqual(ingest.ingest_fwlog(cfg, c, 1000), 0)

    def test_v6_knock_with_protected_and_target(self):
        # v6 pass,in to tarpit target on protected port -> skipped
        v6_knock = "21,,,trk,vtnet1,match,pass,in,6,0x00,0x00000,64,tcp,6,60,2001:db8:bad::99,fd00:66::10,54321,443,40,S,,"
        cfg = self._cfg_with_log([v6_knock], action="tarpit", tarpit_ip="10.66.66.10", tarpit_ip6="fd00:66::10", tarpit_ports="443", protected_ports="443")
        c = store.db(cfg)
        self.assertEqual(ingest.ingest_fwlog(cfg, c, 1000), 0)

        # v6 knock on matching target and port (not protected)
        good_v6 = "21,,,trk,vtnet1,match,pass,in,6,0x00,0x00000,64,tcp,6,60,2001:db8:bad::77,fd00:66::10,12345,443,40,S,,"
        cfg = self._cfg_with_log([good_v6], action="tarpit", tarpit_ip="10.66.66.10", tarpit_ip6="fd00:66::10", tarpit_ports="443")
        c = store.db(cfg)
        self.assertEqual(ingest.ingest_fwlog(cfg, c, 1000), 1)
        row = c.execute("SELECT reasons FROM offenders").fetchone()
        self.assertIn("tarpit knock", row[0])

    def test_enforce_routes_v6_to_block6_set(self):
        cfg = make_cfg()
        c = store.db(cfg)
        now = 3_000_000
        c.execute("INSERT INTO offenders VALUES(?,?,?,?,?,?,?,?,?,?)",
                  ("2001:db8:bad::9", 5, now, now, 500.0, now, 0, 2, "", 0))   # IPv6
        c.execute("INSERT INTO offenders VALUES(?,?,?,?,?,?,?,?,?,?)",
                  ("203.0.113.30", 5, now, now, 500.0, now, 0, 2, "", 0))       # IPv4
        active, drop_set, v6, mode = enforce.enforce(cfg, c, now)
        self.assertIn("2001:db8:bad::9", v6)
        self.assertNotIn("203.0.113.30", v6)
        self.assertEqual(set(active), {"2001:db8:bad::9", "203.0.113.30"})


class V6Routing(unittest.TestCase):
    """enforce() gives IPv6 the same tarpit/blackhole treatment as v4 once a v6
    tarpit target is set, and applies /64 aggregation to the pushed sets."""

    def _ins(self, c, ip, now, bh_until):
        c.execute("INSERT INTO offenders VALUES(?,?,?,?,?,?,?,?,?,?)",
                  (ip, 5, now, now, 500.0, now, 0, 5, "", bh_until))

    def test_v6_tarpit_and_blackhole_split(self):
        cfg = make_cfg(action="tarpit", tarpit_ip="10.66.66.10", tarpit_ip6="fd00:66::10",
                       post_max_action="blackhole", v6_aggregate=4, dry_run=True)
        self.assertTrue(cfg.blackhole_on)
        c = store.db(cfg)
        now = 4_000_000
        self._ins(c, "2001:db8:c::1", now, now + 3600)             # blackholed -> drop set
        self._ins(c, "2001:db8:c::2", now, 0)                      # normal -> tarpit set
        active, dropped, v6, mode = enforce.enforce(cfg, c, now)
        self.assertIn("2001:db8:c::1", dropped)                    # v6 blackhole now works (parity)
        self.assertNotIn("2001:db8:c::2", dropped)
        self.assertIn("2001:db8:c::2", v6)

    def test_v6_enforce_aggregates_to_64(self):
        cfg = make_cfg(action="tarpit", tarpit_ip="10.66.66.10", tarpit_ip6="fd00:66::10",
                       v6_aggregate=3, dry_run=True)
        c = store.db(cfg)
        now = 5_000_000
        for i in range(1, 4):
            self._ins(c, "2001:db8:d::%d" % i, now, 0)             # 3 distinct in one /64
        active, dropped, v6, mode = enforce.enforce(cfg, c, now)
        self.assertIn("2001:db8:d::/64", v6)                       # collapsed to the /64
        self.assertNotIn("2001:db8:d::1", v6)

    def test_block_only_when_no_v6_target(self):
        cfg = make_cfg(action="tarpit", tarpit_ip="10.66.66.10", v6_aggregate=4, dry_run=True)  # no tarpit_ip6
        c = store.db(cfg)
        now = 6_000_000
        self._ins(c, "2001:db8:e::1", now, now + 3600)             # bh set, but v6 tarpit is off
        active, dropped, v6, mode = enforce.enforce(cfg, c, now)
        self.assertIn("2001:db8:e::1", v6)                         # falls back to the block set
        self.assertNotIn("2001:db8:e::1", dropped)                 # not split into a drop set


class LogResolution(unittest.TestCase):
    """ingest.resolve_log: survive the window where OPNsense's hourly `syslog archive`
    cron has not yet (re)created /var/log/<subject>/latest.log by reading the newest
    dated file directly, the same target log_archive/read_log.py resolve to."""

    def _filterdir(self):
        root = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(root, ignore_errors=True))
        directory = os.path.join(root, "filter")
        os.makedirs(directory)
        return directory

    def test_missing_latest_falls_back_to_newest_dated_file(self):
        directory = self._filterdir()
        for name in ("filter_20261107.log", "filter_20261108.0001.log", "filter_20261108.log"):
            open(os.path.join(directory, name), "w").close()
        resolved = ingest.resolve_log(os.path.join(directory, "latest.log"))
        self.assertEqual(os.path.basename(resolved), "filter_20261108.log")   # newest date, live file over rotated .SEQ

    def test_existing_latest_is_used_unchanged(self):
        directory = self._filterdir()
        open(os.path.join(directory, "filter_20261108.log"), "w").close()
        latest = os.path.join(directory, "latest.log")
        open(latest, "w").close()                                             # stand in for the symlink
        self.assertEqual(ingest.resolve_log(latest), latest)

    def test_non_latest_paths_are_returned_unchanged_even_when_missing(self):
        missing_eve = os.path.join(self._filterdir(), "..", "suricata", "eve.json")
        self.assertEqual(ingest.resolve_log(missing_eve), missing_eve)

    def test_no_dated_files_returns_the_original_path(self):
        latest = os.path.join(self._filterdir(), "latest.log")
        self.assertEqual(ingest.resolve_log(latest), latest)

    def test_unrelated_filenames_are_ignored(self):
        directory = self._filterdir()
        for name in ("filter_2026.log", "notfilter_20261108.log", "filter_20261108.txt"):
            open(os.path.join(directory, name), "w").close()
        latest = os.path.join(directory, "latest.log")
        self.assertEqual(ingest.resolve_log(latest), latest)


class WanInterfaces(unittest.TestCase):
    """Which filter-log interfaces the engine reads (wan.json from the firewall hook, or the
    pre-0.1.8 wan_if), per-interface blocked-traffic activity, and the warning that keeps a
    wrong WAN choice from failing silently (issue #14)."""

    WATCH = {"mode": "auto", "interfaces": ["wan", "opt5"], "devices": ["igc0", "ue0"],
             "all": [{"name": "wan", "descr": "WAN", "device": "igc0"},
                     {"name": "lan", "descr": "LAN", "device": "igc1"},
                     {"name": "opt5", "descr": "Starlink", "device": "ue0"},
                     {"name": "opt7", "descr": "DMZ", "device": "vlan0.66"}]}

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = os.path.join(self.directory.name, "filter.log")
        self.cfg = make_cfg(fwlog=self.path, wan_if="", wan=self.WATCH)
        self.connection = store.db(self.cfg)
        self.addCleanup(self.connection.close)

    @staticmethod
    def line(device, source="203.0.113.5", action="block"):
        return (f"x TS h [x] 21,,,trk,{device},match,{action},in,4,0x0,,64,1,0,DF,6,tcp,60,"
                f"{source},192.0.2.1,54321,23,0,S,,\n")

    def write(self, *lines):
        with open(self.path, "a") as handle:
            handle.writelines(lines)

    def test_load_reads_wan_json_next_to_config_json(self):
        with open(os.path.join(self.directory.name, "config.json"), "w") as handle:
            json.dump({"wan_if": "old0"}, handle)
        self.assertEqual(config.load(self.directory.name).wan_devices, frozenset({"old0"}))
        with open(os.path.join(self.directory.name, "wan.json"), "w") as handle:
            json.dump(self.WATCH, handle)
        cfg = config.load(self.directory.name)
        self.assertEqual(cfg.wan_devices, frozenset({"igc0", "ue0"}))
        self.assertEqual((cfg.wan_source, cfg.wan_mode), ("watch", "auto"))
        self.assertEqual(config.wan_label(cfg, "ue0"), "Starlink (ue0)")
        self.assertEqual(config.wan_label(cfg, "em9"), "em9")

    def test_without_wan_json_the_old_device_setting_still_works(self):
        cfg = make_cfg(wan_if="vtnet1")
        self.assertEqual((cfg.wan_devices, cfg.wan_source), (frozenset({"vtnet1"}), "legacy"))
        cfg = make_cfg(wan_if="")
        self.assertEqual((cfg.wan_devices, cfg.wan_source), (frozenset(), "none"))
        cfg = make_cfg(wan_if="vtnet1", wan={"mode": "manual", "devices": []})
        self.assertEqual((cfg.wan_devices, cfg.wan_source, cfg.wan_mode), (frozenset(), "watch", "manual"))

    def test_every_watched_interface_is_read_and_others_are_not(self):
        self.write(self.line("igc0", "203.0.113.5"), self.line("ue0", "203.0.113.6"),
                   self.line("igc1", "203.0.113.7"))
        self.assertEqual(ingest.ingest_fwlog(self.cfg, self.connection, 1000), 2)
        offenders = dict(self.connection.execute("SELECT ip, hits FROM offenders"))
        self.assertEqual(offenders, {"203.0.113.5": 1, "203.0.113.6": 1})
        reasons = {row[0] for row in self.connection.execute("SELECT reason FROM events")}
        self.assertTrue(any("blocked on ue0" in reason for reason in reasons), reasons)

    def test_activity_counts_blocked_internet_traffic_on_every_interface(self):
        self.write(self.line("igc0"), self.line("igc1"), self.line("igc1"),
                   self.line("igc1", source="192.168.1.20"),          # private: not internet traffic
                   self.line("igc1", action="pass"))                  # passed: not blocked
        ingest.ingest_fwlog(self.cfg, self.connection, 1000)
        self.assertEqual(ingest.hourly_activity(self.connection, 1000), {"igc0": 1, "igc1": 2})
        stored = json.loads(store.gs(self.connection, "iface_activity"))
        self.assertEqual(stored["igc1"]["last"], 1000)

    def test_activity_is_bucketed_and_forgotten_after_an_hour(self):
        ingest.record_activity(self.connection, {"igc0": 3}, 1000)
        ingest.record_activity(self.connection, {"igc0": 2}, 1000 + ingest.ACTIVITY_BUCKET)
        self.assertEqual(ingest.hourly_activity(self.connection, 1000 + ingest.ACTIVITY_BUCKET), {"igc0": 5})
        later = 1000 + ingest.ACTIVITY_KEEP + ingest.ACTIVITY_BUCKET
        self.assertEqual(ingest.hourly_activity(self.connection, later), {"igc0": 2})
        ingest.record_activity(self.connection, {"igc1": 1}, later + ingest.ACTIVITY_KEEP)
        self.assertEqual(set(json.loads(store.gs(self.connection, "iface_activity"))), {"igc1"})

    def test_no_warning_while_watched_interfaces_see_traffic_or_nothing_is_seen(self):
        self.assertEqual(ingest.wan_warning(self.cfg, 1000, self.connection), "")
        ingest.record_activity(self.connection, {"ue0": 1, "igc1": 500}, 1000)
        self.assertEqual(ingest.wan_warning(self.cfg, 1000, self.connection), "")

    def test_warns_when_blocked_traffic_arrives_only_on_an_unwatched_interface(self):
        ingest.record_activity(self.connection, {"igc1": ingest.WAN_WARN_MIN - 1}, 1000)
        self.assertEqual(ingest.wan_warning(self.cfg, 1000, self.connection), "")
        ingest.record_activity(self.connection, {"igc1": 1, "vlan0.66": 40}, 1000)
        warning = ingest.wan_warning(self.cfg, 1000, self.connection)
        self.assertIn("DMZ (vlan0.66) (40 packets in the last hour)", warning)
        self.assertIn("watching Starlink (ue0), WAN (igc0)", warning)
        self.assertIn("Settings → WAN interfaces", warning)

    def test_warns_when_there_is_nothing_to_watch(self):
        none = make_cfg(wan_if="")
        self.assertIn("doesn't know which interface", ingest.wan_warning(none, 1000, self.connection))
        manual = make_cfg(wan={"mode": "manual", "devices": []})
        self.assertIn("No WAN interface is selected", ingest.wan_warning(manual, 1000, self.connection))
        automatic = make_cfg(wan={"mode": "auto", "devices": []})
        self.assertIn("found no internet-facing interface", ingest.wan_warning(automatic, 1000, self.connection))
        off = make_cfg(wan_if="", sources={"firewall": False, "suricata": True})
        self.assertEqual(ingest.wan_warning(off, 1000, self.connection), "")

    def test_maintenance_stores_the_warning_for_the_dashboard(self):
        cfg = make_cfg(fwlog=self.path, wan_if="", wan=self.WATCH, sources={"firewall": True, "suricata": False})
        self.write(*[self.line("igc1")] * 12)
        with patch("proban.enforce.subprocess.run",
                   return_value=subprocess.CompletedProcess([], 0, stdout="", stderr="")), \
                patch("builtins.print"):
            engine.run_cycle(cfg, self.connection)
        self.assertIn("LAN (igc1)", store.gs(self.connection, "wan_warning"))


if __name__ == "__main__":
    unittest.main(verbosity=2)

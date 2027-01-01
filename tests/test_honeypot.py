"""Tests for the honeypot's logic. Run: python3 -m unittest discover tests"""
import asyncio
import csv
import http.client
import http.server
import io
import json
import os
import smtplib
import socket
import ssl
import struct
import sys
import re
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
TEMP = Path(tempfile.mkdtemp())
os.environ.update(HP_STATE=str(TEMP / "state"), HP_RUN=str(TEMP / "run"))
sys.path.insert(0, str(ROOT / "src"))

import alerter, checkin, common, configure, counter, decoy, devicepage, devices, email_setup, inventory, mail, muted, report  # noqa: E402
import scanwatch, signinwatch, sweep, viewer  # noqa: E402

for name in ("decoy", "scan", "signin", "alert", "viewer", "inventory", "count"):
    (common.STATE / name).mkdir(parents=True)
    (common.RUN / f"honeypot-{name}").mkdir(parents=True)


class FakeLog:
    def __init__(self):
        self.events = []

    def write(self, kind, source, **details):
        self.events.append({"time": 1000, "kind": kind, "source": source, **details})

    def kinds(self):
        return [e["kind"] for e in self.events]


class DecoyTest(unittest.IsolatedAsyncioTestCase):
    PERSONA = {"name": "nas-test", "ssh": "OpenSSH_9.2p1", "color": "#000000"}

    async def talk(self, port, data, hang_up=True):
        """Run one conversation and return (reply, events)."""
        log = FakeLog()
        d = decoy.Decoy(self.PERSONA, decoy.Recorder(log))
        server = await asyncio.start_server(
            lambda r, w: d.serve(port, r, w), "127.0.0.1", 0, limit=decoy.MAX_LINE)
        reader, writer = await asyncio.open_connection(*server.sockets[0].getsockname())
        writer.write(data)
        if hang_up:
            writer.write_eof()
        reply = await asyncio.wait_for(reader.read(), 5)
        writer.close()
        await asyncio.sleep(0.05)
        server.close()
        self.assertEqual((d.total, dict(d.open)), (0, {}))
        return reply, log.events

    async def test_logins_keep_username_and_password(self):
        form = b"username=bob&password=hunter2"
        cases = {
            21: b"USER bob\r\nPASS hunter2\r\nQUIT\r\n",
            23: b"\xff\xfd\x01bob\r\nhunter2\r\n",
            80: b"POST /login HTTP/1.1\r\nContent-Length: %d\r\n\r\n%s" % (len(form), form),
        }
        cases[5000] = cases[80]
        for port, data in cases.items():
            reply, events = await self.talk(port, data)
            self.assertEqual([e["kind"] for e in events], ["connect", "login"], port)
            self.assertEqual(events[1]["username"], "bob")
            self.assertEqual(events[1]["password"], "hunter2")
            self.assertIn(b"ncorrect", reply)

    async def test_username_is_kept_without_a_password(self):
        for port, data in {21: b"USER bob\r\n", 23: b"bob\r\n"}.items():
            _, events = await self.talk(port, data)
            self.assertEqual([e["kind"] for e in events], ["connect", "login"], port)
            self.assertEqual(events[1]["username"], "bob")
            self.assertNotIn("password", events[1])

    async def test_every_decoy_survives_junk(self):
        for port in common.DECOYS:
            for junk in (b"", b"\0" * 5000, os.urandom(3000), b"\n" * 100, b"A" * 100000):
                _, events = await self.talk(port, junk)
                self.assertEqual(events[0]["decoy"], common.DECOYS[port])

    async def test_remote_desktop_and_vnc(self):
        reply, events = await self.talk(3389, b"\x03\0\0\x20Cookie: mstshash=amy\r\n")
        self.assertEqual(len(reply), reply[3])
        self.assertEqual(events[1]["username"], "amy")
        reply, _ = await self.talk(5900, b"RFB 003.008\n\x02" + b"x" * 16)
        self.assertTrue(reply.startswith(b"RFB 003.008\n\x01\x02"))
        self.assertTrue(reply.endswith(b"Authentication failed"))

    async def test_secure_web_and_android_debugging(self):
        server = await asyncio.start_server(
            lambda r, w: decoy.Decoy(self.PERSONA, decoy.Recorder(FakeLog())).serve(443, r, w),
            "127.0.0.1", 0)
        with self.assertRaisesRegex(ssl.SSLError, "(?i)handshake.failure"):     # what a browser sees
            await asyncio.open_connection(*server.sockets[0].getsockname(),
                                          ssl=ssl._create_unverified_context())
        server.close()
        reply, events = await self.talk(5555, b"CNXN" + b"\0" * 20 + b"host::")
        command, kind, _, size, check, magic = struct.unpack("<6I", reply[:24])
        self.assertEqual((reply[:4], kind, size, check), (b"AUTH", 1, 20, sum(reply[24:])))
        self.assertEqual((len(reply), command ^ magic), (44, 0xffffffff))
        self.assertEqual([e["decoy"] for e in events], ["Android debugging"])

    async def test_a_silent_visitor_is_cut_off(self):
        old, decoy.SESSION_SECONDS = decoy.SESSION_SECONDS, 0.2
        try:
            await self.talk(22, b"", hang_up=False)
        finally:
            decoy.SESSION_SECONDS = old

    def test_flood_is_counted_not_listed(self):
        clock, log = [0], FakeLog()
        r = decoy.Recorder(log, lambda: clock[0])
        for _ in range(100):
            r.record("connect", "10.0.0.1", decoy="FTP")
        for i in range(1000):
            r.record("connect", f"10.1.{i // 250}.{i % 250}", decoy="FTP")
        self.assertEqual(len(log.events), decoy.EVENTS_TOTAL)
        clock[0] = 61
        r.roll()
        counts = {e["source"]: e["count"] for e in log.events if e["kind"] == "skipped"}
        self.assertEqual(counts, {"10.0.0.1": 70, "many addresses": 730})


class ScanTest(unittest.TestCase):
    def test_threshold_and_no_repeats(self):
        log = FakeLog()
        finder = scanwatch.ScanFinder(log)
        few = {("10.0.0.1", f"tcp/{p}") for p in range(1, 5)}
        finder.update(few)
        finder.update(few)
        self.assertEqual(log.kinds(), ["probe"])
        finder.update(few | {("10.0.0.1", "udp/5")})
        finder.update(few | {("10.0.0.1", "udp/5"), ("10.0.0.1", "tcp/6")})
        self.assertEqual(log.kinds(), ["probe", "scan"])
        finder.update(set())                    # an hour later, it starts afresh
        finder.update(few | {("10.0.0.1", "udp/5")})
        self.assertEqual(log.kinds(), ["probe", "scan", "scan"])

    def test_scan_is_not_hidden_by_many_single_attempts(self):
        log = FakeLog()
        noise = {(f"10.1.{i // 250}.{i % 250}", "tcp/9") for i in range(2000)}
        scanwatch.ScanFinder(log).update(noise | {("10.0.0.9", f"tcp/{p}") for p in range(9)})
        self.assertEqual((log.events[0]["kind"], log.events[0]["source"]), ("scan", "10.0.0.9"))
        self.assertEqual(len(log.events), scanwatch.MAX_EVENTS_PER_POLL)

    def test_mac_is_reported_and_a_new_one_is_noticed(self):
        log = FakeLog()
        finder = scanwatch.ScanFinder(log)
        tried = {("10.0.0.1", "tcp/21")}
        for macs in ({"aa"}, {"aa"}, {"aa", "bb"}, {"aa", "bb"}):
            finder.update(tried, {"10.0.0.1": macs})
        self.assertEqual([e["mac"] for e in log.events], ["aa", "aa, bb"])
        for i in range(50):                     # invented ones cannot fill the log
            finder.update(tried, {"10.0.0.1": {f"{n:02}" for n in range(i + 1)}})
        self.assertLess(len(log.events), 10)

    def test_firewall_lists_are_understood(self):
        # The shapes that "nft -j" and "ip -j" print.
        replies = {
            "mac4": {"nftables": [{"metainfo": {}}, {"set": {"name": "mac4", "elem": [
                {"elem": {"val": {"concat": ["10.0.0.5", "aa:aa:aa:aa:aa:aa"]}, "expires": 9}},
                {"elem": {"val": {"concat": ["10.9.0.5", "bb:bb:bb:bb:bb:bb"]}, "expires": 9}}]}}]},
            "mac6": {"nftables": [{"set": {"name": "mac6"}}]},
            "default": [{"dst": "default", "gateway": "10.0.0.1", "dev": "eth0"}],
            "show": [{"dst": "10.0.0.1", "lladdr": "bb:bb:bb:bb:bb:bb"}, {"dst": "10.0.0.7"}],
        }
        with mock.patch("subprocess.run", lambda command, **_: mock.Mock(
                stdout=json.dumps(replies[command[-1]]))):
            gateway = set()
            for _ in range(2):
                self.assertEqual(scanwatch.read_macs(gateway, [scanwatch.read_set(s) for s in scanwatch.MAC_SETS]), {
                    "10.0.0.5": {"aa:aa:aa:aa:aa:aa"},
                    "10.9.0.5": {"bb:bb:bb:bb:bb:bb (gateway's)"}})
                replies["show"] = []            # the cable drops, and it is forgotten

    def test_full_list_is_reported_once(self):
        log = FakeLog()
        finder = scanwatch.ScanFinder(log)
        for size in (10, 16000, 16384, 10):
            finder.check_space([size, 0])
        self.assertEqual(log.kinds(), ["flood"])

    def test_a_flood_of_mac_addresses_is_reported(self):
        log, lists = FakeLog(), dict.fromkeys(scanwatch.SETS + scanwatch.MAC_SETS, [])
        lists["mac4"] = [["10.0.0.1", f"{i:012x}"] for i in range(scanwatch.SET_SIZE)]
        with mock.patch.multiple(scanwatch, EventLog=lambda writer: mock.Mock(write=log.write), set_gate=mock.Mock(),
                                 read_set=lists.get, gateway_macs=set, beat=mock.Mock()), \
                mock.patch.object(scanwatch.time, "sleep", side_effect=KeyboardInterrupt):
            self.assertRaises(KeyboardInterrupt, scanwatch.main)
        self.assertEqual(log.kinds(), ["flood"])


class SignInTest(unittest.TestCase):
    @staticmethod
    def entry(message, at, boot="b1"):
        return json.dumps({"MESSAGE": message, "_BOOT_ID": boot, "__MONOTONIC_TIMESTAMP": str(at)})

    def test_each_real_sign_in_is_noted_once(self):
        yes = "Accepted publickey for pi from 10.0.0.5 port 42873 ssh2: ED25519 SHA256:abc"
        log = FakeLog()
        finder = signinwatch.SignInFinder(log, ["b1", 100])
        with mock.patch("signinwatch.ip_json", return_value=[{"dst": "10.0.0.5", "lladdr": "aa"}]):
            results = [finder.handle(self.entry(*e)) for e in (
                (yes, 100), (yes, 101), (yes, 101), ("Failed publickey for pi from 10.0.0.5 port 1 ssh2", 102),
                ("Invalid user Accepted publickey for x from 10.0.0.9 port 1 ssh2", 103), ([1, 2], 104),
                (yes, 5, "b2"),                             # after a restart the count starts again
                ("Accepted password for pi from 10.0.0.5 port 1 ssh2", 6, "b2"))]
        self.assertEqual(results, [False, True, False, False, False, False, True, True])
        self.assertEqual([(e["username"], e["key"], e["mac"]) for e in log.events],
                         [("pi", "SHA256:abc", "aa")] * 2 + [("pi", "password", "aa")])


class DeviceTest(unittest.TestCase):
    def test_only_plain_names_are_used(self):
        for answer, expected in (("TV.localdomain", "TV"), ("Mikes-iPad", "Mikes-iPad"), ("a b", None),
                                 ("x\nBcc: me", None), ("192", None), ("a" * 50, None), ("caf\u00e9", None)):
            with mock.patch("socket.gethostbyaddr", return_value=(answer, [], [])):
                self.assertEqual(devices.name("10.0.0.1"), expected)
        with mock.patch("socket.gethostbyaddr") as ask:
            for source in ("8.8.8.8", "fe80::1", "many addresses"):         # never looked up
                self.assertIsNone(devices.name(source))
            ask.assert_not_called()

    def test_a_slow_name_server_is_left_alone(self):
        self.addCleanup(setattr, devices, "resting_until", 0)
        with mock.patch("devices.time.monotonic", side_effect=[1000, 1010, 1010, 1020]), \
                mock.patch("socket.gethostbyaddr", side_effect=OSError) as ask:
            self.assertIsNone(devices.name("10.0.0.1"))
            self.assertIsNone(devices.name("10.0.0.2"))
        self.assertEqual(ask.call_count, 1)

    def test_network(self):
        links = [{"ifname": "eth0", "addr_info": [{"local": "10.0.1.5", "prefixlen": 24}]},
                 {"ifname": "hp-vlan20", "addr_info": [{"local": "10.0.2.5", "prefixlen": 24}]}]
        names = {"main": "Home", "20": "IoT"}
        with mock.patch("devices.ip_json", return_value=links):
            for source, yours, expected in (
                    ("10.0.1.9", names, "Home"), ("10.0.2.9", names, "IoT (VLAN 20)"), ("10.0.2.9", {}, "VLAN 20"),
                    ("10.0.1.9", {}, "the Pi's main network"), ("many addresses", names, "not known"),
                    ("10.0.3.9", names, "another one, reached through your gateway")):
                self.assertEqual(devices.network(source, yours), expected)
        with mock.patch("devices.ip_json", side_effect=OSError):
            self.assertEqual(devices.network("10.0.1.9", names), "not known")


class AlertTest(unittest.TestCase):
    def setUp(self):
        self.state = {}
        self.alerts = alerter.Alerts(self.state, ["10.0.0.99"])
        for function, answer in (("name", None), ("network", "Home")):      # no real lookups
            patch = mock.patch.object(devices, function, return_value=answer)
            setattr(self, function, patch.start())
            self.addCleanup(patch.stop)

    def touch(self, now, source="10.0.0.1", decoy="FTP"):
        self.alerts.handle({"time": now, "kind": "connect", "source": source, "decoy": decoy}, now)

    def titles(self):
        return [q["title"] for q in self.state["queue"]]

    def test_many_connections_make_one_alert_and_one_summary(self):
        self.touch(0)
        self.touch(1, decoy="VNC")
        self.alerts.tick(2)
        self.assertEqual(self.titles(), [])
        self.alerts.tick(11)
        for t in range(12, 112):
            self.touch(t)
            self.alerts.tick(t)
        self.assertEqual(self.titles(), ["Decoy touched by 10.0.0.1"])
        self.assertIn("connected to 2 decoys", self.state["queue"][0]["message"])
        self.assertIn("FTP, VNC", self.state["queue"][0]["message"])
        self.alerts.tick(901)
        self.assertEqual(self.titles(), ["Decoy touched by 10.0.0.1", "Still active: 10.0.0.1"])
        self.assertRegex(self.state["queue"][1]["message"], "More attempts +100 ")
        self.alerts.tick(901 + 1801)
        self.assertEqual(self.state["sources"], {})

    def test_scan_wording(self):
        scan = {"time": 0, "kind": "scan", "count": 9, "ports": []}
        self.alerts.handle({**scan, "source": "10.0.0.1"}, 0)
        self.touch(0, "10.0.0.2")
        self.alerts.handle({**scan, "source": "10.0.0.2"}, 0)
        self.assertIn("unconfirmed", self.state["queue"][0]["message"])
        self.assertNotIn("unconfirmed", self.state["queue"][1]["message"])

    def test_mac_is_in_the_alert(self):
        self.touch(0)
        self.alerts.handle({"time": 4, "kind": "probe", "source": "10.0.0.1", "mac": "aa"}, 4)
        self.alerts.tick(11)
        self.assertRegex(self.state["queue"][0]["message"], r"MAC address +aa\n")

    def test_alert_says_who_what_and_what_to_do(self):
        self.name.return_value = "Living-Room-TV"
        for now in (0, 86400 * 3):
            self.touch(now, decoy="Telnet")
            for _ in range(2):
                self.alerts.handle({"time": now, "kind": "login", "source": "10.0.0.1", "decoy": "Telnet",
                                    "username": "root", "password": "hunter2"}, now)
            self.alerts.tick(now + 11)
            self.alerts.tick(now + 1000)
        first, second = self.state["queue"]
        self.assertEqual(first["title"], "Decoy touched by Living-Room-TV")
        for expected in ("^Living-Room-TV connected to 1 decoy on", r"IP address +10.0.0.1\n", r"Network +Home\n",
                         r"Seen before +no, first alert", r"can\s+be\s+faked", r"Sign-in tried +yes, 2 times",
                         r"WHAT TO DO\n  1\. If you know"):
            self.assertRegex(first["message"], expected)
        self.assertNotRegex(first["message"], "root|hunter2")
        self.assertRegex(second["message"], r"Seen before +yes, first on")
        self.assertTrue(first["columns"])

    def test_not_alerted(self):
        self.touch(0, "10.0.0.99")
        self.alerts.handle({"time": 0, "kind": "probe", "source": "10.0.0.1"}, 0)
        self.alerts.tick(11)
        self.assertEqual(self.titles(), [])

    def test_real_sign_ins_are_never_held_back(self):
        def sign_in(now, key="k1"):
            self.alerts.handle({"time": now, "kind": "signin", "source": "10.0.0.99", "username": "pi",
                                "key": key, "mac": "aa"}, now)      # an ignored address
        for i in range(30):                                         # use up the hourly limit
            self.alerts.alert("x", 0, lambda: None)
        self.state["queue"].clear()
        sign_in(0), sign_in(1), sign_in(2), sign_in(3, "k2")
        self.assertEqual(self.titles(), ["SSH sign-in from 10.0.0.99"] * 2)
        self.assertRegex(self.state["queue"][0]["message"], r"MAC address +aa\n")
        self.assertNotRegex(self.state["queue"][0]["message"], "WHAT IT DID|k1")
        self.assertRegex(self.state["queue"][0]["message"], r"\n  When +\w+ \d+ \d+:\d+\n\nWHO")
        self.alerts.tick(604)
        self.assertEqual(self.titles()[2:], ["More SSH sign-ins"])
        self.assertRegex(self.state["queue"][2]["message"],
                         r"^10\.0\.0\.99 signed in to the Pi itself 2 more times[^$]*\n\nWHO\n[^$]*MAC address +aa\n[^$]*WHAT TO DO")
        self.assertNotIn("k1", self.state["queue"][2]["message"])
        self.assertEqual(self.state["signins"], {})

    def test_stopped_alerts(self):
        self.touch(0, "10.0.0.5")
        self.alerts.mute({"10.0.0.99": {}})                         # from ignore_sources: nothing to report
        self.assertEqual(self.titles(), [])
        for i in range(30):                                         # the hourly limit does not apply
            self.alerts.alert("x", 0, lambda: None)
        self.state["queue"].clear()
        self.alerts.mute({"10.0.0.99": {}, "10.0.0.5": {"time": 1, "mac": ""}})
        self.alerts.mute({"10.0.0.99": {}, "10.0.0.5": {"time": 1, "mac": ""}})     # reported once
        self.assertEqual(self.titles(), ["Alerts stopped for 10.0.0.5"])
        self.touch(5, "10.0.0.5")
        self.alerts.tick(11)                                        # nor the visit from just before
        self.assertEqual(len(self.titles()), 1)
        self.alerts.handle({"time": 12, "kind": "signin", "source": "10.0.0.5", "username": "pi", "key": "k"}, 12)
        self.assertEqual(self.titles()[1:], ["SSH sign-in from 10.0.0.5"])
        text = checkin.compose(self.state["tally"], {}, [], 100, 0, self.state["muted"])[1]
        self.assertRegex(text, r"Alerts stopped for +10\.0\.0\.5, 10\.0\.0\.99")
        self.name.return_value = "Office-Cam"
        self.alerts.mute({"10.0.0.99": {}})
        self.assertEqual(self.titles()[2:], ["Alerts restarted for Office-Cam"])
        self.state["hour"] = [0, 0]
        self.touch(4000, "10.0.0.5")
        self.alerts.tick(4011)
        self.assertEqual(self.titles()[3:], ["Decoy touched by Office-Cam"])

    def test_hourly_limit(self):
        for i in range(700):
            self.touch(0, f"10.2.{i // 250}.{i % 250}")
        self.alerts.tick(11)
        self.assertEqual(len(self.titles()), 21)
        self.assertEqual(self.titles()[-1], "Many alerts")
        self.assertIn("WHAT TO DO", self.state["queue"][-1]["message"])
        self.assertLessEqual(len(self.state["sources"]), alerter.MAX_SOURCES + 1)

    def test_health(self):
        health = alerter.Health(self.state, self.alerts, 9)
        day = time.mktime((2026, 1, 2, 8, 0, 0, 0, 0, -1))
        health.check({"decoy": 1, "scan": 1}, day, 0)
        self.assertEqual(self.titles(), ["Daily check-in: all well, no alerts"])
        health.check({"decoy": 1, "scan": None}, day, 10)
        health.check({"decoy": 1, "scan": 1}, day, 20)      # a brief gap is fine
        health.check({"decoy": 1, "scan": None}, day, 30)
        self.assertEqual(len(self.titles()), 1)
        health.check({"decoy": 1, "scan": None}, day, 151)
        health.check({"decoy": 1, "scan": None}, day, 300)
        self.assertEqual(self.titles()[1:], ["Part stopped"])
        self.assertRegex(self.state["queue"][-1]["message"], r"^The Scan detection part has stopped[^$]*\n     sudo reboot$")
        health.check({"decoy": 1, "scan": None}, day + 86400 + 7200, 400)
        self.assertIn("1 thing needs attention", self.titles()[-1])
        self.assertIn("The Scan detection part has stopped", self.state["queue"][-1]["message"])
        self.assertRegex(self.state["queue"][-1]["message"], "Part stopped +1")
        health.check({"decoy": 1, "scan": 1}, day + 86400 + 7200, 401)
        self.assertEqual(self.titles()[-1], "Recovered")
        self.assertIn("WHAT TO DO\n  1. Nothing.", self.state["queue"][-1]["message"])

    def test_check_in_reports_updates(self):
        folder, day = Path(tempfile.mkdtemp()), 86400
        with mock.patch.multiple(checkin, UPDATES=folder, RUN=folder):
            self.assertEqual(checkin.update_notes(9 * day, 3 * day), [])      # still catching up
            self.assertIn("not worked", checkin.update_notes(9 * day, 5 * day)[0])
            for stamp, touched in (("update-stamp", 8), ("upgrade-stamp", 2)):
                (folder / stamp).touch()
                os.utime(folder / stamp, (touched * day, touched * day))
            self.assertIn("not worked", checkin.update_notes(9 * day, 5 * day)[0])
            os.utime(folder / "upgrade-stamp", (8 * day, 8 * day))
            self.assertEqual(checkin.update_notes(9 * day, 5 * day), [])
            (folder / "reboot-required").touch()
            alerter.Health(self.state, self.alerts, 9).check({}, 9 * day, 0)
        self.assertRegex(self.state["queue"][0]["message"], "^WHAT TO DO\n  1. An update needs a restart")
        self.assertIn("\n     sudo reboot\n", self.state["queue"][0]["message"])

    def test_check_in_counts_since_the_last_one(self):
        health = alerter.Health(self.state, self.alerts, 4)
        day = time.mktime((2026, 1, 2, 5, 0, 0, 0, 0, -1))
        health.check({}, day, 0)
        for i in range(1, 8):
            self.touch(day, f"10.0.0.{i}")
        self.alerts.handle({"time": day, "kind": "scan", "source": "10.0.0.7", "mac": "aa",
                            "count": 9, "ports": []}, day)
        self.touch(day, "10.0.0.99")                                        # ignored
        for _ in range(2):
            self.alerts.handle({"time": day, "kind": "signin", "source": "10.0.0.5",
                                "username": "pi", "key": "k"}, day)
        self.alerts.tick(day + 11)
        self.state = json.loads(json.dumps(self.state))                     # as after a restart
        health = alerter.Health(self.state, alerter.Alerts(self.state), 4)
        health.check({}, day + 86400, 0)
        self.assertEqual(self.titles()[-1], "Daily check-in: all well, 8 alerts")
        text = self.state["queue"][-1]["message"]
        for expected in ("since Jan 2 at 5:00", r"Decoy touched +7\n", r"Port scan +1\n",
                         r"Devices seen +7\n    10.0.0.7 +name not known\n      MAC aa\n      FTP, port scan\n",
                         "and 2 more", r"SSH sign-ins +2\n"):
            self.assertRegex(text, expected)
        self.assertNotIn("10.0.0.99", text)
        health.check({}, day + 2 * 86400, 0)
        self.assertEqual(self.titles()[-1], "Daily check-in: all well, no alerts")

    def test_check_in_figures_and_limits(self):
        folder, now = Path(tempfile.mkdtemp()), time.mktime((2026, 1, 2, 5, 0, 0, 0, 0, -1))
        (folder / "sys/kernel/random").mkdir(parents=True)
        for name, text in (("sys/kernel/random/boot_id", "b1\n"), ("temp", "78400\n"),
                           ("stat", "cpu  40 0 10 940 10 0 0 0 0 0\ncpu0 1\n"),
                           ("meminfo", "MemTotal: 4000000 kB\nMemAvailable: 200000 kB\n"),
                           ("uptime", "90000.5 1.0\n"),
                           ("dpkg.log.1", "2026-01-01 03:00:00 upgrade old:arm64 1 2\n"),
                           ("dpkg.log", "2026-01-02 04:00:00 upgrade a:arm64 1 2\n"
                                        "2026-01-02 04:00:01 status installed a:arm64 2\n"
                                        "2026-01-02 04:00:02 install b:arm64 <none> 2\n"),
                           ("update-stamp", "")):
            (folder / name).write_text(text)
        os.utime(folder / "update-stamp", (now - 7200, now - 7200))
        disk = mock.Mock(used=90, free=10)
        with mock.patch.multiple(checkin, PROC=folder, THERMOMETER=folder / "temp", UPDATES=folder,
                                 RUN=folder, PACKAGE_LOG=folder / "dpkg.log"), \
                mock.patch("shutil.disk_usage", return_value=disk):
            title, text = checkin.compose(checkin.new_tally(now - 86400, ["b1", 30, 900]), {}, [], now, 0)
            restarted = checkin.compose(checkin.new_tally(now, ["b0", 30, 900]), {}, [], now, 0)[1]
        self.assertEqual(title, "Daily check-in: 3 things need attention")
        for expected in (r"Temperature +78 °C +too warm", r"Processor +20% +average since last check-in",
                         r"Memory +95% +3.9 of 4.1 GB", r"Storage +90%", r"Running for +1 day\n",
                         r"Last checked +today at 3:00", r"Installed +2 since", r"Restart needed +no"):
            self.assertRegex(text, expected)
        self.assertRegex(restarted, r"Processor +5% +average since the Pi started")

    def test_check_in_is_sent_even_if_nothing_can_be_read(self):
        nowhere = Path(tempfile.mkdtemp()) / "missing"
        with mock.patch.multiple(checkin, PROC=nowhere, THERMOMETER=nowhere, STATE=nowhere,
                                 PACKAGE_LOG=nowhere, UPDATES=nowhere, RUN=nowhere):
            title, text = checkin.compose(checkin.new_tally(0), {}, [], 0, 0)
        self.assertEqual(title, "Daily check-in: all well, no alerts")
        self.assertEqual(text.count("not available"), 6)
        self.assertTrue(text.endswith(f"version {common.VERSION}"))

    def test_check_in_columns_stay_lined_up(self):
        sender = alerter.Sender(MAIL)
        self.alerts.queue("Daily check-in", "a   48 °C <b>", columns=True)
        with mock.patch("smtplib.SMTP") as smtp:
            sender.deliver(self.state["queue"], 0)
        sent = smtp.return_value.__enter__.return_value.send_message.call_args[0][0]
        self.assertIn("a   48 °C <b>", sent.get_body(("plain",)).get_content())
        self.assertRegex(sent.get_body(("html",)).get_content(), "<pre style.*a   48 °C &lt;b&gt;</pre>")

    def test_unsent_alerts_are_kept_and_retried(self):
        sender = alerter.Sender(MAIL)
        queue = [{"title": "a", "message": "b"}]
        with mock.patch("smtplib.SMTP", side_effect=ConnectionRefusedError):
            sender.deliver(queue, 0)
            sender.deliver(queue, 5)
        self.assertEqual((len(queue), sender.next_try), (1, 10))
        self.assertIn("cannot be reached", sender.status["last_error"][1])
        with mock.patch("smtplib.SMTP"):
            sender.deliver(queue, 10)
        self.assertEqual((queue, sender.status["last_error"]), ([], None))


MAIL = {"smtp_server": "mail.test", "username": "me@a.test", "password": "pw-1", "send_to": "you@b.test"}


class MailTest(unittest.TestCase):
    def test_message_is_encrypted_then_signed_in_then_sent(self):
        with mock.patch("smtplib.SMTP") as smtp:
            mail.send(MAIL, "Decoy touched", "text")
        server = smtp.return_value.__enter__.return_value
        self.assertEqual([c[0] for c in server.method_calls], ["starttls", "login", "send_message"])
        message = server.send_message.call_args[0][0]
        self.assertEqual((message["Subject"], message["To"]), ("My Honeypot: Decoy touched", "you@b.test"))
        self.assertNotIn("pw-1", message.as_string())

    def test_errors_are_explained(self):
        for error, words in ((smtplib.SMTPAuthenticationError(535, b"no"), "app password"),
                             (UnicodeError(), "character"), (socket.gaierror(), "internet connection"), (socket.timeout(), "internet connection"),
                             (ssl.SSLCertVerificationError(), "date and time"),
                             (smtplib.SMTPRecipientsRefused({}), "receiving address"),
                             (smtplib.SMTPDataError(550, b"full"), "full")):
            self.assertIn(words, mail.explain(error))
        with self.assertRaises(mail.NotSetUp):
            mail.send({"password": ""}, "a", "b")

    def test_setup_saves_only_what_works(self):
        folder = Path(tempfile.mkdtemp())
        path = folder / "alert.json"
        path.write_text('{"check_in_hour": 9}')
        def run(result):
            with mock.patch.multiple(email_setup, CONFIG=folder), mock.patch("os.geteuid", return_value=0), \
                    mock.patch("builtins.input", side_effect=["nonsense", "me@icloud.com", ""]), \
                    mock.patch("getpass.getpass", return_value="pw\u00a0-1 "), mock.patch("subprocess.run") as restart, \
                    mock.patch("builtins.print"), mock.patch("mail.send", side_effect=result):
                email_setup.main()
            return restart
        self.assertRaises(SystemExit, run, smtplib.SMTPAuthenticationError(535, b"no"))
        self.assertEqual(json.loads(path.read_text()), {"check_in_hour": 9})
        run(None).assert_called_once()
        self.assertEqual(json.loads(path.read_text()), {
            "check_in_hour": 9, "smtp_server": "smtp.mail.me.com", "username": "me@icloud.com",
            "password": "pw-1", "send_to": "me@icloud.com"})


class FilesTest(unittest.TestCase):
    def test_reader_across_rollover_and_restart(self):
        old, common.MAX_LOG_BYTES = common.MAX_LOG_BYTES, 500
        try:
            log, places, seen = common.EventLog("decoy"), {}, []
            for path in (log.path, common.older(log.path)):
                path.unlink(missing_ok=True)
            for i in range(100):
                log.write("connect", "10.0.0.1", decoy="FTP", n=i)
                if i % 3 == 0:                              # restart each time
                    places = json.loads(json.dumps(places))
                    seen += [e["n"] for e in alerter.EventReader(places).new_events()]
            self.assertEqual(seen, list(range(100)))
            self.assertLess(common.log_path("decoy").stat().st_size, 700)
        finally:
            common.MAX_LOG_BYTES = old

    def test_a_decoy_that_was_broken_into_cannot_stop_the_alerts(self):
        path, now = common.log_path("decoy"), 5000
        connect = {"time": now, "kind": "connect", "source": "10.0.0.1", "decoy": "FTP"}
        bad = [{"kind": "connect"}, [], 7, None, {**connect, "time": "x"}, {**connect, "time": 10**30}, {**connect, "time": True},
               {**connect, "source": "a\nb"}, {**connect, "source": ["a"]}, {**connect, "decoy": "x" * 9999}, {**connect, "mac": 5},
               {**connect, "kind": "other"}, {**connect, "kind": []}, {"time": now, "kind": "login", "source": "a", "decoy": "FTP"},
               {"time": now, "kind": "scan", "source": "a", "count": 1, "ports": [1]},             # and another part's events
               {"time": now, "kind": "signin", "source": "a", "username": "pi", "key": "k"}]
        lines = [json.dumps(event).encode() for event in bad] + [b"\xff\xfe", b"{", b"[" * 200000]
        for line in lines:
            self.assertIsNone(common.parse_event(line, "decoy"), line[:80])
        self.addCleanup(path.unlink)
        path.write_bytes(b"     \n" + b"\n".join([*lines, json.dumps(connect).encode()]) + b"\n")
        reader, alerts = alerter.EventReader({}), alerter.Alerts({})
        self.assertEqual([e for e in reader.new_events() if e["time"] == now], [connect])
        self.assertEqual(reader.damaged, {"decoy"})
        self.assertEqual(common.read_events(path), [connect])
        self.assertIn("10.0.0.1", viewer.page())
        for moment in (now, now + 60, now + 86400):
            alerts.log_damaged("decoy", moment)
        self.assertEqual([m["title"] for m in alerts.state["queue"]], ["Damaged log"] * 2)          # one a day

    def test_a_log_that_cannot_be_opened_does_not_stop_the_alerts(self):
        path = common.log_path("decoy")
        path.unlink(missing_ok=True)
        path.mkdir()
        self.addCleanup(path.rmdir)
        reader = alerter.EventReader({})
        list(reader.new_events())
        self.assertEqual((reader.damaged, common.read_events(path)), ({"decoy"}, []))
        self.assertEqual(reader.finished("decoy"), [])
        self.assertEqual(common.still_held("decoy", {"sent": {"decoy": [[1, "x"]]}}), [])

    def test_an_erased_log_is_not_called_damaged(self):
        path = common.log_path("decoy")
        self.addCleanup(path.unlink)
        path.write_bytes(b" " * 500 + b"\n")
        reader = alerter.EventReader({})
        list(reader.new_events())
        self.assertEqual(reader.damaged, set())

    def test_private_files_are_private(self):
        path = TEMP / "private.json"
        common.write_json(path, {}, private=True)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_page_escapes_everything(self):
        bad = "<script>alert(1)</script>"
        common.EventLog("decoy").write("login", "10.0.0.1", decoy="FTP", username=bad, password=bad)
        page = viewer.page()
        self.assertNotIn("<script", page)
        self.assertEqual(page.count("&lt;script&gt;"), 2)

    def test_macs_are_matched_by_time(self):
        def event(time, **more):
            return {"time": time, "source": "10.0.0.1", **more}
        events = [event(900), event(500), event(504, mac="bb"), event(100), event(104, mac="aa"), event(1)]
        self.assertEqual([e["mac"] for e in common.with_macs(events)],
                         ["bb", "bb", "bb", "aa", "aa", ""])
        old = [event(104 + common.MAC_KEEP), event(105 + common.MAC_KEEP), event(104, mac="aa")]
        self.assertEqual([e["mac"] for e in common.with_macs(old)], ["aa", "", "aa"])

    def test_each_visit_has_its_own_row(self):
        gap = viewer.VISIT_GAP
        def event(time, kind, source="10.0.0.1", mac="", **more):
            return {"time": time, "kind": kind, "source": source, "mac": mac, **more}
        rows = viewer.by_visit([                            # newest first
            event(1001 + 2 * gap, "signin"),
            event(1000 + gap, "connect", decoy="FTP", mac="aa"),
            event(1500, "connect", "10.0.0.2", decoy="VNC"),
            event(1000, "skipped", count=42, mac="aa, bb (gateway's)"),
            event(990, "scan")])
        extra = "Extra connections (not listed one by one)"
        self.assertEqual(rows, [
            ("10.0.0.1", viewer.NO_MAC, 1, *[viewer.when(1001 + 2 * gap)] * 2, "REAL SSH SIGN-IN"),
            ("10.0.0.1", "aa, bb (gateway's)", 44, viewer.when(990), viewer.when(1000 + gap),
             f"{extra}, FTP, Port scan"),
            ("10.0.0.2", viewer.NO_MAC, 1, *[viewer.when(1500)] * 2, "VNC")])

    def test_cleaning(self):
        self.assertEqual(common.clean(b"a\x1b[2J\nb\xff"), "a?[2J?b\ufffd")
        self.assertEqual(len(common.clean("x" * 999)), 64)
        self.assertEqual(common.plain_address("::ffff:10.0.0.1"), "10.0.0.1")
        self.assertEqual(common.plain_address("fe80::1%eth0"), "fe80::1")


class PageCase(unittest.TestCase):
    """A running web page, and a log with two events."""
    @staticmethod
    def remove_files():
        for writer in common.WRITERS:
            for path in (common.log_path(writer), common.older(common.log_path(writer))):
                path.unlink(missing_ok=True)
        for path in (common.CLEAR_REQUEST, common.CLEARED):
            path.unlink(missing_ok=True)

    def setUp(self):
        self.remove_files()
        self.addCleanup(self.remove_files)
        common.beat("alert")
        self.logs = {writer: common.EventLog(writer) for writer in common.WRITERS}
        self.reader, self.sender = alerter.EventReader({}), alerter.Sender(MAIL)
        self.logs["decoy"].write("login", "10.0.0.1", decoy="FTP", username="bob", password="=1+1")
        self.logs["signin"].write("signin", "10.0.0.2", username="pi", key="k", mac="aa")
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), viewer.Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.port = server.server_address[1]

    def ask(self, method, path, body=None, host="localhost:8080"):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        connection.request(method, path, body, {"Host": host})
        reply = connection.getresponse()
        text = reply.read().decode()
        connection.close()
        return reply.status, text


class ClearLogTest(PageCase):
    def test_page_shows_its_icon_and_version(self):
        with mock.patch.dict(viewer.Handler.PAGES, {
                "/logo.svg": ("image/svg+xml", (ROOT / "images/logo.svg").read_text)}):
            self.assertIn("<svg", self.ask("GET", "/logo.svg")[1])
        page = self.ask("GET", "/")[1]
        for heading in ("<h1>My Honeypot</h1>", "<h1>Honeypot</h1>"):       # the Apple Shortcut, new and old
            self.assertIn(heading, page)
        self.assertIn(f"Version {common.VERSION}", page)
        intro = (ROOT / "README.md").read_text().splitlines()
        self.assertEqual(intro[2], f"**Current version {common.VERSION}**")
        self.assertEqual(intro[4], "[View changelog](CHANGELOG.md)")
        self.assertEqual(re.search(r"## \[(.+?)\]", (ROOT / "CHANGELOG.md").read_text())[1], common.VERSION)

    def test_running_out_of_memory_is_explained(self):
        def fail():
            raise MemoryError
        with mock.patch.dict(viewer.Handler.PAGES, {"/": ("text/html; charset=utf-8", fail)}):
            code, page = self.ask("GET", "/")
        self.assertEqual(code, 503)
        self.assertIn("ran out of memory", page)
        self.assertIn("restart the Pi", page)
        self.assertIn("**Memory is full.**", (ROOT / "README.md").read_text())      # where the page sends people
        self.assertEqual(self.ask("GET", "/")[0], 200)                              # and it carries on

    def press(self, action="erase"):
        code = re.search('name="code" value="(.+?)"', self.ask("GET", "/clear?")[1]).group(1)
        body = f"code={code}&do={action}"
        self.assertEqual(self.ask("POST", "/clear", body)[0], 303)
        return body

    def alerter_turn(self, error=None, steady=0):
        """One round of the alerter's loop. Returns what it emailed, if anything."""
        self.seen = list(self.reader.new_events())
        with mock.patch("mail.send", side_effect=error) as send:
            alerter.clear_log(self.reader, self.sender, steady)
        return send.call_args and send.call_args[0]

    def erase(self):
        for log in self.logs.values():
            log.erase_sent()

    def test_log_is_emailed_and_only_then_erased(self):
        self.assertIsNone(self.alerter_turn())                      # nobody asked
        self.press()
        self.erase()
        self.assertEqual(len(viewer.all_events()), 2)               # not emailed yet
        self.assertIn("waiting for the email", viewer.page())
        _, title, text, (name, content) = self.alerter_turn()
        self.assertEqual(title, "Log cleared")
        self.assertRegex(text, r"Events +2, all in[^$]*WHAT TO DO\n  1\. If this was you")
        rows = list(csv.reader(io.StringIO(content.decode("utf-8-sig"))))
        self.assertEqual(len(rows), 3)
        self.assertIn("FTP, username: bob, password: =1+1", [r[4] for r in rows])
        self.assertIn("being erased", viewer.page())
        self.logs["decoy"].write("connect", "10.0.0.3", decoy="VNC")        # too new to be in the email
        self.erase()
        self.assertEqual([e["source"] for e in viewer.all_events()], ["10.0.0.3"])
        self.assertNotIn(b"bob", common.log_path("decoy").read_bytes())
        self.assertIn("Log cleared", viewer.page())
        self.assertIsNone(self.alerter_turn())                      # sent once only
        self.assertEqual([e["source"] for e in self.seen], ["10.0.0.3"])    # and it still alerts
        self.press()                                                # clearing works again
        self.assertRegex(self.alerter_turn()[2], "Events +1, all in")
        self.erase()
        self.assertEqual(viewer.all_events(), [])

    def test_nothing_is_erased_if_the_email_fails_or_it_is_stopped(self):
        self.press()
        self.alerter_turn(mail.NotSetUp())
        self.erase()
        self.assertEqual(len(viewer.all_events()), 2)
        self.assertIn("honeypot-email", self.sender.status["last_error"][1])
        self.assertIsNone(self.alerter_turn(steady=5))              # too soon to try again
        self.assertIn("Keep the log", viewer.page())
        self.press("keep")
        self.assertIsNone(self.alerter_turn(steady=99))
        self.assertNotIn("Keep the log", viewer.page())
        self.press()                                                # stopped while being sent
        self.alerter_turn(lambda *_, **__: common.write_json(common.CLEAR_REQUEST, {}), steady=99)
        self.erase()
        self.assertEqual(len(viewer.all_events()), 2)

    def test_events_the_alerter_has_not_read_are_kept(self):
        self.press()
        list(self.reader.new_events())
        self.logs["decoy"].write("connect", "10.0.0.3", decoy="VNC")
        with mock.patch("mail.send") as send:
            alerter.clear_log(self.reader, self.sender, 0)
        self.assertRegex(send.call_args[0][2], "Events +2, all in")
        self.erase()
        self.assertEqual([e["source"] for e in self.reader.new_events()], ["10.0.0.3"])

    def test_a_file_that_rolls_over_meanwhile_is_still_erased(self):
        path = common.log_path("decoy")
        for _ in range(2):              # the second time, an older file exists already
            self.logs["decoy"].write("connect", "10.0.0.4", decoy="FTP")
            self.press()
            self.alerter_turn()
            path.replace(common.older(path))
            self.logs["decoy"].write("connect", "10.0.0.5", decoy="FTP")
            self.erase()
            self.assertEqual([e["source"] for e in viewer.all_events()], ["10.0.0.5"])

    def test_problems_are_explained(self):
        self.press()
        with mock.patch("viewer.beat_age", return_value=None):
            self.assertIn("Alerts part has stopped", viewer.page())
        with mock.patch("alerter.write_json", side_effect=OSError(28, "No space left on device")):
            self.assertIsNone(self.alerter_turn())                  # not emailed again and again
        self.assertIn("memory card", self.sender.status["last_error"][1])
        self.alerter_turn(steady=99)
        with mock.patch("time.time", return_value=time.time() + 100):
            page = viewer.page()
        self.assertIn("not erased yet: Decoys, Sign-in watch", page)
        with mock.patch("pathlib.Path.open", side_effect=PermissionError), mock.patch("builtins.print"):
            self.logs["decoy"].erase_sent()                         # must not stop the decoy
        self.erase()                                                # and is tried again
        self.assertEqual(viewer.all_events(), [])
        with mock.patch("viewer.write_json", side_effect=OSError(28, "No space left on device")):
            code = viewer.Confirmation.new()
            status, text = self.ask("POST", "/clear", f"code={code}&do=erase")
        self.assertEqual(status, 500)
        self.assertIn("No space left", text)

    def test_only_the_confirmation_page_can_clear(self):
        used = self.press("keep")
        for body in (used, "do=erase", "code=&do=erase", "code=%C3%A9&do=erase", "code=x&do=x", "x" * 501, ""):
            self.assertEqual(self.ask("POST", "/clear", body)[0], 403, body)
        good = f"code={viewer.Confirmation.new()}&do=erase"
        self.assertEqual(self.ask("POST", "/clear", good, host="evil.example")[0], 403)
        self.assertEqual(self.ask("POST", "/", good)[0], 403)
        with mock.patch("time.monotonic", return_value=time.monotonic() + 601):
            self.assertFalse(viewer.Confirmation.accept(viewer.Confirmation.code))
        self.assertEqual(common.read_json(common.CLEAR_REQUEST, None), {})

    def test_a_long_log_is_compressed_and_formulas_are_disarmed(self):
        for i in range(12000):
            self.logs["scan"].write("scan", "10.0.0.6", count=9, ports=["tcp/1"] * 9)
        self.press()
        name, content = self.alerter_turn()[3]
        self.assertTrue(name.endswith(".csv.zip"))
        self.assertLess(len(content), alerter.ZIP_BYTES)
        self.assertEqual(zipfile.ZipFile(io.BytesIO(content)).namelist(), [name[:-4]])
        event = {"time": 0, "kind": "signin", "source": "s", "mac": "", "username": "=cmd()", "key": "k"}
        self.assertIn("'=cmd()", report.spreadsheet([event]).decode("utf-8-sig"))

    def test_attachment_survives_the_mail_format(self):
        with mock.patch("smtplib.SMTP") as smtp:
            mail.send(MAIL, "Log cleared", "text", ("log.csv", b"a,\xc3\xa9\r\n"), columns=True)
        message = smtp.return_value.__enter__.return_value.send_message.call_args[0][0]
        part, = message.iter_attachments()
        self.assertEqual((part.get_filename(), part.get_payload(decode=True)), ("log.csv", b"a,\xc3\xa9\r\n"))


def forget_devices():
    for path in (common.SCANNING, common.SCAN_OPEN, inventory.NOTES, inventory.FOUND, inventory.REMOVED, muted.FILE,
                 common.STATE / "alert" / "status.json"):
        path.unlink(missing_ok=True)


PLUG, PHONE, PHONE2, ROUTER = "24:6f:28:00:00:83", "da:00:00:00:01:12", "f2:00:00:00:00:71", "00:11:22:00:00:01"


class ScanTimesTest(unittest.TestCase):
    def test_times_are_checked(self):
        self.assertEqual(inventory.parse_times("20:00, 8:05 20:00"), ["08:05", "20:00"])
        for bad in ("", "24:00", "8", "08:60", "8:00pm", "\u0668:00", ", ".join(f"{h}:00" for h in range(13))):
            self.assertRaises(ValueError, inventory.parse_times, bad)

    def test_next_scan(self):
        def at(day, hour, minute=0):
            return time.mktime((2026, 1, day, hour, minute, 0, 0, 0, -1))
        chosen = {"on": True, "when": "15", "times": ["08:00", "20:00"], "turn": "a"}
        done = {"turn": "a", "last": at(2, 9)}
        self.assertIsNone(inventory.next_scan({**chosen, "on": False}, done, at(2, 9)))
        self.assertEqual(inventory.next_scan(chosen, {}, 5), 5)                     # never scanned
        self.assertEqual(inventory.next_scan(chosen, {**done, "turn": "b"}, 5), 5)  # just turned on
        self.assertEqual(inventory.next_scan(chosen, done, at(2, 9, 1)), at(2, 9, 15))
        self.assertEqual(inventory.next_scan(chosen, done, at(1, 9)), at(1, 9, 15))         # the clock was wrong
        chosen["when"] = "times"
        self.assertEqual(inventory.next_scan(chosen, done, at(2, 9, 1)), at(2, 20))
        self.assertEqual(inventory.next_scan(chosen, {**done, "last": at(2, 20)}, at(2, 21)), at(3, 8))
        self.assertEqual(inventory.next_scan(chosen, done, at(5, 0)), at(2, 20))            # missed, so due now


class ScanNowTest(unittest.TestCase):
    def test_scan_now_and_retries(self):
        """sweep.main() for a few rounds, 5 seconds apart, with the scan itself replaced."""
        chosen = {**inventory.UNSET, "on": True, "when": "60", "turn": "a"}
        now = int(time.time())
        finder = sweep.Finder({"turn": "a", "last": now, "problem": ""})
        clock, scans, works = [1000], [], {"now": True}
        steps = {2: lambda: chosen.update(now="x"), 5: lambda: (chosen.update(now="y"), works.update(now=False)),
                 8: lambda: chosen.update(now="z")}

        def fake_scan(finder, turn, now):
            scans.append((len(rounds), chosen["now"]))
            return works["now"]
        rounds = []

        def fake_sleep(seconds):
            rounds.append(1)
            clock[0] += seconds
            steps.get(len(rounds), lambda: None)()
            if len(rounds) == 75:
                raise KeyboardInterrupt
        gate = mock.Mock(exists=lambda: True)
        with mock.patch.multiple(sweep, Finder=lambda data: finder, scan=fake_scan, networks=lambda: [],
                                 beat=mock.Mock(), write_json=mock.Mock(), SCAN_OPEN=gate), \
                mock.patch.object(inventory, "settings", lambda: dict(chosen)), \
                mock.patch.object(sweep.time, "sleep", fake_sleep), \
                mock.patch.object(sweep.time, "monotonic", lambda: clock[0]):
            self.assertRaises(KeyboardInterrupt, sweep.main)
        # Once for each press, at once even after a failure, then again 5 minutes after the last failure.
        self.assertEqual(scans, [(2, "x"), (5, "y"), (8, "z"), (68, "z")])


class DeviceListTest(unittest.TestCase):
    """From a scan's answers to the list, the emails and the alerts."""

    def setUp(self):
        forget_devices()
        self.addCleanup(forget_devices)
        for patch in (mock.patch("sweep.maker", side_effect=lambda mac: "Espressif Inc." if mac == PLUG else ""),
                      mock.patch("devices.name", return_value=None), mock.patch("devices.ip_json", return_value=[])):
            patch.start()
            self.addCleanup(patch.stop)
        self.alerts = alerter.Alerts({}, networks={"main": "Home", "20": "IoT"})
        self.finder = sweep.Finder({})
        common.write_json(common.SCANNING, {"on": True, "when": "15", "turn": "a"})

    def scan(self, now, answers):
        self.finder.scanned(answers, now)
        common.write_json(inventory.FOUND, self.finder.data)
        queue = self.alerts.state["queue"]
        del queue[:]
        self.alerts.scans(now)
        self.alerts.scans(now)                                  # nothing is sent twice
        return [(m["title"], m["message"]) for m in queue]

    def press(self, **form):
        devicepage.save(form)

    def first_scan(self):
        return self.scan(1000, {"": {ROUTER: ["192.168.1.1"], PHONE: ["192.168.1.64"]}, "20": {}})

    def test_first_scan_then_new_devices(self):
        (title, text), = self.first_scan()
        self.assertEqual(title, "Device scanning started, 2 devices found")
        self.assertRegex(text, r"HOME\n  192.168.1.1 .*\n  192.168.1.64 +name not known, private address")
        self.assertEqual(self.scan(2000, {"": {ROUTER: ["192.168.1.1"]}}), [])       # absence is not news
        self.assertEqual(self.scan(3000, {"": {PHONE: ["192.168.1.99"]}}), [])       # nor is a new IP address
        (title, text), = self.scan(4000, {"20": {PLUG: ["192.168.20.83"]}})
        self.assertIn("started, 1 device found", title)                             # this network's first scan
        (title, text), = self.scan(5000, {"20": {"24:6f:28:00:00:84": ["192.168.20.9"]}})
        self.assertEqual(title, "New device on IoT (VLAN 20)")
        self.assertNotIn("Fixed", text)
        self.assertEqual(self.alerts.state["tally"]["alerts"], {"New device": 1})
        (title, text), = self.scan(6000, {"": {PHONE2: ["192.168.1.99"], "24:6f:28:00:00:85": ["192.168.1.8"]}})
        self.assertEqual(title, "1 new and 1 new or returning devices")
        self.assertRegex(" ".join(text.split()), r"IP last used by a device without a name \(MAC da:00:00:00:01:12\)")
        self.assertIn("Fixed", text)
        (title, text), = self.scan(7000, {"20": {"f2:00:00:00:00:72": ["192.168.20.10"]}})
        self.assertEqual(title, "New or returning device on IoT (VLAN 20)")
        self.assertRegex(text, r"MAC address +f2:00:00:00:00:72 \(private address\)")
        (title, text), = self.scan(8000, {"20": {f"24:6f:28:00:00:9{n}": [f"192.168.20.3{n}"] for n in (1, 2)}})
        self.assertEqual(title, "2 new devices")
        self.assertNotIn("private", text)

    def test_a_restart_or_reinstall_does_not_repeat_emails(self):
        self.first_scan()
        fresh = alerter.Alerts({})
        fresh.scans(1001)
        self.assertEqual(fresh.state["queue"], [])
        self.finder = sweep.Finder({})                          # but a list that was lost is told again
        self.assertIn("started", self.first_scan()[0][0])

    def test_linking_a_changed_address(self):
        self.first_scan()
        self.press(do="known", mac=PHONE, label="Sam's <phone>")
        self.scan(9000, {"": {PHONE2: ["192.168.1.71"], PLUG: ["192.168.1.72"]}})
        self.assertRaises(devicepage.Wrong, self.press, do="same", mac=PHONE2, **{"as": PLUG})      # not known
        self.assertRaises(devicepage.Wrong, self.press, do="same", mac=PHONE2, **{"as": PHONE2})
        self.press(do="same", mac=PHONE2, **{"as": PHONE})
        listed = inventory.listed(self.finder.data, common.read_json(inventory.NOTES, {}))
        self.assertEqual(set(listed), {ROUTER, PHONE2, PLUG})
        self.assertEqual((listed[PHONE2]["label"], listed[PHONE2]["first"], listed[PHONE2]["known"]),
                         ("Sam's <phone>", 1000, True))
        self.assertEqual(self.scan(9900, {"": {PHONE: ["192.168.1.64"]}}), [])       # it changed back
        self.assertEqual(len(inventory.listed(self.finder.data, common.read_json(inventory.NOTES, {}))), 3)

    def test_a_removed_device(self):
        def on_the_list():
            return set(inventory.listed(inventory.found(), common.read_json(inventory.NOTES, {})))
        self.first_scan()
        self.press(do="known", mac=PHONE, label="Sam")
        self.scan(2000, {"": {PHONE2: ["192.168.1.71"], PLUG: ["192.168.1.72"]}})
        self.press(do="same", mac=PHONE2, **{"as": PHONE})
        self.press(do="remove", mac=PHONE2)                     # its earlier address goes with it
        self.assertEqual(on_the_list(), {ROUTER, PLUG})         # at once, before the scanner deletes it
        self.assertEqual(common.read_json(inventory.NOTES, {}), {})
        self.assertRaises(devicepage.Wrong, self.press, do="remove", mac=PHONE2)
        self.press(do="remove", mac=PLUG)                       # the first request is not lost
        self.assertEqual(on_the_list(), {ROUTER})
        self.finder.data["full"] = True
        self.assertTrue(self.finder.drop_removed())
        self.assertEqual((set(self.finder.data["devices"]), self.finder.data["full"]), ({ROUTER}, False))
        self.assertFalse(self.finder.drop_removed())
        (title, text), = self.scan(3000, {"": {PHONE2: ["192.168.1.71"]}})      # it is back: new, without its name
        self.assertEqual(title, "New or returning device on Home")
        self.assertEqual(on_the_list(), {ROUTER, PHONE2})
        self.assertFalse(inventory.listed(inventory.found(), {})[PHONE2]["known"])
        self.press(do="remove", mac=PHONE2)                     # and can be removed again
        self.assertEqual(on_the_list(), {ROUTER})
        self.assertEqual(set(common.read_json(inventory.REMOVED, {})), {PHONE2})        # old requests are not kept

    def test_removed_while_a_scan_runs(self):
        self.first_scan()
        self.press(do="remove", mac=PHONE)
        (title, _), = self.scan(2000, {"": {PHONE: ["192.168.1.64"], ROUTER: ["192.168.1.1"]}})
        self.assertEqual(title, "New or returning device on Home")
        self.assertEqual(self.finder.data["devices"][PHONE]["first"], 2000)

    def test_a_damaged_removal_removes_nothing(self):
        self.first_scan()
        for text in ("", "[]", "5", f'{{"{PHONE}": "x"}}', f'{{"{PHONE}": null}}'):
            inventory.REMOVED.write_text(text)
            self.assertEqual(len(inventory.found()["devices"]), 2, text)
            self.assertFalse(self.finder.drop_removed())
        inventory.REMOVED.write_text("[]")
        self.press(do="remove", mac=PHONE)
        self.assertEqual(set(inventory.found()["devices"]), {ROUTER})
        self.assertIn("viewer/" + inventory.REMOVED.name, (ROOT / "update.sh").read_text())

    def test_the_scanner_deletes_while_scanning_is_off(self):
        self.first_scan()
        self.press(do="remove", mac=PHONE)
        common.write_json(common.SCANNING, {"on": False})
        with mock.patch("sweep.networks", return_value=[]), mock.patch("sweep.time.sleep", side_effect=KeyboardInterrupt):
            self.assertRaises(KeyboardInterrupt, sweep.main)
        self.assertEqual(set(common.read_json(inventory.FOUND, {})["devices"]), {ROUTER})

    def test_old_private_addresses_are_dropped(self):
        self.first_scan()
        self.scan(2000, {"": {PHONE2: ["192.168.1.71"]}})
        self.press(do="known", mac=PHONE, label="Sam")
        self.scan(2001 + sweep.FORGET_SECONDS, {"": {PLUG: ["192.168.1.72"]}})
        self.assertEqual(set(self.finder.data["devices"]), {ROUTER, PHONE, PLUG})

    def test_a_full_list(self):
        with mock.patch("sweep.MAX_DEVICES", 2):
            self.first_scan()
            self.assertEqual(self.scan(2000, {"": {PLUG: ["192.168.1.72"]}}), [])
        self.assertTrue(self.finder.data["full"])

    def alert_about(self, source, mac, now=5000):
        del self.alerts.state["queue"][:]
        self.alerts.handle({"time": now, "kind": "scan", "source": source, "mac": mac, "count": 9, "ports": []}, now)
        message, = self.alerts.state["queue"]
        self.alerts.state["sources"].clear()
        return message["title"], " ".join(message["message"].split())

    def test_alerts_use_the_list(self):
        self.assertNotIn("In your devices", self.alert_about("192.168.20.83", PLUG)[1])     # no list yet
        self.scan(1000, {"20": {PLUG: ["192.168.20.83"]}})
        self.press(do="known", mac=PLUG, label="Hall plug")
        title, text = self.alert_about("192.168.20.83", PLUG)
        self.assertEqual(title, "Port scan by Hall plug")
        for expected in ("Hall plug (your name for it)", "Maker Espressif Inc.", "In your devices yes, a known device"):
            self.assertIn(expected, text)
        title, text = self.alert_about("192.168.20.83", PHONE)          # someone else on its IP address
        self.assertEqual(title, "Port scan by 192.168.20.83")
        self.assertIn("no. This IP address was last used by Hall plug, but the MAC is different", text)
        self.assertIn("perhaps.", self.alert_about("192.168.20.83", ROUTER + " (gateway's)")[1])
        self.assertIn("In your devices no Seen", self.alert_about("192.168.20.7", PHONE)[1])
        common.write_json(common.SCANNING, {"on": False})
        self.assertIn("Scanning is off, and the list is from", self.alert_about("192.168.20.83", PLUG)[1])

    def test_visitors_are_emailed_as_new_once(self):
        self.first_scan()
        own = [{"vlan": "", "whole": sweep.ipaddress.ip_network("192.168.1.0/24")}]
        event = {"time": 5000, "kind": "probe", "source": "192.168.1.72", "mac": PLUG}     # which alone causes no alert
        self.assertFalse(self.finder.visited([{**event, "mac": ROUTER + " (gateway's)"},
                                              {**event, "source": "10.9.9.9"}, {**event, "source": "many"}], own, 5000))
        self.assertTrue(self.finder.visited([event], own, 5000))
        common.write_json(inventory.FOUND, self.finder.data)
        self.alerts.scans(5001)
        self.assertIn("New device on Home", self.alerts.state["queue"][-1]["title"])
        self.assertIn("In your devices no, it was added just now", self.alert_about("192.168.1.72", PLUG, 5010)[1])
        self.assertEqual(self.scan(6000, {"": {PLUG: ["192.168.1.72"]}}), [])
        flood = [{**event, "mac": f"24:6f:28:00:01:{i:02x}"} for i in range(50)]
        self.finder.visited(flood, own, 6001)
        self.assertLessEqual(len(self.finder.data["devices"]), 3 + sweep.VISITORS_PER_HOUR)

    def test_check_in(self):
        self.assertEqual(checkin.device_lines([], 0)[1], checkin.line("Scanning", "on, every 15 minutes"))
        self.first_scan()
        self.finder.data.update(problem="No device answered.", networks=[{"vlan": "", "whole": "10.0.0.0/8", "part": "10.0.0.0/22"}])
        common.write_json(inventory.FOUND, self.finder.data)
        problems = []
        text = "\n".join(checkin.device_lines(problems, 1000))
        self.assertRegex(text, r"2 answered\n.*On your list +2\n.*Not known yet +0\n.*Large network +10.0.0.0/8, of")
        self.assertEqual(problems, ["Device scanning: No device answered."])
        common.write_json(common.SCANNING, {"on": False})
        self.assertEqual((checkin.device_lines(problems, 1000)[1], len(problems)), (checkin.line("Scanning", "off"), 1))


class SweepTest(unittest.TestCase):
    def setUp(self):
        forget_devices()
        self.addCleanup(forget_devices)

    def test_networks(self):
        def link(name, address, prefix):
            return {"ifname": name, "address": "dc:a6:32:00:00:01", "addr_info": [
                {"family": "inet", "local": address, "prefixlen": prefix, "scope": "global"},
                {"family": "inet6", "local": "fe80::1", "prefixlen": 64, "scope": "link"}]}
        links = [link("lo", "127.0.0.1", 8), link("eth0", "10.1.2.3", 8), link("docker0", "172.17.0.1", 16),
                 link("hp-vlan20", "192.168.20.2", 24)]
        with mock.patch("sweep.ip_json", side_effect=[[{"dev": "eth0"}], links]):
            found = sweep.networks()
        finder = sweep.Finder({})
        self.assertEqual((finder.is_on(found), finder.is_on(found)), (True, False))
        common.write_json(inventory.FOUND, finder.data)             # shown although scanning is off
        page = devicepage.page([], "code")
        self.assertRegex(page, "This honeypot</small></td><td>10.1.2.3<small>dc:a6:32:00:00:01<")
        self.assertIn("<small>Also 192.168.20.2</small>", page)
        self.assertIn("Known devices (1)", page)
        self.assertEqual([(n["vlan"], str(n["part"])) for n in found], [("", "10.1.0.0/22"), ("20", "192.168.20.0/24")])

    def test_an_address_that_changed_hands_is_asked_again(self):
        network = {"device": "eth0", "own": "10.0.0.1", "part": sweep.ipaddress.ip_network("10.0.0.0/29")}
        def entry(ip, mac, state):
            return {"dst": ip, "lladdr": mac, "state": [state]}
        sent = []
        def table(*_):                      # 10.0.0.2 was the plug's; now the router has it
            if sent.count("10.0.0.2") < 2:
                return [entry("10.0.0.2", PLUG, "STALE"), entry("10.0.0.3", PHONE, "REACHABLE"), {"dst": "10.0.0.4"}]
            return [entry("10.0.0.2", ROUTER, "REACHABLE"), entry("10.0.0.5", "01:00:5e:00:00:01", "REACHABLE")]
        with mock.patch("sweep.ip_json", side_effect=table), mock.patch("time.sleep"), \
                mock.patch("socket.socket") as s:
            s.return_value.__enter__.return_value.sendto.side_effect = lambda _, to: sent.append(to[0])
            self.assertEqual(sweep.ask(network), {PHONE: ["10.0.0.3"], ROUTER: ["10.0.0.2"]})
        self.assertEqual(sorted(sent), [f"10.0.0.{n}" for n in (2, 2, 3, 4, 5, 6)])

    def test_failures_are_explained(self):
        own = [{"vlan": v, "own": "", "mac": "", "whole": "a", "part": "a"} for v in ("", "20")]
        finder = sweep.Finder({})
        for nets, answers, words in ((own, PermissionError(1, "Operation not permitted"), "could not send its scan (Oper"),
                                     (own, [{}, {}], "No device answered the last scan. Check the Pi's network cable"),
                                     ([], [], "no network address")):
            with mock.patch("sweep.networks", return_value=nets), mock.patch("sweep.ask", side_effect=answers):
                self.assertFalse(sweep.scan(finder, "a", 1000))
            self.assertIn(words, finder.data["problem"])
        self.assertEqual((finder.data["scan"], "turn" in finder.data), (0, False))
        with mock.patch("sweep.networks", return_value=own), mock.patch("sweep.maker", return_value=""), \
                mock.patch("sweep.ask", side_effect=[{ROUTER: ["192.168.1.1"]}, {}]), \
                mock.patch("devices.name", return_value="gateway"), \
                mock.patch("sweep.routers", return_value={"192.168.1.1"}):
            self.assertTrue(sweep.scan(finder, "a", 1000))
        router = {**finder.data["devices"][ROUTER], "mac": PHONE}       # many make their address up
        self.assertEqual((router["router"], inventory.hidden(router)), (True, False))
        self.assertIn("your router", inventory.maker(router))
        self.assertIn("No device answered on VLAN 20", finder.data["problem"])
        self.assertEqual(finder.data["devices"][ROUTER]["name"], "gateway")

    def test_the_firewall_follows_the_switch(self):
        ran, elements = [], []
        def nft(command, **_):
            ran.append(command[1])
            if command[1] == "add":
                elements.append(991)
            if command[1] == "flush":
                self.assertFalse(common.SCAN_OPEN.exists())     # scanning is told first
                elements.clear()
            return mock.Mock(stdout=json.dumps({"nftables": [{"metainfo": {}}, {"set": {"elem": elements}}
                                                             if elements else {"set": {}}]}))
        with mock.patch("subprocess.run", side_effect=nft), mock.patch("pwd.getpwnam"):
            for allowed, commands in ((False, ["-j"]), (True, ["-j", "add"]), (True, ["-j"]), (False, ["-j", "flush"])):
                del ran[:]
                scanwatch.set_scanning(allowed)
                self.assertEqual((ran, common.SCAN_OPEN.exists()), (commands, allowed))


class DevicePageTest(PageCase):

    def setUp(self):
        super().setUp()
        forget_devices()
        self.addCleanup(forget_devices)
        common.beat("inventory")

    def send(self, **form):
        return self.ask("POST", "/devices", viewer.urllib.parse.urlencode({"code": viewer.DEVICES_CODE, **form}))

    def test_switch_and_times(self):
        for path in ("/", "/devices"):              # the switch is beside the status on both pages
            self.assertRegex(self.ask("GET", path)[1], 'Device scanning: off <a class="button" href="/scanning">')
        self.assertIn("Turn on", self.ask("GET", "/scanning?")[1])
        status, text = self.send(do="on", when="times", times="25:00<b>")
        self.assertEqual(status, 400)
        self.assertIn("Not saved. Enter 1 to 12 times", text)
        self.assertIn("25:00&lt;b&gt;", text)
        self.assertFalse(inventory.settings()["on"])
        self.assertEqual(self.send(do="on", when="times", times="20:00,8:00")[0], 303)
        chosen = inventory.settings()
        self.assertEqual((chosen["on"], chosen["times"]), (True, ["08:00", "20:00"]))
        self.assertIn("first scan is running", self.ask("GET", "/devices")[1])
        self.assertEqual(self.send(do="save", when="60")[0], 303)
        self.assertEqual((inventory.settings()["when"], inventory.settings()["turn"]), ("60", chosen["turn"]))
        for path in ("/", "/devices"):
            self.assertRegex(self.ask("GET", path)[1], 'Device scanning: on.* <a class="button" href="/scanning">Turn off')
        self.assertIn("Your device list and names are kept", self.ask("GET", "/scanning")[1])
        for path in ("/", "/devices"):              # the first scan is still to come
            self.assertNotIn("Scan Now", self.ask("GET", path)[1])
        now = int(time.time())
        common.write_json(inventory.FOUND, {"turn": chosen["turn"], "last": now, "answered": 1, "devices": {}})
        for path in ("/", "/devices"):
            self.assertIn("Scan Now", self.ask("GET", path)[1])
        self.assertEqual(self.send(do="scan")[0], 303)
        pressed = inventory.settings()
        self.assertTrue(pressed["now"])
        self.send(do="scan")                        # pressed twice, scanned once
        self.assertEqual(inventory.settings(), pressed)
        page = self.ask("GET", "/devices")[1]
        self.assertIn("Scanning now", page)
        self.assertNotIn("Scan Now", page)
        self.assertEqual(self.send(do="off")[0], 303)
        self.assertNotIn("Scan Now", self.ask("GET", "/devices")[1])
        self.assertEqual(self.send(do="scan")[0], 400)
        self.assertFalse(inventory.settings()["on"])

    def test_list_is_shown_and_escaped(self):
        common.write_json(common.SCANNING, {"on": True, "when": "15", "turn": "a"})
        now = int(time.time())
        def device(ip, **more):
            return {"places": [[ip, ""]], "first": now, "last": now, "name": "", "maker": "", **more}
        common.write_json(inventory.FOUND, {
            "turn": "a", "scan": 2, "last": now, "answered": 3, "problem": "", "networks": [
                {"vlan": "", "whole": "192.168.1.0/24", "part": "192.168.1.0/24"}],
            "devices": {ROUTER: device("192.168.1.1", baseline=True, name="gateway", router=True), PHONE: device("192.168.1.64"),
                        PLUG: device("192.168.1.72", maker="<i>Evil", after=ROUTER)}})
        self.assertEqual(self.send(do="known", mac=PHONE, label="<script>")[0], 303)
        self.logs["scan"].write("scan", "192.168.1.64", count=9, ports=[], mac=PHONE)
        page = self.ask("GET", "/devices")[1]
        self.assertNotRegex(page, "<script|<i>")
        for expected in ("last 7 days \\(1\\)", "Scanned the honeypot", "New devices \\(1\\)", "Known devices \\(1\\)",
                         "last used by gateway", "Your router", "Networks covered"):
            self.assertRegex(page, expected)
        self.assertNotIn("one of my known devices", page)           # a fixed address is simply new
        common.write_json(inventory.FOUND, {"scan": 2, "last": now, "answered": 2, "devices": {
            PHONE2: device("192.168.1.71"), PLUG: device("192.168.1.72"), ROUTER: device("192.168.1.1", baseline=True)}})
        page = self.ask("GET", "/devices")[1]
        self.assertRegex(page, r"(?s)New devices \(1\).*New or returning devices \(1\).*Known devices \(1\)")
        self.assertEqual(page.count("one of my known devices"), 1)
        self.assertRegex(self.ask("GET", f"/device?{PHONE2}")[1], "(?s)To stop this happening again.*fixed IP address")
        self.assertIn("This is the same device", self.ask("GET", f"/device?{PLUG}")[1])
        self.assertIn("not on the list", self.ask("GET", "/device?%3Cb%3E")[1])
        self.assertEqual(self.send(do="same", mac=PLUG, **{"as": ROUTER})[0], 303)
        self.assertIn("New devices (0)", self.ask("GET", "/devices")[1])

    def test_sorted_by_ip_address(self):
        ips = ["192.168.1.100", "192.168.1.9", "192.168.20.2", "192.168.1.10"]
        common.write_json(inventory.FOUND, {"scan": 1, "last": 5, "answered": 4, "networks": [
            {"vlan": "", "own": "192.168.1.50", "mac": "dc:a6:32:00:00:01", "whole": "a", "part": "a"}], "devices": {
            f"24:6f:28:00:00:0{n}": {"places": [[ip, ""]], "first": n, "last": 5, "name": "", "maker": "",
                                     "baseline": True} for n, ip in enumerate(ips)}})
        page = self.ask("GET", "/devices")[1]
        self.assertEqual(re.findall(r"<td>(192[\d.]+)", page), ["192.168.1.9", "192.168.1.10", "192.168.1.50", "192.168.1.100", "192.168.20.2"])
        self.assertIn("<th>Device Name</th>", page)
        self.assertIn(">Change Name</a>", page)

    def test_problems_and_forged_forms(self):
        for body in ("do=on&when=15", "code=x&do=on&when=15", "code=%C3%A9&do=on&when=15"):
            self.assertEqual(self.ask("POST", "/devices", body)[0], 403, body)
        self.assertEqual(self.ask("POST", "/devices", f"code={viewer.DEVICES_CODE}&do=on&when=15", host="evil.example")[0], 403)
        self.assertFalse(common.SCANNING.exists())
        for form in ({"do": "x"}, {"do": "known", "mac": "x"}, {"do": "save", "when": "1"}):
            self.assertEqual(self.send(**form)[0], 400)
        with mock.patch("devicepage.write_json", side_effect=OSError(28, "No space left on device")):
            status, text = self.send(do="on", when="15")
        self.assertEqual(status, 500)
        self.assertIn("No space left", text)
        common.write_json(common.SCANNING, {"on": True, "when": "15", "turn": "a"})
        common.write_json(inventory.FOUND, {"problem": sweep.NOT_OPEN})
        self.assertIn(sweep.NOT_OPEN.replace("'", "&#x27;"), self.ask("GET", "/devices")[1])
        with mock.patch("devicepage.beat_age", return_value=None):
            self.assertIn("has STOPPED", self.ask("GET", "/devices")[1])


    def test_stop_and_restart_alerts(self):
        self.assertIn("Alerts stopped for (0)", self.ask("GET", "/devices")[1])     # with scanning off too
        for wrong in ("", "192.168.1.300", "<b>", "127.0.0.1", "224.0.0.1", "0.0.0.0"):
            status, text = self.ask("GET", "/stop?" + viewer.urllib.parse.urlencode({"ip": wrong}))
            self.assertEqual(status, 400, wrong)
            self.assertIn("Enter one device", text)
            self.assertNotIn("<b>", text)
            self.assertEqual(self.send(do="mute", ip=wrong)[0], 400)
        self.assertFalse(muted.FILE.exists())
        self.assertIn("Stop alerts for 192.168.1.64", self.ask("GET", "/stop?ip=+192.168.1.64+")[1])
        self.assertEqual(self.send(code="x", do="mute", ip="192.168.1.64")[0], 403)
        now = int(time.time())
        def found(phone_at, plug_at):
            common.write_json(inventory.FOUND, {"scan": 1, "last": now, "answered": 2, "devices": {
                mac: {"places": [[ip, ""] for ip in ips], "first": now, "last": now, "name": name, "maker": "",
                      "baseline": True} for mac, ips, name in ((PHONE, phone_at, "phone"), (PLUG, plug_at, "plug"))}})
        found(["192.168.1.64"], ["192.168.1.72", "192.168.1.73"])
        self.assertEqual(self.ask("GET", "/devices")[1].count('class="button first" href="/stop?ip='), 2)
        self.assertNotIn("<select", self.ask("GET", "/stop?ip=192.168.1.64")[1])
        self.assertIn("<option selected>192.168.1.73", self.ask("GET", "/stop?ip=192.168.1.73")[1])
        self.assertEqual(self.send(do="mute", ip="192.168.1.64")[0], 303)
        self.assertEqual(muted.current([])["192.168.1.64"]["mac"], PHONE)
        page = self.ask("GET", "/devices")[1]
        self.assertIn("Alerts stopped for (1)", page)
        self.assertEqual((page.count("Restart alerts</button>"), page.count("Stop alerts...</a>")), (2, 1))
        self.assertNotIn("not the device", page)
        found(["192.168.1.80"], ["192.168.1.64"])                   # the address went to another device
        self.assertRegex(self.ask("GET", "/devices")[1], "not the device you stopped alerts for. It was phone")
        self.assertEqual(self.send(do="unmute", ip="192.168.1.64")[0], 303)
        self.assertEqual(muted.current([]), {})
        with mock.patch("devicepage.write_json", side_effect=OSError(28, "No space left on device")):
            self.assertEqual(self.send(do="mute", ip="192.168.1.64")[0], 500)
        with mock.patch.object(muted, "MAX_MUTED", 0):
            self.assertIn("up to 0 addresses", self.send(do="mute", ip="192.168.1.64")[1])

    def test_remove(self):
        now = int(time.time())
        common.write_json(inventory.FOUND, {"scan": 1, "last": now, "answered": 2, "networks": [
            {"vlan": "", "own": "192.168.1.50", "mac": "dc:a6:32:00:00:01", "whole": "a", "part": "a"}], "devices": {
            mac: {"places": [[ip, ""]], "first": now, "last": now, "name": name, "maker": "", "baseline": True}
            for mac, ip, name in ((PHONE, "192.168.1.64", "<b>phone"), (PLUG, "192.168.1.72", "plug"))}})
        self.assertEqual(self.ask("GET", "/devices")[1].count(">Remove...</a>"), 2)     # not the honeypot itself
        page = self.ask("GET", f"/remove?{PHONE}")[1]
        self.assertIn("Device scanning is off", page)
        self.assertNotIn("You stopped the alerts", page)
        common.write_json(common.SCANNING, {"on": True, "when": "15", "turn": "a"})
        self.send(do="mute", ip="192.168.1.64")
        common.write_json(muted.FILE, {**muted.choices(), "192.168.1.60": {"time": now, "mac": PHONE},   # it had this one before
                                       "192.168.1.72": {"time": now, "mac": PLUG}})
        page = self.ask("GET", f"/remove?{PHONE}")[1]
        for expected in ("Remove &lt;b&gt;phone", "To keep it away", "alerts for 192.168.1.60, 192.168.1.64"):
            self.assertIn(expected, page)
        self.assertIn("not on the list", self.ask("GET", "/remove?%3Cb%3E")[1])
        self.assertEqual(self.send(code="x", do="remove", mac=PHONE)[0], 403)
        with mock.patch("devicepage.write_json", side_effect=OSError(28, "No space left on device")):
            status, text = self.send(do="remove", mac=PHONE)
        self.assertEqual(status, 500)
        self.assertIn("Nothing was changed", text)
        self.assertEqual(len(inventory.found()["devices"]), 2)
        events = len(viewer.all_events())
        self.assertEqual(self.send(do="remove", mac=PHONE)[0], 303)
        self.assertNotIn("phone", self.ask("GET", "/devices")[1].partition("Known devices")[2])
        self.assertEqual(set(muted.current([])), {"192.168.1.72"})
        self.assertEqual(len(viewer.all_events()), events)
        status, text = self.send(do="remove", mac=PHONE)        # already removed in another window
        self.assertEqual(status, 400)
        self.assertIn("no longer on the list", text)

    def test_the_old_setting_can_be_undone(self):
        common.write_json(common.STATE / "alert" / "status.json", {"ignored": ["192.168.1.7", "192.168.1.8"]})
        old = ["192.168.1.7", "192.168.1.8"]
        self.assertIn("In the settings file", self.ask("GET", "/devices")[1])
        self.assertEqual(self.send(do="unmute", ip="192.168.1.7")[0], 303)
        self.assertEqual(set(muted.current(old)), {"192.168.1.8"})
        self.send(do="unmute", ip="192.168.1.8")
        self.assertEqual(muted.current(old), {})
        self.send(do="mute", ip="192.168.1.7")
        self.assertEqual(set(muted.current(old)), {"192.168.1.7"})

    def test_a_damaged_choice_means_more_emails(self):
        for text in ("", "[]", "5", '{"192.168.1.7": 1}', '{"192.168.1.7": {"time": "x", "mac": ""}}', '{"192.168.1.7": {"time": 1}}'):
            muted.FILE.write_text(text)
            self.assertEqual(muted.current([]), {}, text)
        self.assertEqual(set(muted.current([5, "::ffff:10.0.0.1"])), {"5", "10.0.0.1"})
        self.assertIn("viewer/" + muted.FILE.name, (ROOT / "update.sh").read_text())


class UsageCountTest(PageCase):
    def setUp(self):
        super().setUp()
        for path in (common.COUNTING, counter.SENT):
            path.unlink(missing_ok=True)
            self.addCleanup(path.unlink, missing_ok=True)

    def test_when_it_is_sent(self):
        with mock.patch.object(counter, "send", return_value=True) as send:
            def sent_at(now):
                send.reset_mock()
                counter.check(now)
                return send.called
            start = 1_800_000_000
            self.assertFalse(sent_at(start))                            # a day to say no
            self.assertFalse(sent_at(start + counter.DAY - 1))
            self.assertTrue(sent_at(start + counter.DAY))
            self.assertFalse(sent_at(start + counter.WEEK))
            self.assertTrue(sent_at(start + counter.WEEK + counter.DAY))
            last = common.read_json(counter.SENT, {})["last"]
            send.return_value = False                                   # a failure is skipped, not repeated
            self.assertTrue(sent_at(last + counter.WEEK))
            self.assertFalse(sent_at(last + counter.WEEK + 60))
            self.assertEqual(common.read_json(counter.SENT, {})["last"], last)
            self.assertFalse(sent_at(5))                                # the clock went back, then right again
            self.assertFalse(sent_at(5 + 60))
            common.write_json(common.COUNTING, {"on": False})
            self.assertFalse(sent_at(last + 9 * counter.WEEK))
            common.write_json(common.COUNTING, {"on": True})            # turned on again: a day to change your mind
            self.assertFalse(sent_at(last + 9 * counter.WEEK + 60))
            with mock.patch.object(counter, "VERSION", "9.9.9"):        # an update waits a day too
                self.assertFalse(sent_at(last + 10 * counter.WEEK))

    def test_what_is_sent(self):
        self.addCleanup(common.SCANNING.unlink, missing_ok=True)
        for scanning in ("on", "off"):
            common.write_json(common.SCANNING, {"on": scanning == "on"})
            with mock.patch("urllib.request.urlopen") as ask:
                self.assertTrue(counter.send())
            request = ask.call_args[0][0]
            self.assertEqual(request.full_url, "https://mhp-count.goatcounter.com/count?p=/active/"
                                               f"{common.VERSION}/scanning-{scanning}")
        self.assertEqual(request.header_items(), [("User-agent", f"mhp-count/{common.VERSION} (Linux)")])
        self.assertIsNone(request.data)
        with mock.patch("urllib.request.urlopen", side_effect=OSError("no route")), mock.patch("builtins.print"):
            self.assertFalse(counter.send())

    def test_a_damaged_choice_means_no(self):
        self.assertTrue(common.may_count())
        for text in ("", "{", "[]", "{}", '{"on": 1}', '{"on": false}'):
            common.COUNTING.write_text(text)
            self.assertFalse(common.may_count(), text)

    def test_the_switch(self):
        def press(**form):
            return self.ask("POST", "/count", viewer.urllib.parse.urlencode({"code": viewer.DEVICES_CODE, **form}))[0]
        self.assertRegex(self.ask("GET", "/")[1], 'Usage count: on <a class="button" href="/count">Turn off')
        page = self.ask("GET", "/count")[1]
        for expected in (counter.address(), "No private data is collected", "not your IP address", f'href="{counter.PRIVACY}"'):
            self.assertIn(expected, page)
        self.assertEqual((press(code="x", do="off"), press(do="x")), (403, 400))
        self.assertTrue(common.may_count())
        self.assertEqual(press(do="off"), 303)
        self.assertFalse(common.may_count())
        self.assertRegex(self.ask("GET", "/")[1], 'Usage count: off <a class="button" href="/count">Turn on')
        self.assertEqual(press(do="on"), 303)
        self.assertTrue(common.may_count())

    def test_the_installer_and_updater_know_it(self):
        for script in ("install.sh", "update.sh"):
            text = (ROOT / script).read_text()
            self.assertIn("--no-count", text)
            self.assertIn("viewer/" + common.COUNTING.name, text)
            self.assertIn('{"on": false}', text)


class ConfigureTest(unittest.TestCase):
    def test_lists_agree(self):
        names = {configure.make_persona()["name"] for _ in range(20)}
        self.assertGreater(len(names), 1)                   # never one fixed name in public code
        self.assertEqual({configure.device_name(name) for name in names}, names)
        self.assertEqual(configure.make_persona("Mine")["name"], "Mine")
        configure.HERE = ROOT / "units"
        rules = configure.firewall(configure.admin_network("192.168.1.5"), 22022, 990, 991, 992)
        self.assertNotRegex(rules, "@[A-Z]")
        self.assertIn("meta skuid { root, 990 } tcp dport 587 accept", rules)
        self.assertIn(f"meta skuid @may_scan ip ttl 1 udp dport {sweep.PORT} accept\n\t\tmeta skuid 991 drop", rules)
        self.assertNotRegex(rules.split("set may_scan {")[1].split("}")[0], "elements")     # shut at every start
        self.assertRegex(rules, r"(?s)@may_count ip daddr != \{ 10.*tcp dport 443 accept.*skuid 992 drop.*oif lo accept")
        self.assertNotRegex(rules.split("set may_count {")[1].split("}")[0], "elements")
        self.assertIn("ip saddr 192.168.1.5/32 tcp dport 22022 accept", rules)
        self.assertEqual(rules.count(f"size {scanwatch.SET_SIZE}"), 6)
        self.assertEqual(configure.decoy_socket().count("ListenStream="), len(common.DECOYS))
        self.assertEqual(decoy.SERVICES.keys(), common.DECOYS.keys())

    def test_every_program_is_installed_and_removed(self):
        for unit in (ROOT / "units").glob("honeypot-*.service"):
            name = unit.stem.split("-")[1]
            for file in ("install.sh", "confirm.sh", "uninstall.sh"):
                self.assertRegex((ROOT / file).read_text(), rf"honeypot-{name}|[{{,]{name}[,}}]", file)

    def test_the_decoy_cannot_read_the_other_parts(self):
        unit = (ROOT / "units/honeypot-decoy.service").read_text()
        hidden = {Path(p).name for line in re.findall("InaccessiblePaths=(.*)", unit) for p in line.split()}
        self.assertEqual(hidden, {"scan", "signin", "viewer", "inventory", "count"})        # "alert" has CLEARED
        made = re.search(r"for name in ([a-z ]+); do[^\n]*\n\tinstall -d -m 750", (ROOT / "install.sh").read_text())
        self.assertLessEqual(hidden, set(made[1].split()))                                  # or it would not start
        self.assertGreater(int(re.search(r"LimitFSIZE=(\d+)M", unit)[1]) * 1_000_000, 2 * common.MAX_LOG_BYTES)

    def test_memory_limits(self):
        shared, page = ((ROOT / "units" / file).read_text() for file in ("hardening.conf", "honeypot-viewer.service"))
        limit, tasks = (int(re.search(rf"(?m)^{name}=(\d+)", shared)[1]) for name in ("LimitDATA", "TasksMax"))
        self.assertIn(f"\nMemoryMax={limit}M\n", shared)
        # Idle connections to the page must leave most of the limit for making it.
        self.assertLess(tasks * int(re.search(r"(?m)^LimitSTACK=(\d+)M", page)[1]), limit / 2)

    def test_another_firewall_is_noticed_before_an_update(self):
        labels = re.findall(r'need "(no [^"]+)" no_', (ROOT / "install.sh").read_text())
        pattern = re.search(r"grep -E '([^']+)'", (ROOT / "update.sh").read_text())[1]
        self.assertEqual(len(labels), 2)
        for label in labels:
            self.assertRegex(f"  PROBLEM  {label}", pattern)

    def test_undo_marker_agrees(self):
        # The startup undo works only if all three name the same file.
        for file in ("install.sh", "confirm.sh", "units/honeypot-undo.service"):
            self.assertIn("/etc/honeypot/unconfirmed", (ROOT / file).read_text(), file)

    def test_hardening_is_undone(self):
        for file in ("previous-services", "/etc/apt/apt.conf.d/52honeypot", "/etc/sysctl.d/90-honeypot.conf"):
            for script in ("install.sh", "uninstall.sh"):
                self.assertIn(file, (ROOT / script).read_text(), script)

    def test_bad_answers(self):
        for bad in ("", "-a", "a-", "a b", "a" * 16, "a;reboot", "a\n"):
            self.assertRaises(ValueError, configure.device_name, bad)
        for bad in ("", "0.0.0.0/0", "10.0.0.0/8", "x; reboot", "127.0.0.1"):
            self.assertRaises(ValueError, configure.admin_network, bad)
        for bad in ("22", "5900", "8080", "40000", "x"):
            self.assertRaises(ValueError, configure.port_number, bad)


if __name__ == "__main__":
    unittest.main()

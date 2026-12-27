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

import alerter, checkin, common, configure, decoy, devices, email_setup, mail, report, scanwatch, signinwatch, viewer  # noqa: E402

for name in ("decoy", "scan", "signin", "alert", "viewer"):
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
                self.assertEqual(scanwatch.read_macs(gateway), {
                    "10.0.0.5": {"aa:aa:aa:aa:aa:aa"},
                    "10.9.0.5": {"bb:bb:bb:bb:bb:bb (gateway's)"}})
                replies["show"] = []            # the cable drops, and it is forgotten

    def test_full_list_is_reported_once(self):
        log = FakeLog()
        finder = scanwatch.ScanFinder(log)
        for size in (10, 16000, 16384, 10):
            finder.check_space([size, 0])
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
        self.assertIn("2 more", self.state["queue"][2]["message"])
        self.assertEqual(self.state["signins"], {})

    def test_hourly_limit(self):
        for i in range(700):
            self.touch(0, f"10.2.{i // 250}.{i % 250}")
        self.alerts.tick(11)
        self.assertEqual(len(self.titles()), 21)
        self.assertEqual(self.titles()[-1], "Many alerts")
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
        health.check({"decoy": 1, "scan": None}, day + 86400 + 7200, 400)
        self.assertIn("1 thing needs attention", self.titles()[-1])
        self.assertIn("The scan part has stopped", self.state["queue"][-1]["message"])
        self.assertRegex(self.state["queue"][-1]["message"], "Part stopped +1")
        health.check({"decoy": 1, "scan": 1}, day + 86400 + 7200, 401)
        self.assertEqual(self.titles()[-1], "Recovered")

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


class ClearLogTest(unittest.TestCase):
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

    def test_page_shows_its_icon_and_version(self):
        with mock.patch.dict(viewer.Handler.PAGES, {
                "/logo.svg": ("image/svg+xml", (ROOT / "images/logo.svg").read_text)}):
            self.assertIn("<svg", self.ask("GET", "/logo.svg")[1])
        page = self.ask("GET", "/")[1]
        for heading in ("<h1>My Honeypot</h1>", "<h1>Honeypot</h1>"):       # the Apple Shortcut, new and old
            self.assertIn(heading, page)
        self.assertIn(f"Version {common.VERSION}", page)
        self.assertIn(f"**Version:** {common.VERSION}\n", (ROOT / "README.md").read_text())
        self.assertEqual(re.search(r"## \[(.+?)\]", (ROOT / "CHANGELOG.md").read_text())[1], common.VERSION)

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
        self.assertIn("All 2 events", text)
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
        self.assertIn("All 1 events", self.alerter_turn()[2])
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
        self.alerter_turn(lambda *_: common.write_json(common.CLEAR_REQUEST, {}), steady=99)
        self.erase()
        self.assertEqual(len(viewer.all_events()), 2)

    def test_events_the_alerter_has_not_read_are_kept(self):
        self.press()
        list(self.reader.new_events())
        self.logs["decoy"].write("connect", "10.0.0.3", decoy="VNC")
        with mock.patch("mail.send") as send:
            alerter.clear_log(self.reader, self.sender, 0)
        self.assertIn("All 2 events", send.call_args[0][2])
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
            mail.send(MAIL, "Log cleared", "text", ("log.csv", b"a,\xc3\xa9\r\n"))
        message = smtp.return_value.__enter__.return_value.send_message.call_args[0][0]
        part, = message.iter_attachments()
        self.assertEqual((part.get_filename(), part.get_payload(decode=True)), ("log.csv", b"a,\xc3\xa9\r\n"))


class ConfigureTest(unittest.TestCase):
    def test_lists_agree(self):
        names = {configure.make_persona()["name"] for _ in range(20)}
        self.assertGreater(len(names), 1)                   # never one fixed name in public code
        self.assertEqual({configure.device_name(name) for name in names}, names)
        self.assertEqual(configure.make_persona("Mine")["name"], "Mine")
        configure.HERE = ROOT / "units"
        rules = configure.firewall(configure.admin_network("192.168.1.5"), 22022, 990)
        self.assertNotRegex(rules, "@[A-Z]")
        self.assertIn("meta skuid { root, 990 } tcp dport 587 accept", rules)
        self.assertIn("ip saddr 192.168.1.5/32 tcp dport 22022 accept", rules)
        self.assertEqual(rules.count(f"size {scanwatch.SET_SIZE}"), 6)
        self.assertEqual(configure.decoy_socket().count("ListenStream="), len(common.DECOYS))
        self.assertEqual(decoy.SERVICES.keys(), common.DECOYS.keys())

    def test_every_program_is_installed_and_removed(self):
        for unit in (ROOT / "units").glob("honeypot-*.service"):
            name = unit.stem.split("-")[1]
            for file in ("install.sh", "confirm.sh", "uninstall.sh"):
                self.assertRegex((ROOT / file).read_text(), rf"honeypot-{name}|[{{,]{name}[,}}]", file)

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

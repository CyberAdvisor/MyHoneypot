"""The alerter: turns events into a few useful emails.

Each source gets one alert when it touches a decoy and one if it scans. Anything
further is held for a summary. Also sends the daily check-in, and warns if
another part goes silent. New devices found by device scanning are emailed
too. Every sign-in to the Pi's real SSH is alerted too. All progress is saved, so a restart loses nothing.
"""
import io
import json
import os
import time
import zipfile
from functools import partial

import checkin
import devices
import inventory
import layout
import mail
import report
from common import (CLEAR_REQUEST, CLEARED, CONFIG, STATE, WATCHED, WRITERS, beat,
                    beat_age,
                    digest, log_path, newest_first, older, parse_event, parse_events, read_json, write_json)

GATHER_SECONDS = 10             # wait this long for every decoy touched, and the MAC
FIRST_SUMMARY = 15 * 60         # then summaries, spaced further and further out
LONGEST_SUMMARY = 4 * 3600
ALERTS_PER_HOUR = 20
SIGN_IN_SECONDS = 10 * 60      # repeats of one sign-in are gathered for this long
MAX_SOURCES = 500
MAX_QUEUE = 50
SHOWN_PORTS = 12
STEPS = ("If you know this device and were using it just then, an app on it may be looking "
         "around the network. Watch for repeats.",
         "If not, find it in your router by its MAC or IP address, and block it.")
TRUST = ("If you trust it and this keeps happening, add its IP address to ignore_sources. See "
         "\"Settings\" in the README.")
NEW_STEPS = ("Did you or a guest just add or reset something? If so, this is probably it. Add it to "
             "your known devices on the Devices page.",
             "If not, find it in your router by its MAC or IP address, and block it. Then change your "
             "Wi-Fi password.")
PRIVATE_STEP = ("Phones, tablets and computers can change their private MAC address, and then look new. If it is one of "
                "yours, press \"It is one of my known devices\" beside it on your Devices page. To stop "
                "it on an iPhone or iPad: Settings, Wi-Fi, the (i) beside your network, Private Wi-Fi Address, Fixed.")
FIRST_STEPS = ("Look for anything you don't recognize. Being on this list doesn't mean a device is safe, only "
               "that it was there first.",
               "Give the ones you know a name on your Devices page.",
               "A device that was asleep or switched off is missing here, and will be reported as new when "
               "it returns.")
LISTED_NEW = 30                 # devices described in one email
JUST_ADDED = 15 * 60            # a visitor this new to the list was not on it when it came
ZIP_BYTES = 1_000_000           # a longer log than this is sent compressed
SILENT_SECONDS = 120            # a part is in trouble after this long


class EventReader:
    """Follows the event files, remembering its place in each."""

    def __init__(self, places):
        self.places = places                        # writer -> [file id, offset]
        self.damaged = set()                        # writers whose log held something unreadable

    def new_events(self):
        for writer in WRITERS:
            current = log_path(writer)
            file_id, offset = self.places.get(writer, [None, 0])
            for path in (older(current), current):
                try:
                    with path.open("rb") as f:
                        found = path.stat().st_ino
                        if path != current and found != file_id:
                            continue                # already finished with it
                        f.seek(offset if found == file_id else 0)
                        data = f.read()
                        data = data[:data.rfind(b"\n") + 1]     # whole lines only
                        end = (offset if found == file_id else 0) + len(data)
                except FileNotFoundError:
                    continue
                except OSError:
                    self.damaged.add(writer)
                    continue
                self.places[writer] = [found, end]
                for line in data.split(b"\n"):
                    if event := parse_event(line, writer):
                        yield event
                    elif line.strip():              # not just erased
                        self.damaged.add(writer)

    def finished(self, writer):
        """What has been read of each of a writer's files, so that a clearing
        never erases an event before it could cause an alert."""
        current = log_path(writer)
        file_id, offset = self.places.get(writer, [None, 0])
        parts = []
        for path in (current, older(current)):
            try:
                with path.open("rb") as f:
                    if os.fstat(f.fileno()).st_ino == file_id:
                        parts.append(f.read(offset))
                    elif parts:                     # older than the one being read
                        parts.append(f.read())
            except OSError:
                pass
        return [part for part in parts if part.strip()]


class Alerts:
    """Decides what to send. `state` is plain data so it can be saved whole."""

    def __init__(self, state, ignore=(), networks=None):
        self.state, self.ignore = state, set(ignore)
        self.networks = networks or {}              # your names for them
        state.setdefault("sources", {})
        state.setdefault("macs", {})                # source -> MAC address
        state.setdefault("known", {})               # MAC or address -> when first alerted on
        state.setdefault("known_since", time.time())
        state.setdefault("queue", [])
        state.setdefault("signins", {})             # recent real sign-ins
        state.setdefault("damaged", {})             # writer -> when its damaged log was last reported
        state.setdefault("hour", [0, 0])            # when it began, alerts so far
        data = inventory.found()                    # [which list, the last scan reported]
        state.setdefault("scans", [data.get("id"), data.get("scan", 0)])
        state.setdefault("tally", checkin.new_tally(time.time()))   # for the daily check-in

    def handle(self, event, now):
        source, kind = event["source"], event["kind"]
        if "mac" in event:
            macs = self.state["macs"]
            macs.pop(source, None)                  # so that the newest is last
            macs[source] = event["mac"]
            if len(macs) > MAX_SOURCES:
                del macs[next(iter(macs))]
        if kind == "signin":
            self.signed_in(event, now)
            return
        if source in self.ignore or kind == "probe":
            return                                  # shown on the web page only
        if kind == "login":                         # counted; what was typed is never emailed
            if s := self.state["sources"].get(source):
                s["logins"] = s.get("logins", 0) + 1
            return
        if kind == "flood":
            self.alert("Scan flood", now, lambda: self.queue(
                "Scan flood", "So many attempts are arriving that some scans, or the MAC "
                "addresses of some visitors, may be missed for the next hour."))
            return
        checkin.count_device(self.state["tally"], source,
                             "port scan" if kind == "scan" else event.get("decoy"),
                             event["count"] if kind == "skipped" else 1)
        sources = self.state["sources"]
        if source not in sources and len(sources) >= MAX_SOURCES:
            source = "many addresses"
        s = sources.setdefault(source, {"decoys": [], "send_at": None, "touched": False,
                                        "scanned": False, "extra": 0, "wait": FIRST_SUMMARY,
                                        "summary_at": now + FIRST_SUMMARY})
        if kind == "connect" and not s["touched"]:
            if event["decoy"] not in s["decoys"]:
                s["decoys"].append(event["decoy"])
            s["send_at"] = s["send_at"] or now + GATHER_SECONDS
            s["first"] = s.get("first") or event["time"]
        elif kind == "scan" and not s["scanned"]:
            s["scanned"] = True
            # Only a completed connection proves that an address is real.
            did = [layout.line("When", self.clock(event["time"])),
                   layout.row("Ports tried", f"{event['count']} or more: "
                              + ", ".join(event["ports"][:SHOWN_PORTS]))]
            if not s["decoys"]:
                did.append(layout.row("Source", "unconfirmed: it never completed a connection, so "
                                      "its address could be faked"))
            self.alert("Port scan", now, lambda: self.report(
                "Port scan by {}", source, "{} is looking for open ports on the Pi.", did, STEPS, now))
        else:
            s["extra"] += event["count"] if kind == "skipped" else 1

    def signed_in(self, event, now):
        """Alert on a real sign-in, whatever the ignore list or hourly limit say,
        so that nobody can hide one behind a flood of other alerts."""
        self.state["tally"]["signins"] += 1
        who = f"{event['username']} from {self.who(event['source'])} using key {event['key']}"
        s = self.state["signins"].get(who)
        if s:
            s["extra"] += 1
            return
        self.state["signins"][who] = {"extra": 0, "until": now + SIGN_IN_SECONDS}
        self.report("SSH sign-in from {}", event["source"], "{} signed in to the Pi itself, not a decoy.\n\n"
                    + layout.line("When", self.clock(event["time"])), None,
                    ("If this was you, there is nothing to do.", "If not, unplug the Pi."), now)

    def log_damaged(self, writer, now):
        """Say that part of a log could not be read, at most once a day for each. Like a
        sign-in, it is outside the hourly limit."""
        if 0 <= now - self.state["damaged"].get(writer, -86400) < 86400:
            return
        self.state["damaged"][writer] = now
        checkin.count_alert(self.state["tally"], "Damaged log")
        self.queue("Damaged log", layout.join(
            layout.paragraph(f"Something in the log of the {writer} part could not be read, so it was "
                             "skipped. Everything else still works."),
            layout.steps(("If the Pi just lost power, or its storage was full, that explains it. There is "
                          "nothing to do.",
                          "If not, someone may have broken into that part. Unplug the Pi, and set it up "
                          "again on a newly written memory card."))), columns=True)

    def tick(self, now):
        """Send whatever has come due."""
        for who, s in list(self.state["signins"].items()):
            if now >= s["until"]:
                del self.state["signins"][who]
                if s["extra"]:
                    self.queue("More SSH sign-ins", f"{who} signed in to the Pi {s['extra']} "
                               "more time(s) in the 10 minutes after the last alert.")
        for source, s in list(self.state["sources"].items()):
            if s["send_at"] and now >= s["send_at"]:
                s["touched"], s["send_at"] = True, None
                self.alert("Decoy touched", now, partial(self.touched, source, s, now))
            if now >= s["summary_at"]:
                if not s["extra"]:
                    del self.state["sources"][source]       # quiet again
                    continue
                self.alert("Still active", now, partial(self.still_active, source, dict(s), now))
                s["extra"] = 0
                s["wait"] = min(s["wait"] * 2, LONGEST_SUMMARY)
                s["summary_at"] = now + s["wait"]

    def touched(self, source, s, now):
        number = len(s["decoys"])
        self.report("Decoy touched by {}", source,
                    f"{{}} connected to {number} decoy{'' if number == 1 else 's'} on the Pi.",
                    [layout.line("When", self.clock(s["first"])),
                     layout.row("Decoys", ", ".join(s["decoys"])), self.sign_in_row(s)], STEPS, now)

    def still_active(self, source, s, now):
        did = [layout.line("More attempts", s["extra"], "since the last email about it")]
        if s["decoys"]:
            did += [layout.row("Decoys", ", ".join(s["decoys"])), self.sign_in_row(s)]
        self.report("Still active: {}", source, "{} is still trying the Pi.", did, (*STEPS, TRUST), now)

    @staticmethod
    def sign_in_row(s):
        number = s.get("logins", 0)
        return layout.row("Sign-in tried", f"yes, {number} time{'' if number == 1 else 's'} (details on "
                          "your web page)" if number else "not so far")

    def report(self, title, source, opening, did, steps, now):
        """Queue an email about one device. {} in `title` and `opening` becomes
        its name or, without one, its address. `did` is None if `opening` says it all."""
        mac, name = self.state["macs"].get(source, ""), devices.name(source)
        label, made_by, listing = self.on_the_list(source, mac, now)
        who = label or name or source
        device = [layout.row("Device", f"{label} (your name for it)" if label
                             else f"{name} (a name it chose itself, so it can be faked)" if name
                             else "name not known"), *made_by, layout.line("IP address", source),
                  layout.row("MAC address", mac or "not known"),
                  layout.row("Network", devices.network(source, self.networks)), *listing,
                  layout.row("Seen before", self.seen_before(source, mac, now))]
        sections = [[opening.format(who)], ["WHO", *device]]
        if did:
            sections.append(["WHAT IT DID", *did])
        self.queue(title.format(who), layout.join(*sections, layout.steps(steps)), columns=True)

    @staticmethod
    def on_the_list(source, mac, now):
        """(your label, [its maker], [whether it is in your device list]) for one address.
        Nothing is said if there is no list. Being on it never holds back an alert."""
        data = inventory.found()
        listed = inventory.listed(data, read_json(inventory.NOTES, {}))
        if not listed:
            return "", [], []
        own_macs = [m for m in mac.split(", ") if m and "gateway" not in m]
        device, match = inventory.find(listed, source, own_macs)
        old = "" if inventory.settings()["on"] else \
            f". Scanning is off, and the list is from {time.strftime('%b %-d', time.localtime(data.get('last', now)))}"
        label, made_by = "", []
        if match == "mac" and "visited" in device and now - device["first"] < JUST_ADDED:
            text, device = "no, it was added just now", None
        elif match == "mac":
            label = device["label"]
            text = (f"yes, {'a known device' if device['known'] else 'but NOT a known device yet'}, first seen "
                    f"{time.strftime('%b %-d', time.localtime(device['first']))}. A MAC address can be copied, "
                    "so this is not proof")
            if maker := inventory.maker(device):
                made_by = [layout.row("Maker", maker)]
        elif match == "ip" and own_macs:
            text = f"no. This IP address was last used by {inventory.described(device)}, but the MAC is different"
        elif match == "ip":
            text = (f"perhaps. This IP address was last used by {inventory.described(device)}, but the visitor's "
                    "own MAC is not known")
        else:
            text = "no"
        return label, made_by, [layout.row("In your devices", text + old)]

    def scans(self, now):
        """Email what device scanning found since the last time: the devices there at a
        network's first scan as one list, and new ones together in another email."""
        data = inventory.found()
        which, number = self.state["scans"]
        if data.get("id") != which:
            number = 0
        if not data or data["scan"] == number and data["id"] == which:
            return
        self.state["scans"] = [data["id"], data["scan"]]
        listed = inventory.listed(data, read_json(inventory.NOTES, {}))
        fresh = [d | {"mac": mac} for mac, d in data["devices"].items() if d.get("scan", 0) > number]
        first = [d for d in fresh if d.get("baseline")]
        new = [d for d in fresh if not d.get("baseline")]
        if first:
            self.first_list(first)
        if new:
            checkin.count_alert(self.state["tally"], "New device")
            self.new_devices(new, listed)

    def first_list(self, found):
        networks = {}
        for device in found:
            for ip, vlan in device["places"]:
                networks.setdefault(vlan, []).append((ip, device))
        sections = []
        for vlan, members in sorted(networks.items()):
            members.sort(key=lambda member: [int(part) for part in member[0].split(".")])
            sections.append([inventory.network_name(vlan, self.networks).upper(), *(
                layout.row(ip, ", ".join(filter(None, (
                    d["name"] or "name not known",
                    "your router" if d.get("router") else "private address" if inventory.hidden(d) else d["maker"]))))
                for ip, d in members)])
        number = f"{len(found)} device{'' if len(found) == 1 else 's'}"
        self.queue(f"Device scanning started, {number} found", layout.join(
            layout.paragraph("These devices answered the first scan. From now on, you get an email when a new "
                             "one appears."), *sections, layout.steps(FIRST_STEPS)), columns=True)

    def new_devices(self, new, listed):
        details = []
        for d in new[:LISTED_NEW]:
            ip, vlan = d["places"][0]
            after = listed.get(d.get("after")) or next(
                (one for one in listed.values() if d.get("after") in one["macs"]), None)
            made_by = inventory.maker(d) or "not known"
            details.append(["WHO", layout.row("Device", d["name"] or "name not known"),
                            layout.row("Maker", made_by), layout.line("IP address", ip),
                            layout.line("MAC address", d["mac"], "(private address)" if inventory.hidden(d) else ""),
                            layout.row("Network", inventory.network_name(vlan, self.networks)),
                            layout.line("First seen", self.clock(d["first"]))]
                           + ([layout.row("IP last used by", inventory.described(after))]
                              if after else []))
        d, network = new[0], inventory.network_name(new[0]["places"][0][1], self.networks)
        unsure = sum(inventory.hidden(d) for d in new)      # may be a device you have, with a changed address
        sure = len(new) - unsure
        if len(new) > 1:
            title = " and ".join(filter(None, (
                f"{sure} new" if sure else "", f"{unsure} new or returning" if unsure else ""))) + " devices"
            opening = f"{len(new)} addresses not seen before are on your network." + (
                f" {unsure} of them {'is a' if unsure == 1 else 'are'} private MAC address{'' if unsure == 1 else 'es'}, so may "
                "be a device you already have." if unsure else "")
        elif details[0][-1].startswith("  IP last used"):
            title = f"New MAC address on an IP used before, {d['places'][0][0]}"
            opening = "A device not seen before is using an IP address that another one used last."
        else:
            title = f"New device on {network}" + (f", made by {d['maker']}" if d["maker"] else "")
            if unsure:
                title = f"New or returning device on {network}"
            opening = ("A device has joined with a private MAC address not seen before. It may be new, or a phone, "
                       "tablet or computer you already have." if unsure else "A device not seen before has joined your network.")
        if len(new) > LISTED_NEW:
            details.append([f"And {len(new) - LISTED_NEW} more, on your Devices page."])
        steps = NEW_STEPS + ((PRIVATE_STEP,) if any(inventory.hidden(d) for d in new) else ())
        self.queue(title, layout.join(layout.paragraph(opening), *details, layout.steps(steps)), columns=True)

    def seen_before(self, source, mac, now):
        """Whether it was in an earlier alert, by MAC unless that is the gateway's."""
        def day(seconds):
            return time.strftime("%b %-d, %Y", time.localtime(seconds))
        known, key = self.state["known"], source if not mac or "gateway" in mac else mac
        if key in known:
            return f"yes, first on {day(known[key])}"
        known[key] = now
        if len(known) > MAX_SOURCES:
            del known[next(iter(known))]
        return f"no, first alert about it since {day(self.state['known_since'])}"

    def who(self, source):
        mac = self.state["macs"].get(source)
        return f"{source}, MAC {mac}," if mac else source

    def alert(self, title, now, send):
        """Count an alert, and call `send` to queue it if within the hourly limit."""
        started, count = self.state["hour"]
        if not 0 <= now - started < 3600:
            started, count = now, 0
        count += 1
        self.state["hour"] = [started, count]
        checkin.count_alert(self.state["tally"], title)
        if count <= ALERTS_PER_HOUR:
            send()
            return
        self.state["tally"]["unsent"] += 1
        if count == ALERTS_PER_HOUR + 1:
            self.queue("Many alerts", "Alerts are paused for up to an hour. "
                       "The web page has the full list.")

    def queue(self, title, text, **options):
        """`options` are passed on to mail.send()."""
        del self.state["queue"][:-(MAX_QUEUE - 1)]          # drop the oldest
        self.state["queue"].append({"title": title, "message": text, **options})

    @staticmethod
    def clock(seconds):
        return time.strftime("%b %d %H:%M", time.localtime(seconds))


class Health:
    """Daily check-in, and a warning when a part stops reporting."""

    def __init__(self, state, alerts, hour):
        self.state, self.alerts, self.hour = state, alerts, hour
        self.started = None
        state.setdefault("down", [])
        self.silent_since = {}

    def check(self, ages, now, steady):
        """`steady` is a clock that never jumps, unlike a Pi's after a reboot."""
        if self.started is None:
            self.started = steady
        for name, age in ages.items():
            if age is not None and age < SILENT_SECONDS:
                self.silent_since.pop(name, None)
                if name in self.state["down"]:
                    self.state["down"].remove(name)
                    self.alerts.queue("Recovered", f"The {name} part is working again.")
            elif steady - self.silent_since.setdefault(name, steady) >= SILENT_SECONDS \
                    and name not in self.state["down"]:
                self.state["down"].append(name)
                checkin.count_alert(self.state["tally"], "Part stopped")
                self.alerts.queue("Part stopped", f"The {name} part has stopped. "
                                  "Restarting the Pi usually fixes this.")
        self.daily(now, steady - self.started)

    def daily(self, now, running):
        local = time.localtime(now)
        today = time.strftime("%Y-%m-%d", local)
        first_run = "checked_in" not in self.state
        if first_run or (local.tm_hour >= self.hour and self.state["checked_in"] != today):
            self.state["checked_in"] = today
            title, text = checkin.compose(self.state["tally"], self.state["macs"],
                                          self.state["down"], now, running)
            self.alerts.queue(title, text, columns=True)
            self.state["tally"] = checkin.new_tally(now, checkin.reading(checkin.processor))


class Sender:
    """Delivers the queue in order, backing off while the service is unreachable."""

    def __init__(self, settings):
        self.settings = settings
        self.delay, self.next_try = 0, 0
        self.status = {"last_sent": None, "last_error": None}

    def deliver(self, queue, steady):
        while queue and steady >= self.next_try:
            options = {k: v for k, v in queue[0].items() if k not in ("title", "message")}
            if not self.send(steady, queue[0]["title"], queue[0]["message"], **options):
                return
            queue.pop(0)

    def send(self, steady, *message, **options):
        """Return True if it was sent. If not, note why and when to try again."""
        try:
            mail.send(self.settings, *message, **options)
        except (OSError, ValueError) as error:
            self.failed(steady, mail.explain(error))
            return False
        self.delay = 0
        self.status.update(last_sent=int(time.time()), last_error=None)
        return True

    def failed(self, steady, why):
        self.delay = min(max(self.delay * 2, 10), 600)
        self.next_try = steady + self.delay
        self.status["last_error"] = [int(time.time()), why]


def clear_log(reader, sender, steady):
    """If the web page asked for it, email the whole log, then have it erased.

    The email is outside the hourly limit and cannot be turned off, so nobody
    can clear the log unnoticed. Without it, nothing is erased.
    """
    wanted, done = read_json(CLEAR_REQUEST, {}).get("id"), read_json(CLEARED, {})
    if not wanted or wanted == done.get("id") or steady < sender.next_try:
        return
    try:
        write_json(CLEARED, done)       # if this cannot be saved, the email would go out repeatedly
    except OSError as error:
        sender.failed(steady, f"The Pi cannot save files ({error.strerror}), so the log was not "
                              "cleared. Its memory card may be full or failing. Restart the Pi.")
        return
    parts = {writer: reader.finished(writer) for writer in WRITERS}
    events = newest_first(event for writer, files in parts.items() for data in files
                          for event in parse_events(data.split(b"\n"), writer))
    name = time.strftime("honeypot-log-%Y-%m-%d-%H%M.csv")
    content = report.spreadsheet(events)
    if len(content) > ZIP_BYTES:
        packed = io.BytesIO()
        with zipfile.ZipFile(packed, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr(name, content)
        name, content = name + ".zip", packed.getvalue()
    text = (f"{Alerts.clock(time.time())}: Clear log was used on your web page. All {len(events)} "
            "events are attached, with any usernames and passwords typed into the decoys, and are "
            "now being erased from the Pi. If this was not you, unplug the Pi.")
    if sender.send(steady, "Log cleared", text, (name, content)) \
            and read_json(CLEAR_REQUEST, {}).get("id") == wanted:       # not cancelled meanwhile
        write_json(CLEARED, {"id": wanted, "time": int(time.time()), "sent": {
            writer: [[len(data), digest(data)] for data in files] for writer, files in parts.items()}})


def main():
    config = read_json(CONFIG / "alert.json", None)
    folder = STATE / "alert"
    state = read_json(folder / "state.json", {})
    reader = EventReader(state.setdefault("places", {}))
    alerts = Alerts(state, config["ignore_sources"], config.get("networks"))
    health = Health(state, alerts, config["check_in_hour"])
    sender = Sender(config)
    saved = saved_status = None
    while True:
        now, steady = time.time(), time.monotonic()
        for event in reader.new_events():
            alerts.handle(event, now)
        while reader.damaged:
            alerts.log_damaged(reader.damaged.pop(), now)
        alerts.tick(now)
        alerts.scans(now)
        health.check({name: beat_age(name) for name in WATCHED}, now, steady)
        sender.deliver(state["queue"], steady)
        if not state["queue"]:                      # alerts go first
            clear_log(reader, sender, steady)
        # Write only on change, to spare the SD card.
        if (snapshot := json.dumps(state)) != saved:
            write_json(folder / "state.json", state, private=True)
            saved = snapshot
        status = {**sender.status, "waiting": len(state["queue"]),
                  "networks": alerts.networks}      # for the Devices page, which cannot read the settings
        if status != saved_status:
            write_json(folder / "status.json", status)
            saved_status = status
        beat("alert")
        time.sleep(2)


if __name__ == "__main__":
    main()

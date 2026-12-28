"""Shared pieces: the decoy list, file locations, and the event log.

Every program runs as its own account. Each one writes only to its own folder
under STATE; the shared "honeypot" group lets the others read it.
"""
import bisect
import collections
import hashlib
import ipaddress
import json
import os
import time
from pathlib import Path

VERSION = "1.2.0"           # shown on the web page; CHANGELOG.md says what each one brought

# The single list of decoy ports. configure.py builds the firewall and the
# systemd socket from it, so the three can never disagree.
DECOYS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    80: "Web login",
    443: "Secure web",
    445: "File sharing",
    3389: "Remote Desktop",
    5000: "NAS login",
    5555: "Android debugging",
    5900: "VNC",
}
VIEWER_PORT = 8080
MAIL_PORT = 587             # encrypted sending; the only outside port the alerter may use

# Overridable so the tests can run without touching system folders.
STATE = Path(os.environ.get("HP_STATE", "/var/lib/honeypot"))   # kept on disk
RUN = Path(os.environ.get("HP_RUN", "/run"))                    # memory only
CONFIG = Path(os.environ.get("HP_CONFIG", "/etc/honeypot"))
UPDATES = Path(os.environ.get("HP_UPDATES", "/var/lib/apt/periodic"))   # Debian's own notes

# Clearing the log takes three steps, each by the program that owns the files.
# The viewer writes a request. The alerter emails the log, then lists exactly
# what it sent. Each writer erases that much of its own log, and nothing newer.
CLEAR_REQUEST = STATE / "viewer" / "clear.json"     # {"id", "time"}, or {} if cancelled
CLEARED = STATE / "alert" / "cleared.json"  # {"id", "time", "sent": {writer: [[size, digest]]}}

# Device scanning has to wait for the firewall. The viewer saves your choice, the scan
# watcher opens or shuts the firewall to match, and this file is there while it is open.
SCANNING = STATE / "viewer" / "scanning.json"
SCAN_OPEN = RUN / "honeypot-scan" / "device-scanning"

COUNTING = STATE / "viewer" / "counting.json"       # {"on"}, once you have chosen

NOT_SAVED = "Nothing was changed. Go back and try again."

# Programs that write events, and so must be watched for silence.
WRITERS = ("decoy", "scan", "signin")
WATCHED = (*WRITERS, "inventory")
# What people see them called, in emails and on the web page.
LABELS = {"decoy": "Decoys", "scan": "Scan detection", "signin": "Sign-in watch", "alert": "Alerts",
          "inventory": "Device scanning"}

# What each kind of event must hold, and which of the writers writes it.
KINDS = {
    "connect": ("decoy", {"decoy"}),
    "login": ("decoy", {"decoy", "username"}),
    "skipped": ("decoy", {"count"}),
    "probe": ("scan", {"count", "ports"}),
    "scan": ("scan", {"count", "ports"}),
    "flood": ("scan", set()),
    "signin": ("signin", {"username", "key"}),
}
NUMBERS = {"time", "count"}
TEXTS = {"source", "decoy", "username", "password", "key", "mac"}
MAX_TEXT = 300              # longer than any real one
MAC_DELAY = 15              # seconds; see with_macs()
MAC_KEEP = 3600             # seconds; the firewall remembers a MAC this long too
MAX_LOG_BYTES = 1_000_000   # per file; one older file is kept as well


def clean(value, limit=64):
    """Make attacker-supplied text safe to store: printable, one line, short."""
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    return "".join(c if c.isprintable() else "?" for c in value.strip())[:limit]


def plain_address(address):
    """Drop an IPv6 scope and turn ::ffff:1.2.3.4 back into 1.2.3.4."""
    ip = ipaddress.ip_address(address.split("%")[0])
    return str(getattr(ip, "ipv4_mapped", None) or ip)


def log_path(writer):
    return STATE / writer / "events.jsonl"


def older(path):
    """Name of the previous file after a size-capped log rolls over."""
    return path.with_name(path.name + ".1")


class EventLog:
    """Append-only event file that rolls over at a fixed size."""

    def __init__(self, writer):
        self.writer, self.path = writer, log_path(writer)
        self.erased = None          # the last clearing this has dealt with

    def write(self, kind, source, **details):
        event = {"time": int(time.time()), "kind": kind, "source": source, **details}
        if self.path.exists() and self.path.stat().st_size >= MAX_LOG_BYTES:
            self.path.replace(older(self.path))
        with self.path.open("a") as f:
            f.write(json.dumps(event) + "\n")

    def erase_sent(self):
        """Blank out whatever "Clear log" has emailed.

        The space stays, so that the alerter does not lose its place in the file.
        A failure is tried again at the next call; the web page reports it.
        """
        try:
            cleared = read_json(CLEARED, {})
            if cleared.get("id") == self.erased:
                return
            for path, size in still_held(self.writer, cleared):
                with path.open("r+b") as f:
                    f.write(b" " * (size - 1) + b"\n")
                    f.flush()
                    os.fsync(f.fileno())
        except OSError as error:
            print(f"The log could not be erased: {error}")
            return
        self.erased = cleared.get("id")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def still_held(writer, cleared):
    """[(path, size)] of what was emailed but is not erased yet. Comparing the
    content, not the name, stays right if a file has rolled over since."""
    found = []
    for size, expected in cleared.get("sent", {}).get(writer, []):
        for path in (older(log_path(writer)), log_path(writer)):
            try:
                with path.open("rb") as f:
                    if digest(f.read(size)) == expected:
                        found.append((path, size))
            except OSError:
                pass
    return found


def parse_event(line, writer):
    """The event in one line of a writer's log, or None if it is not a proper one.

    The decoy may have been broken into, and then its log can hold anything. So
    whatever could stop the program reading it, or pass for another part's event,
    is turned down here.
    """
    def is_text(value):
        return isinstance(value, str) and len(value) <= MAX_TEXT and value.isprintable()

    try:
        event = json.loads(line)
        written_by, needed = KINDS[event["kind"]]
    except (ValueError, RecursionError, LookupError, TypeError):
        return None
    good = (written_by == writer and event.keys() >= needed | {"time", "source"}
            and all(type(event[f]) is int and 0 <= event[f] < 1 << 32 for f in NUMBERS & event.keys())
            and all(is_text(event[f]) for f in TEXTS & event.keys())
            and isinstance(event.get("ports", []), list) and all(map(is_text, event.get("ports", []))))
    return event if good else None


def parse_events(lines, writer):
    """Every proper event in some lines of a log. The others were erased, are still
    being written, or are damaged."""
    return [event for line in lines if (event := parse_event(line, writer))]


def read_events(path):
    """Every proper event in a file named by log_path() or older()."""
    try:
        with path.open(errors="replace") as f:
            return parse_events(f, path.parent.name)
    except OSError:
        return []


def newest_first(events):
    return with_macs(sorted(events, key=lambda e: e["time"], reverse=True))


def with_macs(events):
    """Give each event its source's MAC address, if the scan watcher saw one.

    The scan watcher notes a visitor a few seconds after the decoy does, so the
    note used is the latest one up to MAC_DELAY seconds after the event. One more
    than MAC_KEEP seconds old is not used: the address may have changed hands.
    """
    times, macs = collections.defaultdict(list), collections.defaultdict(list)
    for event in sorted(events, key=lambda e: e["time"]):
        if "mac" in event:
            times[event["source"]].append(event["time"])
            macs[event["source"]].append(event["mac"])
    for event in events:            # changed in place: a full log is large
        source = event["source"]
        found = bisect.bisect_right(times[source], event["time"] + MAC_DELAY)
        recent = found and event["time"] - times[source][found - 1] <= MAC_KEEP
        event["mac"] = event.get("mac") or (macs[source][found - 1] if recent else "")
    return events


def heartbeat_path(name):
    return RUN / f"honeypot-{name}" / "alive"


def beat(name):
    """Tell the alerter and viewer that this program is still working."""
    heartbeat_path(name).touch()


def beat_age(name):
    """Seconds since the last heartbeat, or None if there isn't one."""
    try:
        return max(0, time.time() - heartbeat_path(name).stat().st_mtime)
    except FileNotFoundError:
        return None


def write_json(path, data, private=False):
    """Replace a small file in one step, so readers never see half of it. The other
    parts cannot read a `private` one."""
    temporary = path.with_name(path.name + ".new")
    temporary.touch(0o600 if private else 0o640)
    temporary.write_text(json.dumps(data))
    temporary.replace(path)


def read_json(path, default):
    try:
        return json.loads(path.read_text())
    except (FileNotFoundError, ValueError):
        return default


def may_count():
    """Whether you allow the weekly usage count. A choice that cannot be read counts as no."""
    try:
        return json.loads(COUNTING.read_text())["on"] is True
    except FileNotFoundError:
        return True                 # never changed
    except (OSError, ValueError, KeyError, TypeError):
        return False

"""The scan watcher: turns the firewall's list of attempts into events.

The firewall remembers, for one hour, which address tried which port. That
includes stealth scans, which never complete a connection and so are invisible
to the decoy. This program reads the list; it never touches network traffic.

Its events also carry the source's MAC address. The decoy cannot see those, but
every visit to a decoy is in the firewall's list too, so with_macs() in common.py
can fill them in.

It is the only part allowed to change the firewall, so it also opens it for device
scanning and the usage count while you have them on, and shuts it when you don't.
"""
import collections
import json
import pwd
import subprocess
import time

from common import SCAN_OPEN, SCANNING, EventLog, beat, may_count, plain_address, read_json

SETS = ("seen4", "seen6")
MAC_SETS = ("mac4", "mac6")
SET_SIZE = 16384            # must match firewall.nft
SCAN_PORTS = 5              # this many different ports in an hour is a scan
POLL_SECONDS = 5            # must stay below GATHER_SECONDS in alerter.py
MAX_MACS = 5                # per source; more than this is someone inventing them
MAX_EVENTS_PER_POLL = 50    # keeps a flood of addresses from filling the log


def read_set(name):
    """Return the entries of one firewall set, each a list of its fields."""
    output = subprocess.run(["nft", "-j", "list", "set", "inet", "honeypot", name],
                            capture_output=True, check=True, timeout=30).stdout
    return [element["elem"]["val"]["concat"] for item in json.loads(output)["nftables"]
            for element in item.get("set", {}).get("elem", [])]


def ip_json(*command):
    """Ask the system's "ip" tool, treating any failure as no answer."""
    result = subprocess.run(["ip", "-j", *command], capture_output=True, timeout=30)
    try:
        return json.loads(result.stdout)
    except ValueError:
        return []


def gateway_macs():
    """Traffic from another network carries the gateway's MAC, not the device's."""
    gateways = {route.get("gateway") for route in ip_json("route", "show", "default")}
    return {n["lladdr"] for n in ip_json("neigh", "show")
            if n.get("dst") in gateways and "lladdr" in n}


def read_macs(gateway, readings):
    """Return {source: {mac, ...}}, marking any that belong to the gateway.

    `readings` are the entries of the firewall's MAC_SETS.
    `gateway` collects the gateway's MACs from one reading to the next, because
    the system forgets them for a while when the network cable drops out.
    """
    macs = collections.defaultdict(set)
    gateway |= gateway_macs()
    for reading in readings:
        for source, mac in reading:
            macs[plain_address(source)].add(mac + (" (gateway's)" if mac in gateway else ""))
    return macs


def port_order(port):
    """Sort "tcp/9" before "tcp/10"."""
    protocol, number = port.split("/")
    return protocol, int(number)


def set_gate(name, account, allowed):
    """Put an account in one of the firewall's "may" sets, or empty it, if it isn't so already."""
    def nft(*command):
        return subprocess.run(["nft", *command], capture_output=True, check=True, timeout=30).stdout
    rules = json.loads(nft("-j", "list", "set", "inet", "honeypot", name))["nftables"]
    if any(item.get("set", {}).get("elem") for item in rules) != allowed:
        if allowed:
            nft("add", "element", "inet", "honeypot", name, f"{{ {pwd.getpwnam(account).pw_uid} }}")
        else:
            nft("flush", "set", "inet", "honeypot", name)


def set_scanning(allowed):
    """Open or shut the firewall for device scanning, which must know that it is open."""
    if not allowed:
        SCAN_OPEN.unlink(missing_ok=True)
    set_gate("may_scan", "hp-inventory", allowed)
    if allowed:
        SCAN_OPEN.touch()


class ScanFinder:
    """Compares each reading with the last and reports what is new."""

    def __init__(self, log):
        self.log = log
        self.known = {}             # source -> ports already reported
        self.macs = {}              # source -> MAC addresses already reported
        self.scanners = set()       # sources already reported as scanning
        self.full = False

    def update(self, attempts, macs={}):
        ports = collections.defaultdict(set)
        for source, port in attempts:
            ports[source].add(port)
        # Forget sources whose entries have all expired.
        self.scanners &= ports.keys()
        self.known = {s: p for s, p in self.known.items() if s in ports}
        self.macs = {s: m for s, m in self.macs.items() if s in ports}

        written = 0
        # Busiest first, so a scan is never crowded out by single attempts.
        for source, tried in sorted(ports.items(), key=lambda item: -len(item[1])):
            if written >= MAX_EVENTS_PER_POLL:
                break
            mac, reported = macs.get(source, set()), self.macs.get(source, set())
            new_mac = not mac <= reported and len(reported) < MAX_MACS
            new_port = source not in self.scanners and not tried <= self.known.get(source, set())
            if not new_mac and not new_port:
                continue
            details = {"mac": ", ".join(sorted(mac)[:MAX_MACS])} if mac else {}
            is_scan = len(tried) >= SCAN_PORTS
            self.log.write("scan" if is_scan else "probe", source,
                           count=len(tried), ports=sorted(tried, key=port_order)[:20], **details)
            written += 1
            self.known[source] = tried
            self.macs[source] = reported | mac
            if is_scan:
                self.scanners.add(source)

    def check_space(self, sizes):
        """Report once when a flood of attempts has nearly filled a set."""
        full = max(sizes) >= SET_SIZE * 0.9
        if full and not self.full:
            self.log.write("flood", "many addresses")
        self.full = full


def main():
    finder, gateway = ScanFinder(EventLog("scan")), set()
    while True:
        set_scanning(read_json(SCANNING, {}).get("on") is True)
        set_gate("may_count", "hp-count", may_count())
        readings = [read_set(name) for name in SETS]
        # MAC addresses are read second, so every attempt already has one.
        mac_readings = [read_set(name) for name in MAC_SETS]
        finder.update({(plain_address(source), f"{protocol}/{port}")
                       for reading in readings for source, protocol, port in reading},
                      read_macs(gateway, mac_readings))
        finder.check_space([len(r) for r in readings + mac_readings])
        finder.log.erase_sent()
        beat("scan")
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main()

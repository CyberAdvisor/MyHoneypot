"""Device scanning: finds the devices on the Pi's own networks. Off until you turn
it on, on the Devices page.

It sends one empty packet to every address. Before the system can deliver that, it
has to ask who has the address, and nearly every device answers, even one that
ignores everything else. The answers, with MAC addresses, are then read from the
system's own table, so this needs no privileges. The packets are marked to go no
further than the local network, and the firewall allows this program no others.
"""
import collections
import ipaddress
import re
import secrets
import socket
import subprocess
import time

import devices
import inventory
from common import SCAN_OPEN, beat, clean, log_path, read_events, read_json, write_json
from scanwatch import ip_json

PORT = 9                    # "discard"; must match firewall.nft
BATCH = 256                 # addresses asked at once; the system's table holds about 1,000
WAIT_SECONDS = 9            # it checks an address it knew before for up to 8 seconds
AGAIN_SECONDS = 4
LARGEST = 1024              # on a bigger network, only this many addresses around the Pi
MAX_DEVICES = 1000
FORGET_SECONDS = 30 * 86400 # for private addresses that you gave no label
RETRY_SECONDS = 300
OWN_SECONDS = 300           # how often the Pi's own addresses are looked up
OPEN_SECONDS = 60           # how long the firewall may take to open
VISITORS_PER_HOUR = 20      # so that made-up addresses cannot fill the list
REAL_MAC = re.compile(r"[0-9a-f][02468ace](:[0-9a-f]{2}){5}")       # one device, not a group


NOT_OPEN = "The Pi's firewall did not open for device scanning. Restart the Pi."


def networks():
    """[{"vlan", "device", "own", "mac", "whole", "part"}] for each network the Pi is on.
    "own" and "mac" are the Pi's addresses there, and "part" is what gets scanned."""
    main = {route.get("dev") for route in ip_json("route", "show", "default")}
    found = []
    for link in ip_json("addr", "show"):
        _, tagged, vlan = link["ifname"].partition("hp-vlan")
        if not tagged and link["ifname"] not in main:
            continue
        for own in link.get("addr_info", []):
            if own["family"] == "inet" and own.get("scope") == "global":
                whole = ipaddress.ip_network(f"{own['local']}/{own['prefixlen']}", strict=False)
                part = whole if whole.num_addresses <= LARGEST else ipaddress.ip_network(
                    f"{own['local']}/22", strict=False)
                found.append({"vlan": vlan, "device": link["ifname"], "own": own["local"],
                              "mac": link.get("address", ""), "whole": whole, "part": part})
    return found


def routers():
    """The IP address of each router the Pi uses, normally one."""
    return {route["gateway"] for route in ip_json("route", "show", "default") if "gateway" in route}


def ask(network):
    """{MAC: [IP address, ...]} of whatever answered."""
    addresses = [str(ip) for ip in network["part"].hosts() if str(ip) != network["own"]]
    answers, refused = collections.defaultdict(set), None

    def table():
        return [n for n in ip_json("neigh", "show", "dev", network["device"]) if "lladdr" in n]

    def send(s, asked, seconds):
        nonlocal refused
        for address in asked:
            try:
                s.sendto(b"", (address, PORT))
            except OSError as error:
                refused = error
            time.sleep(0.004)
        for _ in range(seconds):
            time.sleep(1)
            for n in table():
                if n["dst"] in asked and "REACHABLE" in n.get("state", ()) and REAL_MAC.fullmatch(n["lladdr"]):
                    answers[n["lladdr"]].add(n["dst"])
        beat("inventory")

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 1)       # never past the local network
        for start in range(0, len(addresses), BATCH):
            asked = set(addresses[start:start + BATCH])
            remembered = {n["dst"] for n in table()} & asked
            send(s, asked, WAIT_SECONDS)
            # For an address it remembers, the system asks only the device that had it
            # before. Once that has failed, asking again reaches whoever has it now.
            if missing := remembered - set().union(*answers.values()):
                send(s, missing, AGAIN_SECONDS)
    if refused and not answers:
        raise refused
    return {mac: sorted(ips, key=ipaddress.ip_address) for mac, ips in answers.items()}


def maker(mac):
    """Who the address belongs to, from the list that comes with the system."""
    try:
        output = subprocess.run(["systemd-hwdb", "query", "OUI:" + mac.replace(":", "").upper()],
                                capture_output=True, timeout=30).stdout.decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError):
        return ""
    found = re.search(r"^ID_OUI_FROM_DATABASE=(.+)$", output, re.M)
    return clean(found[1], 48) if found else ""


class Finder:
    """Keeps the list. `data` is everything in the file."""

    def __init__(self, data, notes=lambda: read_json(inventory.NOTES, {})):
        self.data, self.notes = data, notes
        data.setdefault("id", secrets.token_hex(8))     # a list started afresh gets another
        data.setdefault("scan", 0)                      # goes up whenever there may be news for the alerter
        data.setdefault("started", [])                  # networks that had their first scan
        data.setdefault("devices", {})
        data.setdefault("problem", "")

    def is_on(self, own):
        """Note the Pi's own networks and addresses, for the page. Returns whether they changed."""
        before = self.data.get("networks")
        self.data["networks"] = [{"vlan": n["vlan"], "own": n["own"], "mac": n["mac"],
                                  "whole": str(n["whole"]), "part": str(n["part"])} for n in own]
        return self.data["networks"] != before

    def add(self, mac, places, now, **more):
        """Note a device not seen before. Returns False if there is no room."""
        known = self.data["devices"]
        self.data["full"] = len(known) >= MAX_DEVICES
        if self.data["full"]:
            return False
        ips = {place[0] for place in places}
        before = [(d["last"], other) for other, d in known.items() if ips & {p[0] for p in d["places"]}]
        known[mac] = {"places": places, "first": now, "last": now, "name": "",
                      "maker": "" if inventory.private(mac) else maker(mac), **more}
        if before and not more.get("baseline"):
            known[mac]["after"] = max(before)[1]        # who used its IP address last
        return True

    def scanned(self, answers, now):
        """Take in one scan: {vlan: {MAC: [IP address, ...]}}."""
        places = collections.defaultdict(list)
        for vlan, macs in answers.items():
            for mac, ips in macs.items():
                places[mac] += [[ip, vlan] for ip in ips]
        self.forget(now)
        self.drop_removed()                         # one that still answers is new again
        self.data["scan"] += 1
        known, started = self.data["devices"], self.data["started"]
        # New devices first, while the others' previous addresses are still there.
        for mac in sorted(places.keys() - known.keys()):
            first_scan = not any(vlan in started for _, vlan in places[mac])
            self.add(mac, places[mac], now, scan=self.data["scan"], **({"baseline": True} if first_scan else {}))
        for mac in places.keys() & known.keys():
            known[mac].update(places=places[mac], last=now)
        started += [vlan for vlan, macs in answers.items() if macs and vlan not in started]
        self.data.update(last=now, answered=len(places))

    def visited(self, events, own, now):
        """Add devices that touched the honeypot before any scan found them. They are
        emailed as new like any other, because not every touch causes an alert."""
        recent = sum(1 for d in self.data["devices"].values() if "visited" in d and now - d["first"] < 3600)
        added = False
        for event in events:
            mac = event.get("mac", "")          # a marked or listed-together one does not fit
            if recent >= VISITORS_PER_HOUR or not REAL_MAC.fullmatch(mac) or mac in self.data["devices"]:
                continue
            try:
                ip = ipaddress.ip_address(event["source"])
            except ValueError:
                continue
            vlan = next((n["vlan"] for n in own if ip.version == 4 and ip in n["whole"]), None)
            if vlan is not None and self.add(mac, [[str(ip), vlan]], now, scan=self.data["scan"] + 1, visited=True):
                recent, added = recent + 1, True
        self.data["scan"] += added
        return added

    def forget(self, now):
        """Drop private addresses not seen for long, or phones would pile up."""
        notes = self.notes()
        for mac, device in list(self.data["devices"].items()):
            if inventory.private(mac) and now - device["last"] > FORGET_SECONDS \
                    and not notes.get(mac, {}).get("label"):
                del self.data["devices"][mac]

    def drop_removed(self):
        """Delete what you removed on the Devices page. Returns whether there was any."""
        dropped = inventory.drop_removed(self.data["devices"])
        if dropped:
            self.data["full"] = False
        return dropped

    def look_up_names(self):
        for device in self.data["devices"].values():
            if device["last"] == self.data["last"]:
                device["name"] = devices.name(device["places"][0][0]) or device["name"]
                beat("inventory")


def scan(finder, turn, now):
    """One scan of every network. Returns whether it worked; if not, the list says why."""
    own, data = networks(), finder.data
    try:
        answers = {n["vlan"]: ask(n) for n in own}
    except OSError as error:
        answers = {}
        problem = f"The Pi could not send its scan ({error.strerror})."
    else:
        problem = "No device answered the last scan." if own else "The Pi has no network address."
    finder.is_on(own)
    if not any(answers.values()):
        data["problem"] = (f"{problem} Check the Pi's network cable, then restart the Pi. "
                           "It tries again every 5 minutes.")
        return False
    finder.scanned(answers, now)
    data["turn"], gateways = turn, routers()
    for device in data["devices"].values():
        device["router"] = any(ip in gateways for ip, _ in device["places"])
    silent = [f"VLAN {vlan}" if vlan else "the Pi's main network" for vlan, macs in answers.items() if not macs]
    data["problem"] = (f"No device answered on {' or '.join(silent)}. If there should be some, check that "
                       "the Pi's switch port still carries that network.") if silent else \
        ("The device list is full, so new devices are no longer added. Follow \"The device list is full\" "
         "in the README.") if data.get("full") else ""
    finder.look_up_names()
    return True


def main():
    finder = Finder(inventory.found())
    try_after, log_seen, waiting, look_after, failed = 0, None, None, 0, False
    while True:
        beat("inventory")
        now, chosen = int(time.time()), inventory.settings()
        if finder.drop_removed():                   # even while scanning is off
            write_json(inventory.FOUND, finder.data)
        if time.monotonic() >= look_after:          # even while scanning is off; nothing is sent
            look_after = time.monotonic() + OWN_SECONDS
            if finder.is_on(networks()):
                write_json(inventory.FOUND, finder.data)
        due = inventory.next_scan(chosen, finder.data, now)
        pressed = chosen["now"] != finder.data.get("now", "")       # Scan Now does not wait for a retry
        if due is None:
            failed = False
            if finder.data["problem"]:
                finder.data["problem"] = ""         # it no longer matters
                write_json(inventory.FOUND, finder.data)
        elif not SCAN_OPEN.exists():
            waiting = waiting or time.monotonic()
            if time.monotonic() - waiting > OPEN_SECONDS and finder.data["problem"] != NOT_OPEN:
                finder.data["problem"] = NOT_OPEN
                write_json(inventory.FOUND, finder.data)
        elif pressed or (due <= now or failed) and time.monotonic() >= try_after:
            failed = not scan(finder, chosen["turn"], now)
            finder.data["now"] = chosen["now"]
            try_after = time.monotonic() + RETRY_SECONDS if failed else 0
            write_json(inventory.FOUND, finder.data)
        elif "last" in finder.data:
            path = log_path("scan")
            size = path.stat().st_size if path.exists() else 0
            if size != log_seen:
                recent = [e for e in read_events(path) if e["time"] > now - 60]
                if finder.visited(recent, networks(), now):
                    write_json(inventory.FOUND, finder.data)
                log_seen = size
        if due is None or SCAN_OPEN.exists():
            waiting = None
        time.sleep(5)


if __name__ == "__main__":
    main()

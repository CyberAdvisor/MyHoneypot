"""The device list: what device scanning found, what you said about it, and when to scan.

Two programs keep it, each writing only its own files. sweep.py writes what it
found, by MAC address. The viewer writes your settings and notes, and which devices
you removed; sweep.py then deletes those from its own file. Everyone else reads both
through listed(), which puts them together.

A device is recognized by its MAC address, never by its name, because a device
chooses its name itself.
"""
import re
import time

from common import SCANNING, STATE, read_json

FOUND = STATE / "inventory" / "devices.json"
NOTES = STATE / "viewer" / "devices.json"       # MAC -> {"known", "label", "first"} or {"now": MAC}
REMOVED = STATE / "viewer" / "removed.json"     # MAC -> its "first", so that one that comes back is not meant
EVERY = {"15": "every 15 minutes", "60": "every hour"}
MAX_TIMES = 12
MAX_LABEL = 40
UNSET = {"on": False, "when": "15", "times": [], "turn": "",    # "turn" changes when it is turned on
         "now": ""}                                             # and "now" when you press Scan Now
HINTS = {"Espressif": "often smart plugs and sensors", "Tuya": "often smart home devices"}


def settings():
    return {**UNSET, **read_json(SCANNING, {})}


def found():
    """What sweep.py found, without what you removed, even if it is not deleted yet."""
    data = read_json(FOUND, {})
    drop_removed(data.get("devices", {}))
    return data


def drop_removed(devices):
    """Take out the devices you removed on the Devices page. Returns whether there were any."""
    removed = read_json(REMOVED, {})
    gone = [mac for mac, device in devices.items() if removed.get(mac) == device["first"]] \
        if isinstance(removed, dict) else []
    for mac in gone:
        del devices[mac]
    return bool(gone)


# --- When to scan ------------------------------------------------------------
def parse_times(text):
    """["08:00", "20:00"] from "20:00, 8:00", or ValueError."""
    times = set()
    for part in filter(None, re.split(r"[,;\s]+", text)):
        match = re.fullmatch(r"([01]?\d|2[0-3]):([0-5]\d)", part, re.ASCII)
        if not match:
            raise ValueError
        times.add(f"{int(match[1]):02}:{match[2]}")
    if not 1 <= len(times) <= MAX_TIMES:
        raise ValueError
    return sorted(times)


def schedule(chosen):
    return EVERY.get(chosen["when"]) or f"at {', '.join(chosen['times'])} each day"


def next_scan(chosen, data, now):
    """When the next scan is due, which may be in the past. None if scanning is off."""
    if not chosen["on"]:
        return None
    if data.get("turn") != chosen["turn"] or "last" not in data:
        return now                                  # just turned on
    last = min(data["last"], now)                   # a Pi's clock can be wrong after a restart
    if chosen["when"] in EVERY:
        return last + int(chosen["when"]) * 60
    day = time.localtime(last)
    return min(moment for later in (0, 1) for hour, minute in (t.split(":") for t in chosen["times"])
               if (moment := time.mktime((day.tm_year, day.tm_mon, day.tm_mday + later,
                                          int(hour), int(minute), 0, 0, 0, -1))) > last)


def wanted(chosen, data):
    """Whether you turned scanning on or pressed Scan Now, and that scan is not done yet."""
    return chosen["on"] and (data.get("turn") != chosen["turn"] or data.get("now", "") != chosen["now"])


# --- The list ----------------------------------------------------------------
def private(mac):
    """Whether the device made this address up, as phones do for privacy."""
    return bool(int(mac[:2], 16) & 2)


def hidden(device):
    """Whether its address says nothing about it. Many routers make theirs up too, but
    the Pi knows which device is the router."""
    return private(device["mac"]) and not device.get("router")


def current(notes, mac):
    """The address a device has now, if you said that it changed."""
    for _ in range(len(notes)):
        if "now" not in notes.get(mac, {}):
            break
        mac = notes[mac]["now"]
    return mac


def listed(data, notes):
    """{main MAC: device}, with devices that changed their address put together."""
    together = {}
    for mac, device in data.get("devices", {}).items():
        together.setdefault(current(notes, mac), []).append((mac, device))
    result = {}
    for main, parts in together.items():
        note = notes.get(main, {})
        mac, latest = max(parts, key=lambda part: part[1]["last"])
        result[main] = {
            **latest, "mac": mac, "macs": [m for m, _ in parts], "label": note.get("label", ""),
            "known": bool(note.get("known") or any(d.get("baseline") for _, d in parts)),
            "first": min([d["first"] for _, d in parts] + ([note["first"]] if "first" in note else []))}
    return result


def called(device):
    """What to call it: your label, its name, or its address."""
    return device["label"] or device["name"] or device["places"][0][0]


def described(device):
    """The same, for telling it apart from another device on that address."""
    made_by = f"made by {device['maker']}, " if device["maker"] else ""
    return device["label"] or device["name"] or f"a device without a name ({made_by}MAC {device['mac']})"


def maker(device):
    """Who made it, or that its address cannot say so. "" if not known."""
    if device.get("router"):
        return device["maker"] or "not known, but this is your router"
    if hidden(device):
        return "not known, because its MAC address is private: made up by the device, as phones, tablets and computers do"
    hint = next((f" ({text})" for word, text in HINTS.items() if word in device["maker"]), "")
    return device["maker"] + hint


def network_name(vlan, names):
    """`names` are yours, from alert.json: {"main": "Home", "20": "IoT"}."""
    if not vlan:
        return names.get("main") or "the Pi's main network"
    return f"{names[vlan]} (VLAN {vlan})" if names.get(vlan) else f"VLAN {vlan}"


def find(devices, ip, macs):
    """Which listed device a visitor is: (device, how sure).

    "mac" is a match. "ip" means only that the device used this IP address last,
    which proves little: routers hand addresses out again.
    """
    for device in devices.values():
        if set(macs) & set(device["macs"]):
            return device, "mac"
    users = [d for d in devices.values() if ip in (place[0] for place in d["places"])]
    return (max(users, key=lambda d: d["last"]), "ip") if users else (None, "")

"""What can be found out about a device from its address: its name and network."""
import ipaddress
import re
import socket
import subprocess
import time

from scanwatch import ip_json

SLOW_SECONDS = 3            # a name server this slow is not asked again for a while
REST_SECONDS = 600
resting_until = 0


def parse(source):
    try:
        return ipaddress.ip_address(source)
    except ValueError:                              # such as "many addresses"
        return None


def name(source):
    """The name your gateway knows it by, or None. The device chose it itself, so
    only plain letters, digits, "-" and "_" are let into an email."""
    global resting_until
    ip, started = parse(source), time.monotonic()
    if not ip or not ip.is_private or ip.is_link_local or started < resting_until:
        return None
    try:
        found = socket.gethostbyaddr(source)[0].split(".")[0]
    except OSError:
        found = ""
    if time.monotonic() - started > SLOW_SECONDS:
        resting_until = time.monotonic() + REST_SECONDS
    return found if re.fullmatch(r"(?!\d+$)[A-Za-z0-9][\w-]{0,39}", found, re.ASCII) else None


def network(source, names):
    """Which of the Pi's networks it is on. `names` are yours, from alert.json:
    {"main": "Home", "20": "IoT"}, by VLAN number."""
    ip = parse(source)
    try:
        links = ip_json("addr", "show")
    except (OSError, subprocess.SubprocessError):
        links = []
    if not ip or ip.is_link_local or not links:
        return "not known"
    for link in links:
        for own in link.get("addr_info", []):
            if ip in ipaddress.ip_network(f"{own['local']}/{own['prefixlen']}", strict=False):
                _, tagged, vlan = link["ifname"].partition("hp-vlan")
                if not tagged:
                    return names.get("main") or "the Pi's main network"
                return f"{names[vlan]} (VLAN {vlan})" if names.get(vlan) else f"VLAN {vlan}"
    return "another one, reached through your gateway"

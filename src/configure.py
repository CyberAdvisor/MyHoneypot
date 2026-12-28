"""Used once by install.sh: checks the answers and writes the settings files."""
import argparse
import ipaddress
import json
import random
import re
from pathlib import Path

from common import DECOYS, MAIL_PORT, VIEWER_PORT

HERE = Path(__file__).resolve().parent
NAMES = ["NAS", "Storage", "Backup", "Files", "Media"]     # a number is added


def make_persona(name=None):
    """A believable identity. It varies between installs, because this code is
    public: a fixed name would give every honeypot away."""
    pick = random.SystemRandom().choice
    return {
        "name": name or f"{pick(NAMES)}-{pick(range(1000, 10000))}",
        # Real Debian versions. All are storage-box plausible.
        "ssh": pick(["OpenSSH_8.4p1 Debian-5+deb11u3", "OpenSSH_9.2p1 Debian-2+deb12u3",
                     "OpenSSH_7.9p1 Debian-10+deb10u4"]),
        "color": "#" + pick(["27496d", "2f4858", "3d405b", "33554a", "4a4e69"]),
    }


def firewall(admin, ssh_port, alerter_id, inventory_id, counter_id):
    values = {
        "ADMIN_FAMILY": "ip" if admin.version == 4 else "ip6",
        "ADMIN": str(admin),
        "SSH_PORT": str(ssh_port),
        "DECOY_PORTS": ", ".join(map(str, DECOYS)),
        "ALERTER_ID": str(alerter_id),
        "INVENTORY_ID": str(inventory_id),
        "COUNTER_ID": str(counter_id),
        "MAIL_PORT": str(MAIL_PORT),
    }
    installed = HERE / "firewall.nft"
    template = (installed if installed.exists() else HERE.parent / "units" / "firewall.nft").read_text()
    return re.sub(r"@([A-Z_]+)@", lambda m: values[m[1]], template)


def decoy_socket():
    ports = "\n".join(f"ListenStream={port}" for port in DECOYS)
    return (HERE / "honeypot-decoy.socket").read_text().replace("@PORTS@", ports)


def admin_network(text):
    network = ipaddress.ip_network(text)
    if network.num_addresses > 1024 and network.version == 4 or network.is_loopback:
        raise ValueError
    return network


def device_name(text):
    if not re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9-]{0,13}[A-Za-z0-9])?", text):
        raise ValueError
    return text


def port_number(text):
    port = int(text)
    if not 1024 <= port <= 32767 or port in DECOYS or port == VIEWER_PORT:
        raise ValueError
    return port


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--admin", required=True, type=admin_network)
    parser.add_argument("--ssh-port", required=True, type=port_number)
    parser.add_argument("--name", type=device_name, help="omit for a random one")
    parser.add_argument("--alerter-id", type=int, default=0)
    parser.add_argument("--inventory-id", type=int, default=0)
    parser.add_argument("--counter-id", type=int, default=0)
    parser.add_argument("--show-firewall", action="store_true", help="print the rules, for a check")
    parser.add_argument("--etc", type=Path, help="omit to only check the answers")
    parser.add_argument("--units", type=Path)
    args = parser.parse_args()
    rules = firewall(args.admin, args.ssh_port, args.alerter_id, args.inventory_id, args.counter_id)
    if args.show_firewall:
        print(rules)
    if not args.etc:
        return
    (args.etc / "persona.json").write_text(json.dumps(make_persona(args.name), indent=2) + "\n")
    (args.etc / "alert.json").write_text(json.dumps({
        # Filled in by email_setup.py.
        "smtp_server": "",
        "username": "",
        "password": "",
        "send_to": "",
        "check_in_hour": 4,
        "ignore_sources": [],
        "networks": {},             # your names for them, such as {"main": "Home", "20": "IoT"}
    }, indent=2) + "\n")
    (args.etc / "firewall.nft").write_text(rules)
    (args.units / "honeypot-decoy.socket").write_text(decoy_socket())


if __name__ == "__main__":
    main()

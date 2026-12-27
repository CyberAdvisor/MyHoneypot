"""The sign-in watcher: notes every successful sign-in to the Pi's real SSH.

It follows the system's own log, so SSH itself is not changed. Only entries that
the system marks as written by the SSH service, as root, are believed; no other
program can forge those marks.
"""
import asyncio
import json
import re
import sys
import time
from pathlib import Path

from common import STATE, EventLog, beat, plain_address, read_json, write_json
from scanwatch import ip_json

FOLLOW = ("journalctl", "--boot", "--follow", "--lines=all", "--output=json",
          "_SYSTEMD_UNIT=ssh.service", "_UID=0")
ACCEPTED = re.compile(r"Accepted (\S+) for (\S+) from (\S+) port \d+ ssh2(?:: \S+ (\S+))?")


def find_mac(source):
    """The MAC of a device on the Pi's own network; "" for one further away."""
    return next((n["lladdr"] for n in ip_json("neigh", "show", source) if "lladdr" in n), "")


class SignInFinder:
    """Turns log entries into events, each once, even across restarts.

    `place` is how far it has read: [which startup, microseconds into it]. A
    Pi's clock can be wrong just after a restart, so the time is not used.
    """

    def __init__(self, log, place):
        self.log, self.place = log, place

    def handle(self, line):
        """Return True if this was a new sign-in."""
        entry = json.loads(line)
        message = entry.get("MESSAGE")
        found = ACCEPTED.fullmatch(message) if isinstance(message, str) else None
        here = [entry["_BOOT_ID"], int(entry["__MONOTONIC_TIMESTAMP"])]
        if not found or (here[0] == self.place[0] and here[1] <= self.place[1]):
            return False
        method, username, address, key = found.groups()
        source = plain_address(address)
        mac = find_mac(source)
        self.log.write("signin", source, username=username, key=key or method,
                       **({"mac": mac} if mac else {}))
        self.place = here
        return True


async def main():
    path = STATE / "signin" / "place.json"
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip().replace("-", "")
    # On the very first run, start from now rather than report old sign-ins.
    finder = SignInFinder(EventLog("signin"), read_json(path, None)
                          or [boot, time.clock_gettime_ns(time.CLOCK_MONOTONIC) // 1000])
    write_json(path, finder.place)
    follower = await asyncio.create_subprocess_exec(
        *FOLLOW, stdout=asyncio.subprocess.PIPE, limit=1 << 20)
    while True:
        finder.log.erase_sent()
        beat("signin")
        try:
            line = await asyncio.wait_for(follower.stdout.readline(), 20)
        except asyncio.TimeoutError:
            continue
        if not line:
            sys.exit("The system log stopped, so this will restart.")
        if finder.handle(line):
            write_json(path, finder.place)


if __name__ == "__main__":
    asyncio.run(main())

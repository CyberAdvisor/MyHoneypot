"""The usage count: once a week, tells the author that one more honeypot is running.

It asks for one web address, which holds the version number and whether device
scanning is on, and nothing else. There is no name, number or code that tells this honeypot from another, and nothing about
your network or alerts. The count is on unless you turn it off, on the web page or
with install.sh --no-count. While it is off, nothing is sent, and the firewall is
shut to it; scanwatch.py does that.

It runs as its own account, so that the firewall can allow it, and only it, to do
this. If a request fails, that week is not counted: nothing depends on it.
"""
import time
import urllib.request

from common import SCANNING, STATE, VERSION, may_count, read_json, write_json

URL = "https://mhp-count.goatcounter.com/count?p=/active/{}/scanning-{}"
PRIVACY = "https://www.goatcounter.com/help/privacy"
AGENT = f"mhp-count/{VERSION} (Linux)"      # the same on every Pi; GoatCounter ignores one without a space
SENT = STATE / "count" / "sent.json"        # {"version", "next": when the next is due, "last": or None}
DAY = 86400
WEEK = 7 * DAY


def address():
    return URL.format(VERSION, "on" if read_json(SCANNING, {}).get("on") is True else "off")


def send():
    """Whether the request went through."""
    request = urllib.request.Request(address(), headers={"User-Agent": AGENT})
    try:
        with urllib.request.urlopen(request, timeout=30):
            return True
    except (OSError, ValueError) as error:
        print(f"This week's count was not sent: {error}")
        return False


def check(now):
    """Send the count if it is due. The first is due a day after the honeypot is
    installed or updated, or the count is turned on, so there is time to say no."""
    noted = read_json(SENT, {})
    if not may_count():
        if noted:
            write_json(SENT, {})
        return
    # The Pi's clock can be wrong at startup. A date too far ahead comes from that.
    if noted.get("version") != VERSION or noted["next"] > now + WEEK:
        write_json(SENT, {"version": VERSION, "next": now + DAY, "last": noted.get("last")})
    elif noted["next"] <= now:
        # Noted first, so that a full or failing card cannot make it send again and again.
        noted["next"] = now + WEEK
        write_json(SENT, noted)
        if send():
            write_json(SENT, {**noted, "last": now})


def main():
    while True:
        time.sleep(60)                      # first, so that the firewall is ready
        check(int(time.time()))


if __name__ == "__main__":
    main()

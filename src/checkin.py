"""The daily check-in: what the honeypot saw, and how the Pi itself is doing.

Anything that needs attention comes first, with what to do about it. A figure
that cannot be read is shown as "not available"; the email is still sent.
"""
import shutil
import time
from pathlib import Path

import devices
import inventory
import layout
from common import LABELS, RUN, STATE, UPDATES, VERSION, read_json
from layout import line

PROC = Path("/proc")
THERMOMETER = Path("/sys/class/thermal/thermal_zone0/temp")     # thousandths of a degree
PACKAGE_LOG = Path("/var/log/dpkg.log")     # what was installed, and when

HOT = 75                        # °C; a Pi 4 slows itself down at 80
STORAGE_FULL = 85               # percent
MEMORY_FULL = 90                # percent
UPDATES_LATE = 4 * 86400        # automatic updates run daily; allow for a bad day or two
MAX_DEVICES = 500               # remembered between two check-ins
LISTED_DEVICES = 5              # named in the email


# --- Counting between check-ins ----------------------------------------------
def new_tally(now, processor=None):
    """Plain data, kept in the alerter's saved state. `processor` is the reading
    that the next check-in's average starts from."""
    return {"since": now, "alerts": {}, "unsent": 0, "signins": 0, "devices": {},
            "processor": processor}


def count_alert(tally, title):
    tally["alerts"][title] = tally["alerts"].get(title, 0) + 1


def count_device(tally, source, did, times=1):
    devices = tally["devices"]
    if source not in devices and len(devices) >= MAX_DEVICES:
        return
    device = devices.setdefault(source, {"did": [], "times": 0})
    device["times"] += times
    if did and did not in device["did"]:
        device["did"].append(did)


# --- Reading the Pi ----------------------------------------------------------
def reading(read, *details):
    """The result of `read`, or None if the Pi does not provide it."""
    try:
        return read(*details)
    except (OSError, ValueError, LookupError, ZeroDivisionError):
        return None


def temperature():
    return int(THERMOMETER.read_text()) / 1000


def processor():
    """[which start of the Pi, busy time, all time], both counted since that start."""
    boot = (PROC / "sys/kernel/random/boot_id").read_text().strip()
    times = [int(t) for t in (PROC / "stat").read_text().splitlines()[0].split()[1:9]]
    return [boot, sum(times) - times[3] - times[4], sum(times)]     # less idle, and waiting for the card


def memory():
    """(bytes used, bytes in all)"""
    sizes = {}
    for line in (PROC / "meminfo").read_text().splitlines():
        name, size = line.split(":")
        sizes[name] = int(size.split()[0]) * 1024
    return sizes["MemTotal"] - sizes["MemAvailable"], sizes["MemTotal"]


def storage():
    """(bytes used, bytes in all), without the part only the system may fill."""
    disk = shutil.disk_usage(STATE)
    return disk.used, disk.used + disk.free


def uptime():
    return float((PROC / "uptime").read_text().split()[0])


def installed_since(since):
    """How many different packages were installed or updated."""
    start, packages = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(since)), set()
    for path in (PACKAGE_LOG.with_name(PACKAGE_LOG.name + ".1"), PACKAGE_LOG):
        if path != PACKAGE_LOG and not path.exists():       # a new log starts every month
            continue
        for line in path.read_text(errors="replace").splitlines():
            words = line.split()
            if len(words) > 3 and words[2] in ("install", "upgrade") and line[:19] >= start:
                packages.add(words[3])
    return len(packages)


def last_checked():
    return (UPDATES / "update-stamp").stat().st_mtime


# --- Putting it into words ---------------------------------------------------
def update_notes(now, running):
    """What needs doing about the Pi's automatic updates.

    `running` is how long the alerter has been, in seconds. A Pi that has just
    been installed, or was off for a week, first gets time to catch up.
    """
    notes = []
    for stamp in ("update-stamp", "upgrade-stamp"):     # each is touched only after a success
        try:
            age = now - (UPDATES / stamp).stat().st_mtime
        except FileNotFoundError:
            age = UPDATES_LATE
        if min(age, running) >= UPDATES_LATE:
            notes.append("The Pi's automatic updates have not worked for at least 4 days. "
                         "Check its internet connection, then follow \"Update the Pi's system\" "
                         "in the README, which also shows what is wrong.")
            break
    if (RUN / "reboot-required").exists():
        notes.append("An update needs a restart to finish. When it suits you, sign in to the Pi "
                     "and run:\nsudo reboot")
    return notes


def missing(label):
    return line(label, "not available, see the README")


def percent(part, whole):
    return round(100 * part / whole)


def gigabytes(used, total):
    return f"{used / 1e9:.1f} of {total / 1e9:.1f} GB used"


def moment(when, now):
    """Such as "today at 2:49" or "Dec 24 at 2:49"."""
    then = time.localtime(when)
    today = then[:3] == time.localtime(now)[:3]
    return ("today" if today else time.strftime("%b %-d", then)) + time.strftime(" at %-H:%M", then)


def duration(seconds):
    for size, unit in ((86400, "day"), (3600, "hour")):
        if seconds >= size:
            number = int(seconds // size)
            return f"{number} {unit}{'' if number == 1 else 's'}"
    return "under an hour"


def honeypot_lines(tally, macs, muted):
    since = time.strftime("%b %-d at %-H:%M", time.localtime(tally["since"]))
    lines = [f"MY HONEYPOT, since {since}", line("Alerts", sum(tally["alerts"].values()))]
    lines += [line("  " + title, number) for title, number in tally["alerts"].items()]
    if tally["unsent"]:
        lines.append(line("  Not emailed", tally["unsent"], "over the hourly limit, see your web page"))
    seen = sorted(tally["devices"].items(), key=lambda d: d[1]["times"], reverse=True)
    many = len(seen) >= MAX_DEVICES
    lines.append(line("Devices seen", f"{len(seen)}{' or more' if many else ''}"))
    for source, device in seen[:LISTED_DEVICES]:
        lines += [f"    {source:<16} {devices.name(source) or 'name not known'}",
                  f"      MAC {macs.get(source, 'not known')}", f"      {', '.join(device['did'])}"]
    if len(seen) > LISTED_DEVICES:
        lines.append(f"    and {len(seen) - LISTED_DEVICES} more, on your web page")
    lines.append(line("SSH sign-ins", tally["signins"]))
    if muted:
        shown = [f"{who} ({ip})" if (who := devices.called(ip)) else ip for ip in muted[:LISTED_DEVICES]]
        more = f", and {len(muted) - LISTED_DEVICES} more" if len(muted) > LISTED_DEVICES else ""
        lines.append(layout.row("Alerts stopped for", ", ".join(shown) + more))
    return lines


def device_lines(problems, now):
    """Device scanning, and a problem with it if there is one."""
    chosen, data = inventory.settings(), inventory.found()
    if not chosen["on"]:
        return ["DEVICE SCANNING", line("Scanning", "off")]
    lines = ["DEVICE SCANNING", layout.row("Scanning", f"on, {inventory.schedule(chosen)}")]
    if data.get("last"):
        lines.append(line("Last scan", f"{moment(data['last'], now)}, {data['answered']} answered"))
    listed = inventory.listed(data, read_json(inventory.NOTES, {}))
    lines.append(line("On your list", len(listed)))
    lines.append(line("Not known yet", sum(not d["known"] for d in listed.values())))
    for n in data.get("networks", []):
        if n["part"] != n["whole"]:
            lines.append(layout.row("Large network", f"{n['whole']}, of which only {n['part']} is scanned"))
    if data.get("problem"):
        problems.append(f"Device scanning: {data['problem']}")
    return lines


def pi_lines(tally, problems):
    """The Pi's own figures. Adds to `problems` whatever needs attention."""
    lines = ["RASPBERRY PI"]

    degrees = reading(temperature)
    if degrees is None:
        lines.append(missing("Temperature"))
    else:
        hot = degrees >= HOT
        lines.append(line("Temperature", f"{degrees:.0f} °C", "too warm" if hot else "normal"))
        if hot:
            problems.append(f"The Pi is too warm, at {degrees:.0f} °C. Check that nothing covers it, "
                            "that its fan turns if it has one, and that it is not in the sun or on "
                            "something warm. At 80 °C it slows itself down.")

    current, before = reading(processor), tally["processor"]
    if current is None:
        lines.append(missing("Processor"))
    else:
        same_start = before and before[0] == current[0] and current[2] > before[2]
        busy, total = [now - then for now, then in zip(current[1:], before[1:] if same_start else (0, 0))]
        lines.append(line("Processor", f"{percent(busy, max(total, 1))}%", "average since "
                          + ("last check-in" if same_start else "the Pi started")))

    for label, read, limit, title in (("Memory", memory, MEMORY_FULL, "Memory is full"),
                                      ("Storage", storage, STORAGE_FULL, "Storage is full")):
        amounts = reading(read)
        share = amounts and reading(percent, *amounts)
        if share is None:
            lines.append(missing(label))
            continue
        lines.append(line(label, f"{share}%", gigabytes(*amounts)))
        if share >= limit:
            problems.append(f"{label} is {share}% full. Follow \"{title}\" in the README.")

    seconds = reading(uptime)
    lines.append(missing("Running for") if seconds is None else line("Running for", duration(seconds)))
    return lines


def update_lines(tally, now):
    checked, installed = reading(last_checked), reading(installed_since, tally["since"])
    return ["UPDATES",
            line("Last checked", "not yet" if checked is None else moment(checked, now)),
            missing("Installed") if installed is None
            else line("Installed", f"{installed} since last check-in"),
            line("Restart needed", "yes" if (RUN / "reboot-required").exists() else "no")]


def compose(tally, macs, down, now, running, muted=()):
    """(title, text) of the check-in. `down` names the parts that have stopped, and
    `muted` the addresses whose alerts you stopped."""
    problems = [f"The {LABELS[name]} part has stopped. Restarting the Pi usually fixes this. Sign in to "
                "it and run:\nsudo reboot" for name in down]
    pi = pi_lines(tally, problems)
    scanning = device_lines(problems, now)
    problems += update_notes(now, running)
    if problems:
        number = len(problems)
        title = f"{number} thing{' needs' if number == 1 else 's need'} attention"
        top = layout.steps(problems)
    else:
        alerts = sum(tally["alerts"].values())
        title = f"all well, {alerts or 'no'} alert{'' if alerts == 1 else 's'}"
        top = ["Everything is working."]
    return f"Daily check-in: {title}", layout.join(
        top, honeypot_lines(tally, macs, muted), scanning, pi, update_lines(tally, now),
        [f"My Honeypot, version {VERSION}"])

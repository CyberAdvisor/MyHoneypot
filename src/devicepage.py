"""The Devices page: what device scanning found, and its settings.

Like the log page, it runs no scripts, and nothing a device said about itself is
shown unescaped. It only saves your choices: sweep.py does the scanning, and
scanwatch.py opens the firewall for it.
"""
import html
import ipaddress
import secrets
import socket
import threading
import time

import inventory
from common import NOT_SAVED, SCANNING, STATE, beat_age, clean, read_json, write_json

TOUCHED_SECONDS = 7 * 86400     # how long a device that touched the honeypot stays on top
TOUCHES = {"scan": "Scanned the honeypot", "connect": "Touched a decoy", "login": "Touched a decoy",
           "skipped": "Touched a decoy"}
# How to stop a device changing its MAC address. Each keeps a private address, so the
# device can still be linked if it changes once more.
KEEP_ADDRESS = (
    ("iPhone or iPad", "Settings, Wi-Fi, the (i) beside your network, Private Wi-Fi Address, Fixed."),
    ("Mac", "System Settings, Wi-Fi, Details beside your network, Private Wi-Fi Address, Fixed."),
    ("Android", "Nothing to change. It normally keeps the same address on each network."),
    ("Windows", "Settings, Network &amp; internet, Wi-Fi, your network's properties, Random hardware addresses: "
                "On, not Change daily."))
saving = threading.Lock()       # the page can be open twice


class Wrong(ValueError):
    """Something in a form that cannot be saved. Its text is shown as it is."""


def esc(text):
    return html.escape(str(text))


def when(seconds):
    return time.strftime("%b %-d %H:%M", time.localtime(seconds))


def paragraph(text, kind="", button=""):
    return f'<div class="line {kind}">{esc(text)} {button}</div>' if text else ""


def buttons(chosen, data, code):
    """The buttons beside the status, on both pages. Scan Now is left out while a scan
    you asked for is still to come."""
    turn = f'<a class="button" href="/scanning">Turn {"off" if chosen["on"] else "on"}...</a>'
    if not chosen["on"] or inventory.wanted(chosen, data):
        return turn
    return (f'{turn}<form class="beside" method="post" action="/devices"><input type="hidden" name="code" '
            f'value="{code}"><button class="button" name="do" value="scan">Scan Now</button></form>')


# --- What it shows -----------------------------------------------------------
def status(chosen, data, now):
    """[(whether all is well, text)] about scanning."""
    if not chosen["on"]:
        return [(True, "Device scanning: off")]
    lines, age = [], beat_age("inventory")
    first = data.get("turn") != chosen["turn"]
    if age is None or age >= 120:
        lines.append((False, "Device scanning has STOPPED. Restart the Pi."))
    elif first and not data.get("problem"):
        lines.append((True, "Device scanning: on. The first scan is running, which takes up to 2 minutes."))
    elif not first and inventory.wanted(chosen, data):
        lines.append((True, "Device scanning: on. Scanning now, which takes up to a minute. Then reload this page."))
    else:
        text = f"Device scanning: on, {inventory.schedule(chosen)}."
        if data.get("last"):
            text += f" Last scan {when(data['last'])}, {data['answered']} device{'' if data['answered'] == 1 else 's'} answered."
        due = inventory.next_scan(chosen, data, now)
        lines.append((True, text + (f" Next {when(due)}." if due > now else "")))
    if data.get("problem"):
        lines.append((False, data["problem"]))
    return lines


def covered(data, names):
    parts = []
    for n in data.get("networks", []):
        note = f", only {n['part']} of it, because it is so large" if n["part"] != n["whole"] else ""
        parts.append(f"{inventory.network_name(n['vlan'], names)} ({n['whole']}{note})")
    return "Networks covered: " + "; ".join(parts) if parts else ""


def touches(events):
    """{MAC: (time, what it did)}, the latest for each."""
    latest = {}
    for event in events:                            # newest first
        if event["kind"] in TOUCHES and event["mac"]:
            latest.setdefault(event["mac"], (event["time"], TOUCHES[event["kind"]]))
    return latest


def row(main, device, devices, names, touched, last_scan, code, new):
    small = [f"Name: {device['name']}"] if device["name"] and device["label"] else []
    if device.get("router"):
        small.append("Your router")
    if inventory.hidden(device):
        small.append("Private address: probably a phone, tablet or computer")
    elif device["maker"]:
        small.append("Maker: " + inventory.maker(device))
    title = device["label"] or device["name"] or "Name not known"
    ips = [ip for ip, _ in device["places"]]
    address = [device["mac"]]
    if len(ips) > 1:
        address.append(f"Also {', '.join(ips[1:4])}{' and more' if len(ips) > 4 else ''}"
                       + ("" if device.get("router") else ". One MAC with several addresses can be a Wi-Fi "
                          "extender with other devices behind it"))
    if len(device["macs"]) > 1:
        address.append(f"Earlier: {', '.join(m for m in device['macs'] if m != device['mac'])}")
    networks = dict.fromkeys(inventory.network_name(vlan, names) for _, vlan in device["places"])
    red = f'<br><span class="bad">{esc(touched[1])} {when(touched[0])}</span>' if touched else ""
    hidden = f'<input type="hidden" name="code" value="{code}"><input type="hidden" name="mac" value="{main}">'
    if new:
        after = devices.get(device.get("after"))
        if after:
            address.append(f"This IP was last used by {inventory.described(after)}")
        action = (f'<form method="post" action="/devices">{hidden}<input name="label" aria-label="Device Name" '
                  f'maxlength="{inventory.MAX_LABEL}" placeholder="{esc(device["name"] or "Device Name")}">'
                  '<button name="do" value="known">Add to Known Devices</button></form>')
        if inventory.hidden(device):
            action += f'<a href="/device?{main}">It is one of my known devices...</a>'
    else:
        action = f'<a href="/device?{main}">Change Name</a>'
    seen = "Online at the last scan" if device["last"] == last_scan else f"Last seen {when(device['last'])}"

    def cell(first, others):
        return f"{esc(first)}" + "".join(f"<small>{esc(o)}</small>" for o in others)
    return (f"<tr><td>{cell(title, small)}{red}</td><td>{cell(ips[0], address)}</td>"
            f"<td>{esc(', '.join(networks))}</td><td>{cell(when(device['first']), [seen])}</td><td>{action}</td></tr>")


def honeypot(data, names):
    """[(IP address, row)] for the Pi itself, to go among the known devices. It knows
    its own addresses, so this needs no scan."""
    own = [n for n in data.get("networks", []) if "own" in n]
    if not own:
        return []
    also = f"<small>Also {esc(', '.join(n['own'] for n in own[1:]))}</small>" if own[1:] else ""
    networks = ", ".join(inventory.network_name(n["vlan"], names) for n in own)
    return [(own[0]["own"], f'<tr class="own"><td>{esc(socket.gethostname())}<small>This honeypot</small></td>'
             f"<td>{esc(own[0]['own'])}<small>{esc(own[0]['mac'])}</small>{also}</td><td>{esc(networks)}</td>"
             "<td></td><td></td></tr>")]


def table(rows):
    return ('<div class="wide"><table><tr><th>Device Name</th><th>Address</th><th>Network</th><th>First seen</th><th></th></tr>'
            + "".join(rows) + "</table></div>") if rows else "<p>None.</p>"


def when_to_scan(chosen, times):
    def choice(value, text):
        checked = " checked" if chosen["when"] == value else ""
        return f'<label><input type="radio" name="when" value="{value}"{checked}> {text}</label>'
    return ("<fieldset><legend>When to scan</legend>"
            + "".join(choice(value, text.capitalize()) for value, text in inventory.EVERY.items())
            + choice("times", "At these times each day:")
            + f'<input name="times" value="{esc(times)}" aria-label="Times" size="40" maxlength="200">'
            f"<small>24-hour clock, with commas between, such as 08:00, 20:00. Up to {inventory.MAX_TIMES} times. "
            f"The Pi's clock now says {time.strftime('%H:%M')}.</small></fieldset>"
            "<p><small>Devices that come and go between scans are missed, so fewer scans mean later alerts."
            "</small></p>")


def network_names():
    """Your names for your networks. Only the alerter can read alert.json, so it passes them on."""
    return read_json(STATE / "alert" / "status.json", {}).get("networks", {})


def page(events, code, wrong="", typed=None):
    """`wrong` says what could not be saved, and `typed` is what was in that form."""
    chosen, data, notes, now = inventory.settings(), inventory.found(), read_json(inventory.NOTES, {}), time.time()
    devices, names = inventory.listed(data, notes), network_names()
    body = paragraph(wrong, "bad") + "".join(
        paragraph(text, "ok" if good else "bad", "" if number else buttons(chosen, data, code))
        for number, (good, text) in enumerate(status(chosen, data, now)))
    if chosen["on"]:
        body += paragraph(covered(data, names))
        shown = {**chosen, **(typed or {})}
        body += (f'<details{" open" if wrong else ""}><summary>Scan settings</summary>'
                 '<form method="post" action="/devices">'
                 f'<input type="hidden" name="code" value="{code}">'
                 + when_to_scan(shown, shown.get("typed", ", ".join(chosen["times"])))
                 + '<button name="do" value="save">Save</button></form></details>')
    else:
        body += ("<p>Turn this on to list the devices on your networks, and get an email when a new one "
                 "appears.</p>" + ("<p>The list below is from before it was turned off.</p>" if devices else ""))
    own = honeypot(data, names)
    if not devices and not own:
        return body
    touched = {main: max(found) for main, d in devices.items()
               if (found := [t for mac, t in touches(events).items()
                             if mac in d["macs"] and now - t[0] < TOUCHED_SECONDS])}

    def rows(wanted, more=()):
        """In order of IP address."""
        found = [(d["places"][0][0], row(main, d, devices, names, touched.get(main), data.get("last"), code,
                                         not d["known"])) for main, d in devices.items() if wanted(main, d)]
        return [text for _, text in sorted([*found, *more], key=lambda r: ipaddress.ip_address(r[0]))]
    top = rows(lambda main, d: main in touched)
    new = rows(lambda main, d: main not in touched and not d["known"] and not inventory.hidden(d))
    unsure = rows(lambda main, d: main not in touched and not d["known"] and inventory.hidden(d))
    known = rows(lambda main, d: main not in touched and d["known"], own)
    if top:
        body += f"<h2>Touched the honeypot in the last 7 days ({len(top)})</h2>" + table(top)
    return (body + f"<h2>New devices ({len(new)})</h2>"
            + ("<p>Recognize one? Give it a name if you like, and add it to your known devices. If you don't, block it "
               "in your router and change your Wi-Fi password.</p>" if new else "") + table(new)
            + (f"<h2>New or returning devices ({len(unsure)})</h2><p>Phones, tablets and computers can change their "
               "address, so the Pi can't tell whether these are new or ones you already have. If you recognize one, "
               "add it, or link it to the known device it is. If you don't, block it in your router and change your "
               "Wi-Fi password.</p>" + table(unsure) if unsure else "")
            + f"<h2>Known devices ({len(known)})</h2>" + table(known))


def switch_page(code):
    if not inventory.settings()["on"]:
        return turn_on_page(code)
    return ("<h2>Turn off device scanning</h2><p>Your device list and names are kept, and alerts still use them. "
            "You are no longer emailed about new devices, and the Pi's firewall shuts to scanning. The decoys are "
            'not affected.</p><form method="post" action="/devices">'
            f'<input type="hidden" name="code" value="{code}">'
            '<button name="do" value="off">Turn off</button> <a href="/devices">Cancel</a></form>')


def turn_on_page(code, wrong="", typed=None):
    chosen = {**inventory.settings(), **(typed or {})}
    return ("<h2>Turn on device scanning</h2>" + paragraph(wrong, "bad")
            + "<p>The Pi will send one empty packet to every address on the networks it watches. Its firewall "
            "opens for that packet only, and shuts again when you turn this off. The first scan starts at once, "
            "and you are emailed the list.</p><p>A careful intruder could notice these scans. The decoys work the "
            'same either way.</p><form method="post" action="/devices">'
            f'<input type="hidden" name="code" value="{code}">'
            + when_to_scan(chosen, chosen.get("typed", ", ".join(chosen["times"])))
            + '<button name="do" value="on">Turn on</button> <a href="/devices">Cancel</a></form>')


def device_page(main, code):
    devices = inventory.listed(inventory.found(), read_json(inventory.NOTES, {}))
    device = devices.get(main)
    if not device:
        return '<h2>Device</h2><p class="bad">That device is not on the list. It may have been linked to ' \
               'another one.</p><p><a href="/devices">Back to Devices</a></p>'
    hidden = f'<input type="hidden" name="code" value="{code}"><input type="hidden" name="mac" value="{main}">'
    address = f"{esc(device['places'][0][0])}, {device['mac']}"
    if device["known"]:
        body = (f"<h2>{esc(inventory.called(device))}</h2><p>{address}</p>"
                f'<form method="post" action="/devices">{hidden}<label>Device Name <input name="label" '
                f'value="{esc(device["label"])}" placeholder="{esc(device["name"])}" '
                f'maxlength="{inventory.MAX_LABEL}"></label> <button name="do" value="known">Save</button></form>')
    else:
        others = sorted((inventory.called(d).lower(), inventory.called(d), mac, d["mac"])
                        for mac, d in devices.items() if d["known"])
        body = (f"<h2>Which device is this?</h2><p>New address: {address}</p><p>Phones, tablets and computers can "
                "change their address, and then show up as new. If this is one of your known devices, choose it. "
                "Its name and history move to the new address. Only do this if you are sure.</p>"
                f'<form method="post" action="/devices">{hidden}<select name="as" aria-label="Known device">'
                '<option value="">Choose...</option>'
                + "".join(f'<option value="{mac}">{esc(name)} ({now})</option>' for _, name, mac, now in others)
                + '</select> <button name="do" value="same">This is the same device</button></form>'
                "<h2>To stop this happening again</h2><p><b>1. On the device,</b> stop its Wi-Fi address "
                "(MAC address) from changing on your home network:</p><ul>"
                + "".join(f"<li><b>{device}:</b> {steps}</li>" for device, steps in KEEP_ADDRESS)
                + "</ul><p>The address may change one last time when you do this. If the device shows up here again, "
                "link it once more.</p><p><b>2. In your router,</b> assign it a fixed IP address, often called a DHCP "
                "reservation. It then always has the same IP address in your alerts. Do step 1 first: the router "
                "ties the IP address to the MAC address, so on its own this does not stop it showing up as new.</p>")
    return body + '<p><a href="/devices">Cancel</a></p>'


# --- What it saves -----------------------------------------------------------
def save(form):
    """Carry out one button. Raises Wrong, or OSError if the Pi cannot save."""
    action = form.get("do")
    with saving:
        if action == "scan":
            scan_now()
        elif action in ("on", "off", "save"):
            save_settings(action, form)
        elif action in ("known", "same"):
            save_note(action, form)
        else:
            raise Wrong(NOT_SAVED)


def scan_now():
    chosen = inventory.settings()
    if not chosen["on"]:
        raise Wrong("Not scanned. Device scanning is off.")
    if not inventory.wanted(chosen, inventory.found()):         # one is enough, however often it is pressed
        write_json(SCANNING, {**chosen, "now": secrets.token_hex(8)})


def save_settings(action, form):
    chosen = inventory.settings()
    if action == "off":
        chosen["on"] = False
    else:
        if form.get("when") not in (*inventory.EVERY, "times"):
            raise Wrong("Not saved. Choose when to scan.")
        if form["when"] == "times":
            try:
                chosen["times"] = inventory.parse_times(form.get("times", ""))
            except ValueError:
                raise Wrong(f"Not saved. Enter 1 to {inventory.MAX_TIMES} times on the 24-hour clock, "
                            "such as 08:00, 20:00.") from None
        chosen["when"] = form["when"]
        if action == "on" and not chosen["on"]:
            chosen.update(on=True, turn=secrets.token_hex(8))
    write_json(SCANNING, chosen)


def save_note(action, form):
    data, notes, mac = inventory.found(), read_json(inventory.NOTES, {}), form.get("mac")
    devices = inventory.listed(data, notes)
    if mac not in devices:
        raise Wrong("Not saved. That device is no longer on the list.")
    if action == "known":
        notes[mac] = {**notes.get(mac, {}), "known": True,
                      "label": clean(form.get("label", ""), inventory.MAX_LABEL)}
    else:
        old = form.get("as")
        if old not in devices or old == mac or devices[mac]["known"] or not devices[old]["known"]:
            raise Wrong("Not saved. Choose one of your known devices.")
        notes[mac] = {"known": True, "label": devices[old]["label"], "first": devices[old]["first"]}
        notes[old] = {"now": mac}
    # Notes about devices that have been dropped from the list go too.
    keep = data["devices"].keys() | {inventory.current(notes, m) for m in data["devices"]}
    write_json(inventory.NOTES, {m: note for m, note in notes.items() if m in keep})

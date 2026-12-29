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
import muted
from common import NOT_SAVED, SCANNING, STATE, beat_age, clean, plain_address, read_json, write_json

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


def row(main, device, devices, names, touched, last_scan, code, new, stopped):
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
    silent = [ip for ip in ips if ip in stopped]
    if silent:
        red += (f'<br><span class="bad">Alerts stopped{since(stopped[silent[0]])}'
                + (f" for {', '.join(silent)}" if len(ips) > 1 else "") + "</span>")
    action += (f'<div class="line">{alerts_button(silent, ips[0], code)}</div>'
               f'<div class="line"><a href="/remove?{main}">Remove...</a></div>')
    seen = "Online at the last scan" if device["last"] == last_scan else f"Last seen {when(device['last'])}"

    def cell(first, others):
        return f"{esc(first)}" + "".join(f"<small>{esc(o)}</small>" for o in others)
    return (f"<tr><td>{cell(title, small)}{red}</td><td>{cell(ips[0], address)}</td>"
            f"<td>{esc(', '.join(networks))}</td><td>{cell(when(device['first']), [seen])}</td><td>{action}</td></tr>")


# --- Stopping alerts for an address ------------------------------------------
def stopped_alerts():
    """{IP: note} of what is stopped. The alerter passes on `ignore_sources`."""
    return muted.current(read_json(STATE / "alert" / "status.json", {}).get("ignored", []))


def since(note):
    return f" {when(note['time'])}" if note else ""


def alerts_button(silent, ip, code):
    """The one button that fits: restart if `silent` holds stopped addresses, or else stop."""
    if not silent:
        return f'<a class="button first" href="/stop?ip={ip}">Stop alerts...</a>'
    return (f'<form method="post" action="/devices"><input type="hidden" name="code" value="{code}">'
            f'<input type="hidden" name="ip" value="{esc(" ".join(silent))}">'
            '<button class="button first" name="do" value="unmute">Restart alerts</button></form>')


def last_user(devices, ip):
    """(main MAC, device) of the device that used an address last, or ("", None)."""
    return max(((main, d) for main, d in devices.items() if ip in (place[0] for place in d["places"])),
               key=lambda one: one[1]["last"], default=("", None))


def stopped_section(stopped, devices, notes, code, typed):
    rows = []
    for ip, note in sorted(stopped.items()):
        main, device = last_user(devices, ip)
        used = f"Last used by {esc(inventory.called(device))}" if device else "Not in your device list"
        old = inventory.current(notes, note.get("mac", ""))
        if device and old and old != main:          # the address went to another device
            was = f" It was {inventory.called(devices[old])}." if old in devices else ""
            used += (f'<br><span class="bad">This is not the device you stopped alerts for.{esc(was)} Restart alerts, '
                     "unless you trust this one too.</span>")
        rows.append(f"<tr><td>{esc(ip)}</td><td>{used}</td><td>{since(note) or 'In the settings file'}</td>"
                    f"<td>{alerts_button([ip], ip, code)}</td></tr>")
    return (f"<h2>Alerts stopped for ({len(stopped)})</h2><p>These addresses don't cause decoy or scan emails. "
            "Everything they do is still in the log.</p>"
            + ('<div class="wide"><table><tr><th>Address</th><th>Device</th><th>Stopped</th><th></th></tr>'
               + "".join(rows) + "</table></div>" if rows else "<p>None.</p>")
            + '<form class="line" action="/stop"><label class="beside">IP address <input name="ip" maxlength="45" '
              f'value="{esc(typed)}"></label> <button class="button">Stop alerts...</button></form>')


def stop_page(text, code):
    """Asks before stopping. Raises Wrong if `text` is not an address."""
    ip = one_address(text)
    main, device = last_user(inventory.listed(inventory.found(), read_json(inventory.NOTES, {})), ip)
    ips = [place[0] for place in device["places"]] if device else [ip]
    who, body = inventory.called(device) if device else ip, ""
    if len(ips) > 1:
        body = ("<p>This device has several addresses. Choose the one to stop:</p>"
                '<p><select name="ip" aria-label="IP address">'
                + "".join(f"<option{' selected' if one == ip else ''}>{esc(one)}</option>" for one in ips)
                + "</select></p>")
    else:
        body = f'<p>{esc(ip)}</p><input type="hidden" name="ip" value="{esc(ip)}">'
    if device and device.get("router"):
        body += ('<p class="bad">This is your router. Visitors from other networks can arrive with its address, and '
                 "you would not be emailed about those either.</p>")
    return (f'<h2>Stop alerts for {esc(who)}</h2><form method="post" action="/devices">'
            f'<input type="hidden" name="code" value="{code}">{body}'
            "<p>You will no longer be emailed when this address touches a decoy or scans the Pi. It stays in the log. "
            "SSH sign-ins and new devices are still emailed.</p><p>Only do this for a device you trust. If your router "
            "gives this address to another device, that one goes quiet instead, so give the device a fixed IP address "
            "in your router.</p>"
            '<button name="do" value="mute">Stop alerts</button> <a href="/devices">Cancel</a></form>')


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
    typed, stopped = typed or {}, stopped_alerts()
    if chosen["on"]:
        body += paragraph(covered(data, names))
        shown = {**chosen, **typed}
        body += (f'<details{" open" if "when" in typed else ""}><summary>Scan settings</summary>'
                 '<form method="post" action="/devices">'
                 f'<input type="hidden" name="code" value="{code}">'
                 + when_to_scan(shown, shown.get("typed", ", ".join(chosen["times"])))
                 + '<button name="do" value="save">Save</button></form></details>')
    else:
        body += ("<p>Turn this on to list the devices on your networks, and get an email when a new one "
                 "appears.</p>" + ("<p>The list below is from before it was turned off.</p>" if devices else ""))
    body += stopped_section(stopped, devices, notes, code, typed.get("ip", ""))
    own = honeypot(data, names)
    if not devices and not own:
        return body
    touched = {main: max(found) for main, d in devices.items()
               if (found := [t for mac, t in touches(events).items()
                             if mac in d["macs"] and now - t[0] < TOUCHED_SECONDS])}

    def rows(wanted, more=()):
        """In order of IP address."""
        found = [(d["places"][0][0], row(main, d, devices, names, touched.get(main), data.get("last"), code,
                                         not d["known"], stopped)) for main, d in devices.items() if wanted(main, d)]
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


NOT_LISTED = ('<h2>Device</h2><p class="bad">That device is not on the list. It may have been removed, or linked to '
              'another one.</p><p><a href="/devices">Back to Devices</a></p>')


def stopped_for(main, device, notes, stopped):
    """The addresses whose alerts restart when a device is removed: the ones it uses, and
    the ones that were stopped because of it."""
    ips = {place[0] for place in device["places"]}
    return [ip for ip, note in sorted(stopped.items())
            if ip in ips or note and inventory.current(notes, note["mac"]) == main]


def remove_page(main, code):
    """Asks before removing."""
    notes = read_json(inventory.NOTES, {})
    device = inventory.listed(inventory.found(), notes).get(main)
    if not device:
        return NOT_LISTED
    earlier = [mac for mac in device["macs"] if mac != device["mac"]]
    silent = stopped_for(main, device, notes, stopped_alerts())
    return (f"<h2>Remove {esc(inventory.called(device))}</h2><p>{esc(device['places'][0][0])}, {device['mac']}"
            + (f"<small>Earlier: {', '.join(earlier)}</small>" if earlier else "") + "</p>"
            "<p>This takes it off the list, with your name for it and its earlier addresses. The log is not changed.</p>"
            + ("<p>If it is still on your network, it comes back as new, and you are emailed. To keep it away, block "
               "it in your router.</p>" if inventory.settings()["on"] else
               "<p>Device scanning is off. If you turn it on and this device is still on your network, it comes back "
               "as new, and you are emailed.</p>")
            + (f"<p>You stopped the alerts for {esc(', '.join(silent))}. They restart, because another device may get "
               "that address.</p>" if silent else "")
            + f'<form method="post" action="/devices"><input type="hidden" name="code" value="{code}">'
            f'<input type="hidden" name="mac" value="{main}">'
            '<button name="do" value="remove">Remove</button> <a href="/devices">Cancel</a></form>')


def device_page(main, code):
    devices = inventory.listed(inventory.found(), read_json(inventory.NOTES, {}))
    device = devices.get(main)
    if not device:
        return NOT_LISTED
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
        elif action == "remove":
            remove(form.get("mac"))
        elif action in ("mute", "unmute"):
            save_muted(action, form)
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


def one_address(text):
    try:
        ip = ipaddress.ip_address(plain_address(text.strip()))
    except ValueError:
        ip = None
    if not ip or ip.is_multicast or ip.is_loopback or ip.is_unspecified:
        raise Wrong("Not changed. Enter one device's IP address, such as 192.168.1.50.")
    return str(ip)


def save_muted(action, form):
    choices, stopped = muted.choices(), stopped_alerts()
    if action == "mute":
        ip = one_address(form.get("ip", ""))
        if ip in stopped:
            return
        if len(stopped) >= muted.MAX_MUTED:
            raise Wrong(f"Not changed. Alerts can be stopped for up to {muted.MAX_MUTED} addresses. Restart one first.")
        main, _ = last_user(inventory.listed(inventory.found(), read_json(inventory.NOTES, {})), ip)
        choices[ip] = {"time": int(time.time()), "mac": main}
    else:
        choices = restarted(choices, form.get("ip", "").split())
    write_json(muted.FILE, choices)


def restarted(choices, ips):
    """The choices once alerts are restarted for these addresses."""
    ignored = map(muted.tidy, read_json(STATE / "alert" / "status.json", {}).get("ignored", []))
    return {**{ip: note for ip, note in choices.items() if ip not in ips},
            **{ip: {} for ip in ignored if ip in ips or choices.get(ip) == {}}}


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
    save_notes(notes, data["devices"])


def save_notes(notes, devices):
    """Notes about devices that are no longer on the list are left out."""
    keep = devices.keys() | {inventory.current(notes, m) for m in devices}
    write_json(inventory.NOTES, {m: note for m, note in notes.items() if m in keep})


def remove(main):
    """Take a device off the list, under all its addresses. Only sweep.py may write the
    list, so this leaves it a request, which found() already follows."""
    notes, stopped = read_json(inventory.NOTES, {}), stopped_alerts()
    device = inventory.listed(inventory.found(), notes).get(main)
    if not device:
        raise Wrong("Not removed. That device is no longer on the list.")
    all_found = read_json(inventory.FOUND, {})["devices"]
    before = read_json(inventory.REMOVED, {})
    waiting = {mac: first for mac, first in before.items() if mac in all_found and all_found[mac]["first"] == first} \
        if isinstance(before, dict) else {}         # the others are deleted already
    # First, because if this fails, nothing has changed.
    write_json(inventory.REMOVED, waiting | {mac: all_found[mac]["first"] for mac in device["macs"]})
    save_notes(notes, inventory.found()["devices"])
    if silent := stopped_for(main, device, notes, stopped):
        write_json(muted.FILE, restarted(muted.choices(), silent))

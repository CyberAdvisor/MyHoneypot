"""The viewer: a read-only page of what the honeypot has seen.

It listens only inside the Pi itself, so it is reachable only through an SSH
tunnel. Its Clear log button only leaves a request: the alerter emails the log,
and each part then erases its own. The Devices page, in devicepage.py, only saves
your choices for other parts to act on. Everything an attacker typed is escaped, and the page is forbidden from running any script.
"""
import html
import http.server
import json
import os
import secrets
import socket
import time
import urllib.parse
from pathlib import Path

import counter
import devicepage
import inventory
import report
from common import (CLEAR_REQUEST, CLEARED, COUNTING, LABELS, NOT_SAVED, STATE, VERSION, VIEWER_PORT, WRITERS, beat_age,
                    log_path, may_count, newest_first, older, read_events, read_json, still_held, write_json)
from report import NO_MAC

LOGO = Path(__file__).resolve().parent / "logo.svg"     # install.sh puts it there
ROWS = 200
VISIT_GAP = 30 * 60         # seconds of quiet that end a visit
CONFIRM_SECONDS = 600       # how long the confirmation page can be used
SAVE_FAILED = ("The Pi could not save your request ({}). Nothing was changed. Restart the Pi and try "
               "again. If it happens again, its memory card may be full or failing.")
STYLE = """body{font:15px system-ui,sans-serif;margin:2em auto;max-width:62em;padding:0 1em;
color:#1c2430;background:#f6f7f9}h1{font-size:1.4em;margin:0}header{display:flex;align-items:center;gap:.7em}
header img{border-radius:22%}h2{font-size:1.1em;margin-top:2em}
table{border-collapse:collapse;width:100%;background:#fff}td,th{text-align:left;padding:.5em .7em;
border-bottom:1px solid #e3e6ea;overflow-wrap:break-word;vertical-align:top}th{font-weight:600}
form{margin:2em 0}button{font:inherit;padding:.4em .9em;margin-right:.7em}
small{display:block;opacity:.75}td form{margin:0}label{display:block}
input:not([type=radio]),select{font:inherit;max-width:100%;box-sizing:border-box;margin:.2em 0}
a{color:#2f5da8}.wide{overflow-x:auto}
.own td{border-top:2px solid #2f5da8;border-bottom:2px solid #2f5da8}
.own td:first-child{border-left:2px solid #2f5da8}.own td:last-child{border-right:2px solid #2f5da8}
.line{margin:1em 0}td .line{margin:.4em 0 0}.beside{display:inline;margin:0}
.button{color:#2f5da8;background:none;cursor:pointer;display:inline-block;margin-right:0;margin-left:.6em;padding:.2em .8em;border:1px solid;border-radius:6px;
font-weight:400;text-decoration:none}.wide td{min-width:6em}fieldset{border:0;padding:0;margin:1em 0}nav{margin-left:auto}summary{cursor:pointer}
.first{margin-left:0}
.ok{color:#176b3a}.bad{color:#b3261e;font-weight:600}
@media(prefers-color-scheme:dark){body{color:#e4e7eb;background:#14181d}table{background:#1c2229}
td,th{border-color:#303842}.ok{color:#6fcf97}.bad{color:#ff8a80}a,.button{color:#8ab4f8}
.own td,.own td:first-child,.own td:last-child{border-color:#8ab4f8}}"""
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'self'; img-src 'self'; "
                               "frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def all_events():
    """Everything on record, newest first."""
    return newest_first(event for writer in WRITERS
                        for path in (older(log_path(writer)), log_path(writer))
                        for event in read_events(path))


def when(seconds):
    return time.strftime("%b %d %H:%M:%S", time.localtime(seconds))


def table(headings, rows):
    if not rows:
        return "<p>Nothing yet.</p>"
    head = "".join(f"<th>{h}</th>" for h in headings)
    body = "".join("<tr>" + "".join(f"<td>{html.escape(str(c))}</td>" for c in row) + "</tr>"
                   for row in rows)
    return f"<table><tr>{head}</tr>{body}</table>"


def by_visit(events):
    """One row per visit: first seen, last seen, count, and what it did.

    A visit is one address's activity with no quiet spell longer than VISIT_GAP,
    so old activity never appears beside the time of something new.
    """
    visits, latest = [], {}                         # latest: source -> its visit being filled
    for event in events:                            # newest first
        v = latest.get(event["source"])
        if v is None or v["first"] - event["time"] > VISIT_GAP:
            v = {"source": event["source"], "last": event["time"], "count": 0, "did": set(), "macs": set()}
            latest[event["source"]] = v
            visits.append(v)
        v["first"] = event["time"]
        v["count"] += event["count"] if event["kind"] == "skipped" else 1
        v["did"].add(event.get("decoy") or report.name(event))
        v["macs"].update(event["mac"].split(", ") if event["mac"] else ())
    return [(v["source"], ", ".join(sorted(v["macs"])) or NO_MAC, v["count"], when(v["first"]),
             when(v["last"]), ", ".join(sorted(v["did"]))) for v in visits[:ROWS]]


def health():
    lines = []
    for name, label in LABELS.items():
        age = beat_age(name)
        good = age is not None and age < 120
        working, button = "running", ""
        if name == "inventory":
            chosen = inventory.settings()
            working = "on" if chosen["on"] else "off"
            button = devicepage.buttons(chosen, inventory.found(), DEVICES_CODE)
        lines.append((good, f"{label}: {working if good else 'STOPPED'}", button))
    status = read_json(STATE / "alert" / "status.json", {})
    if status.get("last_error"):
        moment, text = status["last_error"]
        lines.append((False, f"Last email failed {when(moment)}: {text}"))
    elif status.get("last_sent"):
        lines.append((True, f"Last email sent {when(status['last_sent'])}"))
    on = may_count()
    lines.append((True, f"Usage count: {'on' if on else 'off'}",
                  f'<a class="button" href="/count">Turn {"off" if on else "on"}...</a>'))
    return "".join(status_line(*line) for line in lines)


def status_line(good, text, button=""):
    return f'<div class="line {"ok" if good else "bad"}">{html.escape(text)} {button}</div>'


def clearing():
    """How far "Clear log" has got: (phase, whether all is well, text), or None.

    The phases are "waiting" for the email, "erasing", and "done".
    """
    wanted, done = read_json(CLEAR_REQUEST, {}), read_json(CLEARED, {})
    if wanted.get("id") and wanted["id"] != done.get("id"):
        age = beat_age("alert")
        if age is None or age >= 120:
            return "waiting", False, ("Clear log is waiting, because the Alerts part has stopped. "
                                      "Restart the Pi. Nothing is erased yet.")
        return "waiting", True, ("Clear log: waiting for the email with the log to be sent. Nothing is "
                                 "erased until then. If this lasts, any problem is shown above.")
    if not done:
        return None
    left = [LABELS[writer] for writer in WRITERS if still_held(writer, done)]
    if not left:
        return "done", True, f"Log cleared {when(done['time'])}"
    if time.time() - done["time"] < 90:
        return "erasing", True, "Clear log: the log was emailed, and is being erased."
    return "erasing", False, (f"Part of the log is not erased yet: {', '.join(left)}. "
                                "Restart the Pi, and it will be.")


def document(body):
    # The Apple Shortcut in README.md looks for exactly "<h1>My Honeypot</h1>". Ones made
    # before 1.0.0 look for the old heading, kept in the comment.
    return ("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>My Honeypot</title>"
            "<meta name=\"viewport\" content=\"width=device-width\">"
            "<link rel=\"stylesheet\" href=\"/style.css\"><link rel=\"icon\" href=\"/logo.svg\">"
            "<header><img src=\"/logo.svg\" alt=\"\" width=\"44\" height=\"44\"><h1>My Honeypot</h1><!-- <h1>Honeypot</h1> -->"
            f"<span>Version {VERSION}</span><nav><a href=\"/\">Log</a> | <a href=\"/devices\">Devices</a></nav>"
            f"</header>{body}</html>")


def page():
    events = all_events()
    recent = [(when(e["time"]), e["source"], e["mac"] or NO_MAC, report.name(e), report.describe(e))
              for e in events[:ROWS]]
    state = clearing()
    phase = state[0] if state else "done"
    button = {"done": "Clear log...", "waiting": "Keep the log..."}.get(phase)
    return document(
        health() + (status_line(*state[1:]) if state else "")
        + "<h2>Visits</h2><p>One row per visit. A visit ends after "
        + f"{VISIT_GAP // 60} minutes with no activity from that address.</p>"
        + table(("Address", "MAC", "Events", "First seen", "Last seen", "What it did"), by_visit(events))
        + "<h2>Recent events</h2>"
        + table(("Time", "Address", "MAC", "Event", "Detail"), recent)
        + (f'<form action="/clear"><button>{button}</button></form>' if events and button else ""))


class Confirmation:
    """The one-time code in the confirmation page's form. Another website open in
    the same browser cannot read it, and so cannot press the button for you."""
    code, until = None, 0

    @classmethod
    def new(cls):
        cls.code, cls.until = secrets.token_urlsafe(24), time.monotonic() + CONFIRM_SECONDS
        return cls.code

    @classmethod
    def accept(cls, code):
        good = cls.code and time.monotonic() < cls.until and secrets.compare_digest(
            cls.code.encode(), code.encode())
        if good:
            cls.code = None
        return bool(good)


def confirm_page():
    state = clearing()
    if state and state[0] == "waiting":
        action, label = "keep", "Keep the log"
        text = ("Clear log is waiting for its email to be sent. You can stop it now, and nothing will "
                "be erased. If the email goes out first, the log is erased.")
    else:
        action, label = "erase", "Erase"
        text = (f"This erases all {len(all_events())} events from the Pi, including recorded usernames "
                "and passwords. It cannot be undone. The full log, passwords included, is emailed to "
                "you first, and nothing is erased until that email is sent.")
    return document(f'<h2>Clear log</h2><p>{text}</p><form method="post" action="/clear">'
                    f'<input type="hidden" name="code" value="{Confirmation.new()}">'
                    f'<button name="do" value="{action}">{label}</button> <a href="/">Cancel</a></form>')


def count_page():
    on, last = may_count(), read_json(counter.SENT, {}).get("last")
    action, label = ("off", "Turn off") if on else ("on", "Turn on")
    return document(
        f"<h2>Usage count: {'on' if on else 'off'}</h2>"
        "<p><b>This is only used to see how many honeypots are in use. No private data is collected: "
        "nothing about your internal network, and not your IP address.</b></p>"
        f"<p>Once a week, the Pi asks for this one address:</p><p><code>{counter.address()}</code></p>"
        "<p>It holds the version number and whether device scanning is on, and nothing about you, your network, "
        "your devices or your alerts.</p><p>The counting is done by GoatCounter, a privacy-friendly service. As with "
        "any website, the Pi's request reaches it from your internet (IP) address, but it says it does not store that. It may add one to "
        f'the total for your country. <a href="{counter.PRIVACY}" target="_blank" rel="noopener noreferrer">'
        "GoatCounter's privacy policy</a></p><p>While this is off, nothing is sent, and the Pi's firewall is shut to "
        "it. The honeypot works the same either way.</p>"
        + (f"<p>Last sent {when(last)}.</p>" if last else "")
        + ("" if on else "<p>If you turn it on, the first count is sent a day later.</p>")
        + f'<form method="post" action="/count"><input type="hidden" name="code" value="{DEVICES_CODE}">'
        f'<button name="do" value="{action}">{label}</button> <a href="/">Cancel</a></form>')


# Proves that a form on the Devices or usage count page came from this page. Unlike the one above it
# lasts until the Pi restarts, because the page holds many forms.
DEVICES_CODE = secrets.token_urlsafe(24)


class Handler(http.server.BaseHTTPRequestHandler):
    timeout = 10
    server_version, sys_version = "viewer", ""
    PAGES = {
        "/": ("text/html; charset=utf-8", page),
        "/clear": ("text/html; charset=utf-8", confirm_page),
        "/devices": ("text/html; charset=utf-8", lambda: document(devicepage.page(all_events(), DEVICES_CODE))),
        "/scanning": ("text/html; charset=utf-8", lambda: document(devicepage.switch_page(DEVICES_CODE))),
        "/count": ("text/html; charset=utf-8", count_page),
        "/style.css": ("text/css", lambda: STYLE),
        "/logo.svg": ("image/svg+xml", LOGO.read_text),
        "/events.json": ("application/json", lambda: json.dumps(all_events())),
    }

    def host_is_ours(self):
        # Refuse other host names, so a hostile website open in the same browser
        # cannot point its own name at the tunnel and use this page.
        host = self.headers.get("Host", "").rsplit(":", 1)[0]
        return host in ("localhost", "127.0.0.1")

    def handle_one_request(self):
        try:
            return super().handle_one_request()
        except MemoryError:
            pass
        # Out here, because until the "except" ends, the failed page is still in memory.
        self.close_connection = True
        self.problem(503, "The Pi ran out of memory while making this page. The honeypot is still watching. "
                          "Close any other tabs showing it, wait a minute, and open the log again. If this "
                          'keeps happening, restart the Pi: see "Memory is full" in the README.', "Out of memory")

    def do_GET(self):
        path = self.path.rstrip("?")                # a form without fields adds one
        if not self.host_is_ours():
            return self.send_error(403)
        if path.startswith(("/device?", "/remove?")):
            build = devicepage.device_page if path.startswith("/device?") else devicepage.remove_page
            mac = urllib.parse.unquote(path.partition("?")[2])
            return self.reply(200, "text/html; charset=utf-8", document(build(mac, DEVICES_CODE)))
        if path.startswith("/stop?"):
            return self.stop_alerts(urllib.parse.parse_qs(path.partition("?")[2]).get("ip", [""])[0])
        if path not in self.PAGES:
            return self.send_error(404)
        content_type, build = self.PAGES[path]
        self.reply(200, content_type, build(), refresh=self.refresh(path))

    @staticmethod
    def refresh(path):
        """Seconds until the page reloads itself, or None. The Devices page does so only
        during the first scan: later, it would wipe a label being typed."""
        if path == "/":
            state = clearing()
            return 5 if state and state[0] != "done" else 30
        chosen = inventory.settings()
        first = path == "/devices" and chosen["on"] and inventory.found().get("turn") != chosen["turn"]
        return 10 if first else None

    def do_POST(self):
        length = self.headers.get("Content-Length", "")
        if not self.host_is_ours() or self.path not in ("/clear", "/devices", "/count") or not length.isdigit() \
                or int(length) > 2000:
            return self.send_error(403)
        form = urllib.parse.parse_qs(self.rfile.read(int(length)).decode("utf-8", "replace"))
        if self.path != "/clear":
            form = {name: values[0] for name, values in form.items()}
            return self.devices(form) if self.path == "/devices" else self.count(form)
        action = form.get("do", [""])[0]
        if action not in ("erase", "keep") or not Confirmation.accept(form.get("code", [""])[0]):
            return self.problem(403, "This confirmation was already used or is more than "
                                f"{CONFIRM_SECONDS // 60} minutes old. Nothing was changed. "
                                "Go back to the log and press the button again.")
        try:
            write_json(CLEAR_REQUEST, {"id": secrets.token_hex(8), "time": int(time.time())}
                       if action == "erase" else {})
        except OSError as error:
            return self.problem(500, SAVE_FAILED.format(error.strerror))
        self.go_to("/")

    def came_from_us(self, form, heading, path):
        """Whether a form has our code. If not, says what to do."""
        if secrets.compare_digest(form.get("code", "").encode(), DEVICES_CODE.encode()):
            return True
        self.reply(403, "text/html; charset=utf-8", document(
            f'<h2>{heading}</h2><p class="bad">Nothing was changed, because the Pi or this page has restarted '
            f'since you opened it.</p><p><a href="{path}">Open {heading} again</a></p>'))

    def count(self, form):
        """The button on the usage count page."""
        if not self.came_from_us(form, "Usage count", "/count"):
            return
        if form.get("do") not in ("on", "off"):
            return self.problem(400, NOT_SAVED, "Usage count")
        try:
            write_json(COUNTING, {"on": form["do"] == "on"})
        except OSError as error:
            return self.problem(500, SAVE_FAILED.format(error.strerror), "Usage count")
        self.go_to("/")

    def devices(self, form):
        """A button on the Devices page."""
        if not self.came_from_us(form, "Devices", "/devices"):
            return
        wrong, code = "", 400
        try:
            devicepage.save(form)
        except devicepage.Wrong as error:
            wrong = str(error)
        except OSError as error:
            code, wrong = 500, SAVE_FAILED.format(error.strerror)
        if not wrong:
            return self.go_to("/devices")
        typed = {"typed": form.get("times", "")} | ({"when": form["when"]} if "when" in form else {})
        self.reply(code, "text/html; charset=utf-8", document(
            devicepage.turn_on_page(DEVICES_CODE, wrong, typed) if form.get("do") == "on"
            else devicepage.page(all_events(), DEVICES_CODE, wrong, typed)))

    def stop_alerts(self, ip):
        """The page that asks whether to stop the alerts for an address."""
        try:
            code, body = 200, devicepage.stop_page(ip, DEVICES_CODE)
        except devicepage.Wrong as error:
            code, body = 400, devicepage.page(all_events(), DEVICES_CODE, str(error), {"ip": ip})
        self.reply(code, "text/html; charset=utf-8", document(body))

    def go_to(self, path):
        self.send_response(303)
        self.send_header("Location", path)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def problem(self, code, text, heading="Clear log"):
        self.reply(code, "text/html; charset=utf-8", document(
            f'<h2>{heading}</h2><p class="bad">{html.escape(text)}</p><p><a href="/">Back to the log</a></p>'))

    def reply(self, code, content_type, text, refresh=None):
        body = text.encode()
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if refresh:
            self.send_header("Refresh", str(refresh))
        for name, value in HEADERS.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def main():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", VIEWER_PORT), Handler,
                                             bind_and_activate=False)
    server.socket.close()
    server.socket = socket.socket(fileno=3)         # the port systemd opened for us
    assert int(os.environ["LISTEN_FDS"]) == 1
    server.serve_forever()


if __name__ == "__main__":
    main()

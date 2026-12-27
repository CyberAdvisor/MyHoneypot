"""How events are put into words, on the web page and in the emailed log."""
import csv
import io
import time

NO_MAC = "not known"
NAMES = {"connect": "Connected", "login": "Tried to sign in", "scan": "Port scan",
         "probe": "Tried a port", "skipped": "Extra connections (not listed one by one)",
         "flood": "Scan flood", "signin": "REAL SSH SIGN-IN"}


def name(event):
    return NAMES.get(event["kind"], event["kind"])


def describe(event):
    if event["kind"] == "login":
        text = f"{event['decoy']}, username: {event['username'] or '(blank)'}"
        if "password" in event:
            text += f", password: {event['password'] or '(blank)'}"
        return text
    if event["kind"] == "signin":
        return f"{event['username']}, key: {event['key']}"
    if event["kind"] in ("scan", "probe"):
        more = ", ..." if event["count"] > len(event["ports"]) else ""
        return f"{event['count']} port(s): {', '.join(event['ports'])}{more}"
    if event["kind"] == "skipped":
        return f"{event['count']} more attempts"
    return event.get("decoy", "")


def spreadsheet(events):
    """The events as a CSV file, recorded passwords included."""
    def safe(text):
        # A spreadsheet would run text that starts like a formula; ' stops that.
        return "'" + text if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text

    file = io.StringIO(newline="")
    rows = csv.writer(file)
    rows.writerow(("Time", "Address", "MAC", "Event", "Detail"))
    for event in events:
        moment = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(event["time"]))
        rows.writerow(map(safe, (moment, event["source"], event["mac"] or NO_MAC,
                                 name(event), describe(event))))
    return file.getvalue().encode("utf-8-sig")      # the mark tells Excel it is UTF-8

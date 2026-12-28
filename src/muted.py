"""The addresses whose decoy and scan emails you stopped, on the Devices page.

The viewer saves your choices, and the alerter follows them at once. The log still
records everything. Addresses in `ignore_sources` in alert.json, the setting from
before the page had this, count as stopped until you restart their alerts there.
"""
from common import STATE, plain_address, read_json

FILE = STATE / "viewer" / "muted.json"  # {IP: {"time", "mac"}}, or {IP: {}} to overrule ignore_sources
MAX_MUTED = 50


def choices():
    """What the page saved. Anything that is not a proper choice is left out, so
    that a damaged file means more emails, never fewer."""
    saved = read_json(FILE, {})
    return {ip: note for ip, note in saved.items() if isinstance(note, dict) and (
        not note or type(note.get("time")) is int and isinstance(note.get("mac"), str))} \
        if isinstance(saved, dict) else {}


def tidy(ip):
    try:
        return plain_address(str(ip))
    except ValueError:
        return str(ip)


def current(ignore_sources):
    """{IP: its note} for every address that is stopped now. The note is empty if
    it comes from `ignore_sources`."""
    saved = choices()
    return {**{ip: {} for ip in map(tidy, ignore_sources) if ip not in saved},
            **{ip: note for ip, note in saved.items() if note}}

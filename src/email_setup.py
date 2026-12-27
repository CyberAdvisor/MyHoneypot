#!/usr/bin/python3 -EsB
"""Sets where alerts are emailed. Run on the Pi as: sudo honeypot-email

It sends a test message first, and saves the settings only if that works. The
app password is typed here and nowhere else, and is not shown.
"""
import getpass
import json
import os
import re
import subprocess
import sys

import mail
from common import CONFIG


def ask_address(question, default=None):
    while True:
        answer = input(question).strip() or default
        if answer and re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", answer):
            return answer
        print("  That is not an email address. Try again.")


def main():
    if os.geteuid() != 0:
        sys.exit("Run this with sudo.")
    path = CONFIG / "alert.json"
    settings = json.loads(path.read_text())
    username = ask_address("Send from (your email address): ")
    server = mail.SERVERS.get(username.split("@")[1].lower())
    while not server:
        server = input("Its outgoing mail (SMTP) server, such as smtp.example.com: ").strip()
    send_to = ask_address(f"Send alerts to [{username}]: ", username)
    # Google shows app passwords in groups, with spaces that are not part of them.
    password = "".join(getpass.getpass("App password (nothing shows as you type): ").split())
    settings.update(smtp_server=server, username=username, password=password, send_to=send_to)

    print("Sending a test message...")
    try:
        mail.send(settings, "Test", "Email alerts from your honeypot are working.")
    except (OSError, ValueError) as error:
        print("It was not sent, so nothing was changed.")
        sys.exit("No password was entered." if isinstance(error, mail.NotSetUp)
                 else mail.explain(error))
    path.write_text(json.dumps(settings, indent=2) + "\n")      # keeps its owner and mode
    subprocess.run(["systemctl", "restart", "honeypot-alert"], check=True)
    print(f"Sent, and saved. Look for \"My Honeypot: Test\" at {send_to}.")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        sys.exit("\nStopped. Nothing was changed.")

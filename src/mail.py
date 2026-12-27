"""Sends one email. Used by the alerter, and by email_setup.py for its test.

Run by itself, it only checks that a mail server can be reached; install.sh does
this before and after it sets up the firewall.
"""
import email.message
import email.utils
import html
import smtplib
import socket
import ssl
import sys

from common import MAIL_PORT


SERVERS = {
    "icloud.com": "smtp.mail.me.com", "me.com": "smtp.mail.me.com", "mac.com": "smtp.mail.me.com",
    "gmail.com": "smtp.gmail.com",
}


class NotSetUp(ValueError):
    pass


def send(settings, subject, text, attachment=None, columns=False):
    """Send over an encrypted connection, or raise OSError or ValueError.

    `attachment` is (file name, content). `columns` keeps text that is lined up
    with spaces lined up, which mail apps otherwise don't."""
    if not settings.get("password"):
        raise NotSetUp
    message = email.message.EmailMessage()
    message["From"], message["To"] = settings["username"], settings["send_to"]
    message["Subject"] = f"My Honeypot: {subject}"
    message["Date"] = email.utils.localtime()
    message["Message-ID"] = email.utils.make_msgid(domain=settings["username"].split("@")[-1])
    message.set_content(text)
    if columns:
        message.add_alternative('<pre style="font-family: Menlo, Consolas, monospace; font-size: 13px">'
                                f"{html.escape(text)}</pre>", subtype="html")
    if attachment:
        name, content = attachment
        message.add_attachment(content, maintype="application", subtype="octet-stream", filename=name)
    with smtplib.SMTP(settings["smtp_server"], MAIL_PORT, timeout=60 if attachment else 15) as server:
        server.starttls(context=ssl.create_default_context())
        server.login(settings["username"], settings["password"])
        server.send_message(message)


def explain(error):
    """Say in plain words what went wrong and what to do about it."""
    if isinstance(error, NotSetUp):
        return "Email is not set up. On the Pi, run: sudo honeypot-email"
    if isinstance(error, smtplib.SMTPAuthenticationError):
        return ("The mail server refused the address or app password. Make a new app "
                "password, then on the Pi run: sudo honeypot-email")
    if isinstance(error, UnicodeError):
        return ("The address or app password has a character that cannot be sent. Type "
                "them again: on the Pi, run: sudo honeypot-email")
    if isinstance(error, (smtplib.SMTPSenderRefused, smtplib.SMTPRecipientsRefused)):
        return ("The mail server refused the sending or receiving address. To correct "
                "them, on the Pi run: sudo honeypot-email")
    if isinstance(error, ssl.SSLError):
        return "No secure connection to the mail server. Check the Pi's date and time."
    if isinstance(error, (socket.gaierror, socket.timeout, ConnectionError)) \
            or not isinstance(error, smtplib.SMTPException):
        return "The mail server cannot be reached. Check the Pi's internet connection."
    return f"The mail server reported a problem: {str(error)[:100]}"


def reachable():
    """Whether any well-known mail server answers. Nothing is sent to it."""
    for server in sorted(set(SERVERS.values())):
        try:
            socket.create_connection((server, MAIL_PORT), timeout=10).close()
            return True
        except OSError:
            pass
    return False


if __name__ == "__main__":
    sys.exit(not reachable())

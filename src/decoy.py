"""The decoy: fake services that record who connects.

This is the only program attackers can talk to. systemd opens the ports and
passes them in, so it needs no privileges, and it runs in an empty network
namespace, so it cannot open connections of its own. It reads a small, bounded
amount and never runs any of it.
"""
import asyncio
import collections
import html
import os
import re
import socket
import struct
import time
import urllib.parse

from common import CONFIG, DECOYS, EventLog, beat, clean, plain_address, read_json

SESSION_SECONDS = 20        # longest any visitor may stay connected
MAX_LINE = 2048             # longest line read from a visitor
MAX_TOTAL = 200             # simultaneous connections
MAX_PER_SOURCE = 20
EVENTS_PER_SOURCE = 30      # recorded per minute; the rest are only counted
EVENTS_TOTAL = 300


class Recorder:
    """Writes events, with per-minute limits so a flood cannot fill the log."""

    def __init__(self, log, clock=time.monotonic):
        self.log, self.clock = log, clock
        self._reset()

    def _reset(self):
        self.started = self.clock()
        self.written = 0
        self.per_source = collections.Counter()
        self.skipped = collections.Counter()

    def record(self, kind, source, **details):
        self.roll()
        if self.written >= EVENTS_TOTAL:
            self.skipped["many addresses"] += 1
        elif self.per_source[source] >= EVENTS_PER_SOURCE:
            self.skipped[source] += 1
        else:
            self.written += 1
            self.per_source[source] += 1
            self.log.write(kind, source, **details)

    def roll(self):
        """Once a minute, note what was skipped and start counting again."""
        if self.clock() - self.started >= 60:
            for source, count in self.skipped.items():
                self.log.write("skipped", source, count=count)
            self._reset()


# --- Fake services ----------------------------------------------------------
# Each takes (reader, writer, persona, login). It calls login(username, password)
# for each attempt to sign in, or login(username) if no password was received.

async def send(writer, data):
    writer.write(data if isinstance(data, bytes) else data.encode())
    await writer.drain()


async def ftp(reader, writer, persona, login):
    await send(writer, f"220 {persona['name']} FTP server ready.\r\n")
    username = None                                 # given, but no password yet
    try:
        for _ in range(10):
            line = await reader.readline()
            if not line:
                return
            command, _, argument = line.partition(b" ")
            command = command.strip().upper()
            if command == b"USER":
                if username is not None:
                    login(username)
                username = argument
                await send(writer, "331 Password required.\r\n")
            elif command == b"PASS":
                login(username or b"", argument)
                username = None
                await send(writer, "530 Login incorrect.\r\n")
            elif command == b"QUIT":
                await send(writer, "221 Goodbye.\r\n")
                return
            else:
                await send(writer, "530 Please login with USER and PASS.\r\n")
    finally:
        if username is not None:                    # left without a password
            login(username)


async def ssh(reader, writer, persona, login):
    await send(writer, f"SSH-2.0-{persona['ssh']}\r\n")
    await reader.readline()
    await reader.read(MAX_LINE)


async def telnet(reader, writer, persona, login):
    def text(line):
        # Remove Telnet option codes, which clients mix in with typed text.
        return re.sub(rb"\xff[\xfb-\xfe].|\xff[\xf0-\xfa]", b"", line, flags=re.S)

    for _ in range(3):
        await send(writer, f"\r\n{persona['name']} login: ")
        name = await reader.readline()
        if not name:
            return
        password = b""
        try:
            await send(writer, b"\xff\xfb\x01Password: ")     # ask client to hide typing
            password = await reader.readline()
        finally:                                    # even if they leave at this point
            login(text(name), text(password) if password else None)
        if not password:
            return
        await send(writer, b"\xff\xfc\x01\r\nLogin incorrect\r\n")


LOGIN_PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width"><title>{name}</title><style>
body{{font:16px sans-serif;background:{color};display:grid;place-items:center;height:95vh;margin:0}}
form{{background:#fff;padding:2em;border-radius:8px;width:17em}}
input,button{{width:100%;box-sizing:border-box;margin:.4em 0;padding:.6em;font-size:1em}}
</style></head><body><form method="post" action="/login"><h2>{name}</h2>
<p>{message}</p><input name="username" placeholder="Username" autocomplete="off">
<input name="password" type="password" placeholder="Password" autocomplete="off">
<button>Sign in</button></form></body></html>"""


async def web(reader, writer, persona, login):
    request = (await reader.readline()).split(b" ")
    length = 0
    for _ in range(50):
        header = await reader.readline()
        if header in (b"\r\n", b"\n", b""):
            break
        key, _, value = header.partition(b":")
        if key.strip().lower() == b"content-length" and value.strip().isdigit():
            length = min(int(value.strip()[:9]), MAX_LINE)
    message = "Storage manager"
    if request[0] == b"POST":
        body = (await reader.readexactly(length)).decode("utf-8", "replace")
        fields = urllib.parse.parse_qs(body, max_num_fields=20)
        login(fields.get("username", [""])[0], fields.get("password", [""])[0])
        message = "Incorrect username or password."
    page = LOGIN_PAGE.format(name=html.escape(persona["name"]),
                             color=persona["color"], message=message).encode()
    await send(writer, b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html\r\n"
               b"Cache-Control: no-store\r\nConnection: close\r\n"
               b"Content-Length: %d\r\n\r\n" % len(page) + (b"" if request[0] == b"HEAD" else page))


async def secure_web(reader, writer, persona, login):
    # Turn every visitor down, as a server does that shares no cipher with them.
    # A real sign-in page here would need a certificate and a private key.
    hello = await reader.read(MAX_LINE)
    if hello.startswith(b"\x16\x03"):               # TLS
        await send(writer, bytes.fromhex("15030300020228"))     # "handshake failure"


async def file_sharing(reader, writer, persona, login):
    # In this protocol the visitor speaks first. Hang up after the greeting.
    await reader.read(MAX_LINE)


async def remote_desktop(reader, writer, persona, login):
    hello = await reader.read(MAX_LINE)
    name = re.search(rb"mstshash=([^\r\n]+)", hello)
    if name:
        login(name.group(1))
    if hello:
        # "Connection confirmed", standard security.
        await send(writer, bytes.fromhex("030000130ed000001234000200080000000000"))
        await reader.read(MAX_LINE)


async def android_debugging(reader, writer, persona, login):
    hello = await reader.read(MAX_LINE)
    if hello.startswith(b"CNXN"):
        # Ask for proof of a trusted key, as an Android device does. None is accepted.
        challenge, command = os.urandom(20), int.from_bytes(b"AUTH", "little")
        await send(writer, struct.pack("<6I", command, 1, 0, len(challenge), sum(challenge),
                                       command ^ 0xffffffff) + challenge)
        await reader.read(MAX_LINE)


async def vnc(reader, writer, persona, login):
    await send(writer, b"RFB 003.008\n")
    await reader.readexactly(12)
    await send(writer, b"\x01\x02")                 # one option: password
    await reader.readexactly(1)
    await send(writer, os.urandom(16))              # challenge
    await reader.readexactly(16)
    reason = b"Authentication failed"
    await send(writer, b"\0\0\0\x01" + len(reason).to_bytes(4, "big") + reason)


SERVICES = {21: ftp, 22: ssh, 23: telnet, 80: web, 443: secure_web, 445: file_sharing,
            3389: remote_desktop, 5000: web, 5555: android_debugging, 5900: vnc}


class Decoy:
    def __init__(self, persona, recorder):
        self.persona, self.recorder = persona, recorder
        self.open = collections.Counter()           # live connections per source
        self.total = 0

    async def serve(self, port, reader, writer):
        source = plain_address(writer.get_extra_info("peername")[0])
        service = DECOYS[port]
        self.recorder.record("connect", source, decoy=service)
        if self.total >= MAX_TOTAL or self.open[source] >= MAX_PER_SOURCE:
            writer.transport.abort()
            return

        def login(username, password=None):
            details = {} if password is None else {"password": clean(password)}
            self.recorder.record("login", source, decoy=service,
                                 username=clean(username), **details)

        self.open[source] += 1
        self.total += 1
        try:
            await asyncio.wait_for(SERVICES[port](reader, writer, self.persona, login),
                                   SESSION_SECONDS)
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, ValueError, OSError):
            pass    # too slow, hung up early, sent too much, or dropped
        finally:
            self.total -= 1
            self.open[source] -= 1
            if not self.open[source]:
                del self.open[source]
            await self.hang_up(writer)

    @staticmethod
    async def hang_up(writer):
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), 2)
        except (asyncio.TimeoutError, OSError):
            writer.transport.abort()


def inherited_sockets():
    """The listening ports systemd opened for us (they start at number 3)."""
    return [socket.socket(fileno=3 + i) for i in range(int(os.environ["LISTEN_FDS"]))]


async def main():
    recorder = Recorder(EventLog("decoy"))
    decoy = Decoy(read_json(CONFIG / "persona.json", None), recorder)
    servers = []
    for listener in inherited_sockets():
        port = listener.getsockname()[1]
        servers.append(await asyncio.start_server(
            lambda r, w, port=port: decoy.serve(port, r, w), sock=listener, limit=MAX_LINE))
    while True:
        recorder.roll()
        recorder.log.erase_sent()
        beat("decoy")
        await asyncio.sleep(20)


if __name__ == "__main__":
    asyncio.run(main())

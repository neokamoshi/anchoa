#!/usr/bin/env python3
"""Minimal persistent IRC client for ANCHOA promotion.

Libera Chat over TLS, no dependencies.  Reads commands from a FIFO and logs
everything, so a shell can drive it:

    mkfifo /tmp/irc.in
    python3 tools/irc_client.py &            # runs, logs to node/irc.log
    echo 'SAY #bitcoin-core hello' > /tmp/irc.in
    echo 'JOIN #delvingbitcoin' > /tmp/irc.in

Commands:  SAY <channel> <text> | JOIN <channel> | PART <channel> | RAW <line>
           ME <text> | QUIT [reason]
"""

from __future__ import annotations

import os
import select
import socket
import ssl
import sys
import time
from pathlib import Path

HOST = os.environ.get("IRC_HOST", "chat.libera.chat")
PORT = int(os.environ.get("IRC_PORT", "6697"))
NICK = os.environ.get("IRC_NICK", "neokamoshi")
ALT_NICK = os.environ.get("IRC_NICK_ALT", "neokamoshi_")
USER = os.environ.get("IRC_USER", "neokamoshi")
REALNAME = "ANCHOA - coins in bare Bitcoin Script"
NS_PASS = os.environ.get("IRC_NSPASS", "tkdkO0W+9lnH1.ztkvySMY6v#vB#")
NS_EMAIL = os.environ.get("IRC_MAIL", "neokamoshi@users.noreply.github.com")
CHANNELS = os.environ.get("IRC_CHANNELS", "#bitcoin-core,#bitcoin,#bitcointalk").split(",")
IN_FIFO = os.environ.get("IRC_IN", "/tmp/irc.in")
LOG = Path(os.environ.get("IRC_LOG", Path(__file__).resolve().parent.parent / "node" / "irc.log"))
READY = Path("/tmp/irc.ready")


def log(kind: str, text: str) -> None:
    line = f"{time.strftime('%H:%M:%S')} {kind:>4} {text}"
    with LOG.open("a") as fh:
        fh.write(line + "\n")
        fh.flush()


class Irc:
    def __init__(self) -> None:
        ctx = ssl.create_default_context()
        raw = socket.create_connection((HOST, PORT), timeout=30)
        self.sock = ctx.wrap_socket(raw, server_hostname=HOST)
        self.buf = b""
        self.registered = False
        self.joined: set[str] = set()

    _last = 0.0

    def send(self, line: str) -> None:
        gap = time.time() - Irc._last
        if gap < 0.45:
            time.sleep(0.45 - gap)
        Irc._last = time.time()
        self.sock.sendall((line + "\r\n").encode())
        log(">>", line)

    def recv_lines(self):
        data = self.sock.recv(8192)
        if not data:
            raise ConnectionError("eof")
        self.buf += data
        while b"\n" in self.buf:
            raw, self.buf = self.buf.split(b"\n", 1)
            yield raw.decode("utf-8", "replace").rstrip("\r")

    def run(self) -> None:
        fd = os.open(IN_FIFO, os.O_RDONLY | os.O_NONBLOCK)
        self.send(f"NICK {NICK}")
        self.send(f"USER {USER} 0 * :{REALNAME}")
        last_ping = time.time()
        while True:
            r, _, _ = select.select([self.sock, fd], [], [], 5)
            if time.time() - last_ping > 120:
                self.send("PING :libera")
                last_ping = time.time()
            if self.sock in r:
                for line in self.recv_lines():
                    self.handle(line)
                    last_ping = time.time()
            if fd in r:
                try:
                    cmd = os.read(fd, 4096).decode().strip()
                except BlockingIOError:
                    cmd = ""
                for one in cmd.split("\n"):
                    if one.strip():
                        self.command(one.strip())

    # ------------------------------------------------------------------ inbound
    def handle(self, line: str) -> None:
        global NICK
        log("<<", line)
        if line.startswith("PING"):
            self.send("PONG :" + line.split()[1])
            return
        parts = line.split(" ", 3)
        code = parts[1] if len(parts) > 1 and parts[1].isdigit() else ""
        src = parts[0].lstrip(":")
        nick = src.split("!")[0]
        if code == "001":
            self.registered = True
            READY.write_text(f"{NICK} registered {time.strftime('%Y-%m-%dT%H:%M:%S')}")
            self.send(f"PRIVMSG NickServ :IDENTIFY {NICK} {NS_PASS}")
            for ch in CHANNELS:
                self.send(f"JOIN {ch}")
            return
        if code == "433":                                  # nick collision
            NICK = ALT_NICK
            self.send(f"NICK {ALT_NICK}")
            return
        if code in ("366",):                               # end of JOIN
            for ch in CHANNELS:
                self.joined.add(ch)
            return
        if code == "JOIN" and nick == NICK:
            self.joined.add(line.split()[-1].lstrip(":"))
            return
        if len(parts) >= 4 and parts[2] == "PRIVMSG":
            target, text = parts[3].lstrip(":"), parts[3].split(" :", 1)[-1]
            if target.startswith("#"):
                log(f"{nick}@{target.lstrip('#')}", text)
            else:
                log(f"{nick}", text)

    # ----------------------------------------------------------------- commands
    def command(self, cmd: str) -> None:
        head, _, rest = cmd.partition(" ")
        if head == "SAY":
            chan, _, text = rest.partition(" ")
            self.send(f"PRIVMSG {chan} :{text}")
        elif head == "JOIN":
            self.send(f"JOIN {rest}")
        elif head == "PART":
            self.send(f"PART {rest}")
        elif head == "ME":
            self.send(f"PRIVMSG {CHANNELS[0]} :\u0001ACTION {rest}\u0001")
        elif head == "RAW":
            self.send(rest)
        elif head == "QUIT":
            self.send(f"QUIT :{rest or 'anchoa'}")
            sys.exit(0)
        else:
            log("??", cmd)


def main() -> None:
    LOG.parent.mkdir(parents=True, exist_ok=True)
    if not os.path.exists(IN_FIFO):
        os.mkfifo(IN_FIFO)
    irc = Irc()
    log("--", f"connecting {HOST}:{PORT} as {NICK}, channels {','.join(CHANNELS)}")
    while True:
        try:
            irc.run()
        except (ConnectionError, OSError, ssl.SSLError) as e:
            log("--", f"reconnect in 15s ({e})")
            time.sleep(15)
            irc = Irc()


if __name__ == "__main__":
    main()
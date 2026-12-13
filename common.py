"""Shared wire protocol and helpers for Ratagram.

Framing
-------
Every message is a 4-byte big-endian unsigned length followed by exactly that
many bytes of UTF-8 JSON::

    +--------+---------------------------+
    | u32 BE | JSON payload (N bytes)    |
    +--------+---------------------------+

The length prefix is what the original code was missing. Without it two
messages written back-to-back (for example a command frame followed by raw
file bytes) merge into one TCP read and the parser never recovers.

End of stream is explicit: ``recv_msg`` returns ``None`` only when the peer
closed cleanly before the frame header. Anything else that goes wrong raises
``ProtocolError`` so callers stop instead of spinning.
"""

from __future__ import annotations

import json
import os
import signal
import socket
import struct
import subprocess
import tempfile
from contextlib import suppress

try:  # Python 3.10+
    from typing import Optional
except ImportError:  # pragma: no cover
    Optional = None

_HEADER = struct.Struct("!I")

# A frame larger than this is treated as corruption rather than buffered, which
# keeps a hostile or broken peer from making us allocate unbounded memory.
MAX_FRAME = 16 * 1024 * 1024

# Socket read/write granularity for bulk file data.
CHUNK = 64 * 1024


class ProtocolError(Exception):
    """Wire format violated, or the peer vanished in the middle of a frame."""


# --------------------------------------------------------------------------- #
# Framing
# --------------------------------------------------------------------------- #
def recv_exact(sock: socket.socket, want: int) -> bytes:
    """Read up to ``want`` bytes. Returns short only when the peer closed."""
    parts = []
    got = 0
    while got < want:
        block = sock.recv(want - got)
        if not block:
            break
        parts.append(block)
        got += len(block)
    return b"".join(parts)


def send_msg(sock: socket.socket, obj) -> None:
    """Frame ``obj`` as JSON and write it with sendall (never a partial send)."""
    payload = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    if len(payload) > MAX_FRAME:
        raise ProtocolError(
            "refusing to send %d byte frame (limit %d)" % (len(payload), MAX_FRAME)
        )
    sock.sendall(_HEADER.pack(len(payload)) + payload)


def recv_msg(sock: socket.socket):
    """Read one frame. Returns ``None`` on clean EOF, raises ProtocolError otherwise."""
    header = recv_exact(sock, _HEADER.size)
    if not header:
        return None  # peer closed between messages: a clean disconnect
    if len(header) < _HEADER.size:
        raise ProtocolError("connection closed inside a frame header")
    (size,) = _HEADER.unpack(header)
    if size > MAX_FRAME:
        raise ProtocolError("announced frame of %d bytes exceeds limit" % size)
    body = recv_exact(sock, size)
    if len(body) < size:
        raise ProtocolError("connection closed inside a frame body")
    try:
        return json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError("undecodable frame: %s" % exc) from exc


# --------------------------------------------------------------------------- #
# File transfer
# --------------------------------------------------------------------------- #
def stream_file(sock: socket.socket, path: str, size: Optional[int] = None) -> int:
    """Write exactly ``size`` bytes of ``path`` to ``sock``. Returns bytes sent.

    The caller is responsible for sending the announce frame first so both ends
    agree on the length; this function only moves bytes.
    """
    if size is None:
        size = os.path.getsize(path)
    sent = 0
    with open(path, "rb") as fh:
        while sent < size:
            block = fh.read(min(CHUNK, size - sent))
            if not block:
                raise ProtocolError("file shrank while being sent")
            sock.sendall(block)
            sent += len(block)
    return sent


def recv_file(sock: socket.socket, size: int, dest: str) -> str:
    """Read exactly ``size`` bytes into ``dest`` atomically.

    Data goes to a temporary file in the destination directory and is renamed
    only after the full length arrives, so a failed or truncated transfer never
    destroys an existing file or leaves a half-written one behind.
    """
    dest = os.path.abspath(dest)
    parent = os.path.dirname(dest) or "."
    os.makedirs(parent, exist_ok=True)

    handle, tmp = tempfile.mkstemp(prefix=".ratagram-", dir=parent)
    received = 0
    try:
        with os.fdopen(handle, "wb") as fh:
            while received < size:
                block = sock.recv(min(CHUNK, size - received))
                if not block:
                    raise ProtocolError(
                        "connection closed after %d of %d bytes" % (received, size)
                    )
                fh.write(block)
                received += len(block)
        os.replace(tmp, dest)
    except BaseException:
        with suppress(OSError):
            os.unlink(tmp)
        raise
    return dest


def safe_name(name: str, fallback: str = "download.bin") -> str:
    """Reduce a peer-supplied path to a bare filename.

    A hostile peer controls this field, so anything that could escape the
    working directory is stripped.
    """
    base = os.path.basename(str(name or "").replace("\\", "/")).strip()
    base = "".join(ch for ch in base if ch.isprintable())
    if base in ("", ".", ".."):
        return fallback
    return base


# --------------------------------------------------------------------------- #
# Command execution
# --------------------------------------------------------------------------- #
def _kill_tree(proc):
    """Kill the shell *and* its children.

    Killing only the shell leaves grandchildren holding the output pipe open,
    so the follow-up communicate() blocks until they finish on their own -
    which defeats the timeout entirely.
    """
    if os.name == "nt":
        with suppress(Exception):
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=20,
            )
    else:
        with suppress(Exception):
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    with suppress(Exception):
        proc.kill()


def run_command(line: str, timeout: float = 300.0, limit: int = 8 * 1024 * 1024):
    """Run ``line`` through the shell and return ``(text, exit_code, truncated)``.

    Both output streams are merged into one pipe and drained by ``communicate``,
    which is what removes the old deadlock: reading stdout to EOF and only then
    reading stderr wedged forever as soon as a child filled the stderr buffer.
    stdin is /dev/null so a command that prompts fails fast instead of hanging
    the session, and the timeout guarantees the caller gets control back.
    """
    extra = {}
    if os.name != "nt":
        # Own process group, so a timeout can signal the whole tree.
        extra["start_new_session"] = True
    else:
        # A GUI build (pythonw, or PyInstaller --noconsole) has no console of
        # its own, so every console child would otherwise pop a window onto the
        # desktop and announce that something is running.
        extra["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
    try:
        proc = subprocess.Popen(
            line,
            shell=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            **extra,
        )
    except OSError as exc:
        return ("failed to start: %s" % exc, -1, False)

    truncated = False
    note = ""
    try:
        raw, _ = proc.communicate(timeout=timeout)
        code = proc.returncode
    except subprocess.TimeoutExpired:
        _kill_tree(proc)
        raw, _ = proc.communicate()
        code = proc.returncode
        note = "\n[timed out after %gs]" % timeout

    text = raw.decode("utf-8", "replace")  # never raise on a non-UTF-8 codepage
    if len(text) > limit:
        text = text[:limit]
        truncated = True
        note += "\n[output truncated at %d bytes]" % limit
    return (text + note, code, truncated)

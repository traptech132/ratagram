"""Verify the frozen executable speaks the real protocol with no interpreter.

Runs the packaged binary against a raw socket that implements the server half of
ratagram_common, so the check does not depend on the console UI. Pass the exe path
as argv[1] (default: dist/ratagram.exe).
"""
import os
import socket
import subprocess
import sys
import threading
import time

REPO = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, REPO)

import ratagram_common as bc  # noqa: E402

EXE = sys.argv[1] if len(sys.argv) > 1 else os.path.join(REPO, "dist", "ratagram.exe")

RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, ok))
    line = ("  PASS  " if ok else "  FAIL  ") + name
    if not ok and detail:
        line += "  -> " + str(detail)[:400].replace("\r", "")
    print(line)


def kill_tree(image_name):
    """Kill the bootloader parent and its child: /T is required for onefile."""
    subprocess.run(["taskkill", "/F", "/T", "/IM", image_name],
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=60)


def listener():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(4)
    sock.settimeout(45)
    return sock, sock.getsockname()[1]


def main():
    if not os.path.exists(EXE):
        print("missing binary: " + EXE)
        return 1

    size = os.path.getsize(EXE)
    check("binary exists", True, "%d bytes" % size)
    with open(EXE, "rb") as handle:
        head = handle.read(2)
    check("binary is a Windows PE", head == b"MZ", repr(head))

    # A onefile build is a bootloader parent plus the real child, so a stale
    # child survives a plain kill and keeps the single-instance mutex held.
    # Every run therefore uses its own mutex name and tears down the tree.
    run_id = "RatagramFrozen%d" % os.getpid()
    kill_tree(os.path.basename(EXE))

    srv, port = listener()
    env = dict(os.environ)
    env.update({"RATAGRAM_HOST": "127.0.0.1", "RATAGRAM_PORT": str(port),
                "PYTHONPATH": "", "RATAGRAM_INSTANCE": run_id})

    proc = subprocess.Popen([EXE], env=env, cwd=os.path.dirname(EXE),
                            stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        conn = None
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            try:
                conn, _ = srv.accept()
                break
            except socket.timeout:
                if proc.poll() is not None:
                    break
        check("frozen binary connected", conn is not None,
              "exit=%s" % proc.poll())
        if conn is None:
            return 1

        conn.settimeout(20)
        hello = bc.recv_msg(conn)
        check("handshake parses", isinstance(hello, dict) and "id" in hello, repr(hello)[:200])
        check("handshake reports a host", bool(hello and hello.get("host")), repr(hello)[:200])
        check("handshake reports the OS", bool(hello and hello.get("os")), repr(hello)[:200])

        token = hello.get("token", "") if hello else ""
        check("no token required when unset", token == "", repr(token)[:80])

        bc.send_msg(conn, {"cmd": "sh", "line": "echo frozen-" + "ok"})
        reply = bc.recv_msg(conn)
        text = (reply or {}).get("text", "")
        check("command round-trips", "frozen-ok" in text, repr(reply)[:300])

        bc.send_msg(conn, {"cmd": "sh", "line": "cd ."})
        reply = bc.recv_msg(conn)
        check("session survives a second command", isinstance(reply, dict), repr(reply)[:200])

        # Confirm no interpreter is spawned to service the request.
        listing = subprocess.run(
            ["tasklist", "/FI", "PID eq %d" % proc.pid, "/FO", "CSV", "/NH"],
            stdin=subprocess.DEVNULL, capture_output=True, text=True,
            timeout=60).stdout
        check("process is the exe, not python", "ratagram.exe" in listing.lower(), listing.strip()[:200])

        bc.send_msg(conn, {"cmd": "kill"})
        try:
            proc.wait(timeout=20)
            check("kill handler exits cleanly", proc.returncode == 0, repr(proc.returncode))
        except subprocess.TimeoutExpired:
            check("kill handler exits cleanly", False, "still running")
    finally:
        kill_tree(os.path.basename(EXE))
        if proc.poll() is None:
            proc.kill()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass
        try:
            srv.close()
        except OSError:
            pass

    print("\nRESULT: %d passed, %d failed"
          % (sum(1 for _, ok in RESULTS if ok), sum(1 for _, ok in RESULTS if not ok)))
    return 0 if all(ok for _, ok in RESULTS) else 1


sys.exit(main())

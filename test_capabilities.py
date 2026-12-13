"""Tests for TLS, pivoting and persistence.

These drive real processes and real sockets: a genuine client connects to a
genuine server, a SOCKS5 client tunnels through the C2 channel to a real HTTP
server, and persistence is exercised against a throwaway registry key.

    python test_capabilities.py
"""

import http.server
import importlib.util
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

REPO = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, REPO)

import ratagram_common as bc
import ratagram_persist as persist
import ratagram_pivot as pivot
import ratagram_tls

PASS, FAIL = [], []


def check(name, ok, detail=""):
    (PASS if ok else FAIL).append(name)
    print("%s %s" % ("PASS" if ok else "FAIL", name))
    if not ok and detail:
        print("        %s" % str(detail)[:400])
    return ok


def free_port():
    sock = socket.socket()
    try:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


def recv_exact(sock, count):
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise OSError("short read")
        data += chunk
    return data


# --------------------------------------------------------------------------- #
# A tiny origin server the pivot can reach
# --------------------------------------------------------------------------- #
class OriginHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"pivot-ok:" + self.path.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def start_origin():
    server = http.server.HTTPServer(("127.0.0.1", 0), OriginHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def http_get(host, port, path="/", timeout=15):
    """Plain HTTP GET over an already-connected socket."""
    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        sock.sendall(("GET %s HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n"
                      % path).encode())
        chunks = []
        while True:
            data = sock.recv(65536)
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)
    finally:
        sock.close()


def socks5_get(proxy_host, proxy_port, dest_host, dest_port, path="/", timeout=20):
    """SOCKS5 CONNECT (domain address type), then an HTTP GET over it."""
    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    try:
        sock.sendall(b"\x05\x01\x00")
        greeting = recv_exact(sock, 2)
        if greeting != b"\x05\x00":
            raise OSError("bad greeting: %r" % (greeting,))

        encoded = dest_host.encode()
        sock.sendall(b"\x05\x01\x00\x03" + bytes([len(encoded)]) + encoded
                     + struct.pack("!H", dest_port))
        head = recv_exact(sock, 4)
        if head[0] != 5 or head[1] != 0:
            raise OSError("CONNECT rejected: %r" % (head,))
        atyp = head[3]
        if atyp == 1:
            recv_exact(sock, 4)
        elif atyp == 3:
            recv_exact(sock, recv_exact(sock, 1)[0])
        elif atyp == 4:
            recv_exact(sock, 16)
        recv_exact(sock, 2)

        sock.sendall(("GET %s HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n"
                      % path).encode())
        chunks = []
        while True:
            data = sock.recv(65536)
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)
    finally:
        sock.close()


# --------------------------------------------------------------------------- #
# Section 1: certificate handling and pinning
# --------------------------------------------------------------------------- #
def test_tls_primitives(cert_dir):
    print("\n[1] TLS primitives")
    cert = os.path.join(cert_dir, "ratagram-cert.pem")
    key = os.path.join(cert_dir, "ratagram-key.pem")

    fingerprint = ratagram_tls.ensure_cert(cert, key)
    check("ensure_cert creates cert and key",
          os.path.exists(cert) and os.path.exists(key))
    check("fingerprint is sha256 hex", len(fingerprint) == 64
          and all(ch in "0123456789abcdef" for ch in fingerprint), fingerprint)
    check("file fingerprint matches returned pin",
          ratagram_tls.fingerprint_cert_file(cert) == fingerprint)

    again = ratagram_tls.ensure_cert(cert, key)
    check("ensure_cert is idempotent", again == fingerprint)

    # A real handshake against a throwaway listener, to test the pin check.
    context = ratagram_tls.server_context(cert, key)
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    port = listener.getsockname()[1]
    holder = {}

    def accept_one():
        try:
            conn, _ = listener.accept()
            tls = context.wrap_socket(conn, server_side=True)
            holder["sock"] = tls
        except OSError as exc:
            holder["error"] = exc

    threading.Thread(target=accept_one, daemon=True).start()

    # Correct pin: the client must get a usable TLS socket.
    os.environ["RATAGRAM_TLS"] = "1"
    os.environ["RATAGRAM_TLS_PIN"] = fingerprint
    os.environ.pop("RATAGRAM_TLS_CA", None)
    os.environ.pop("RATAGRAM_TLS_INSECURE", None)
    try:
        client = ratagram_tls.connect("127.0.0.1", port, timeout=10)
        check("connect succeeds with the correct pin", True)
        client.close()
    except Exception as exc:  # noqa: BLE001
        check("connect succeeds with the correct pin", False, exc)

    # Wrong pin: must be rejected, not silently accepted.
    threading.Thread(target=accept_one, daemon=True).start()
    os.environ["RATAGRAM_TLS_PIN"] = "0" * 64
    try:
        client = ratagram_tls.connect("127.0.0.1", port, timeout=10)
        client.close()
        check("connect rejects a wrong pin", False, "connection was accepted")
    except ratagram_tls.TLSError:
        check("connect rejects a wrong pin", True)
    except Exception as exc:  # noqa: BLE001
        check("connect rejects a wrong pin", False, "wrong exception: %r" % exc)

    # Fail closed when TLS is on but nothing anchors trust.
    threading.Thread(target=accept_one, daemon=True).start()
    os.environ.pop("RATAGRAM_TLS_PIN", None)
    try:
        client = ratagram_tls.connect("127.0.0.1", port, timeout=10)
        client.close()
        check("connect fails closed without a pin or CA", False, "was accepted")
    except ratagram_tls.TLSError:
        check("connect fails closed without a pin or CA", True)
    except Exception as exc:  # noqa: BLE001
        check("connect fails closed without a pin or CA", False, "wrong exception: %r" % exc)

    os.environ["RATAGRAM_TLS_PIN"] = fingerprint
    listener.close()
    return fingerprint


# --------------------------------------------------------------------------- #
# Section 2: single instance
# --------------------------------------------------------------------------- #
def test_single_instance():
    print("\n[2] single instance lock")
    first = persist.SingleInstance("RatagramTest")
    second = persist.SingleInstance("RatagramTest")
    got_first = first.acquire()
    got_second = second.acquire()
    check("first acquire succeeds", got_first)
    check("second acquire is refused", not got_second)
    first.release()
    third = persist.SingleInstance("RatagramTest")
    check("acquire succeeds again after release", third.acquire())
    third.release()


# --------------------------------------------------------------------------- #
# Section 3: persistence, against an isolated key
# --------------------------------------------------------------------------- #
def test_persistence():
    print("\n[3] persistence (isolated key, nothing touches real autostart)")
    if persist.PLATFORM != "Windows":
        print("SKIP not Windows")
        return

    name = "RatagramSelfTest"
    key_path = r"Software\RatagramTest\Run"

    ok, message = persist.install("run_key", name, key_path=key_path)
    check("install run_key into isolated key", ok, message)
    check("status reports it installed",
          persist.status(name, key_path=key_path)["run_key"] is True)

    # launch_argv deliberately swaps python.exe for pythonw.exe on Windows so a
    # logon does not flash a console, so compare the interpreter *directory*
    # instead of the exact executable.
    value = persist._run_key_get(name, key_path)
    exe_dir = os.path.dirname(os.path.abspath(sys.executable)).lower()
    script = os.path.basename(os.path.abspath(sys.argv[0])).lower()
    check("stored value relaunches this script with this interpreter",
          value is not None and exe_dir in value.lower() and script in value.lower(),
          value)

    results = persist.uninstall(name, key_path=key_path)
    run_key_result = [r for r in results if r[0] == "run_key"]
    check("uninstall removes it", run_key_result and run_key_result[0][1])
    check("status reports it gone",
          persist.status(name, key_path=key_path)["run_key"] is False)

    # Remove the scratch subtree so the hive is left as it was found.
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\RatagramTest",
                            0, winreg.KEY_ALL_ACCESS) as key:
            while True:
                try:
                    child = winreg.EnumKey(key, 0)
                except OSError:
                    break
                winreg.DeleteKey(key, child)
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, r"Software\RatagramTest")
        check("scratch key removed", True)
    except OSError as exc:
        check("scratch key removed", False, exc)

    check("launch command quotes the interpreter",
          persist.launch_command().startswith('"'), persist.launch_command())


# --------------------------------------------------------------------------- #
# Section 4: full C2 over TLS, then pivot through it
# --------------------------------------------------------------------------- #
def test_c2_and_pivot(cert_dir, fingerprint):
    print("\n[4] C2 over TLS + SOCKS5 pivot")
    port = free_port()
    token = "test-token-9f2c"

    os.environ["RATAGRAM_PORT"] = str(port)
    os.environ["RATAGRAM_TOKEN"] = token
    os.environ["RATAGRAM_TLS"] = "1"
    os.environ["RATAGRAM_TLS_CERT"] = os.path.join(cert_dir, "ratagram-cert.pem")
    os.environ["RATAGRAM_TLS_KEY"] = os.path.join(cert_dir, "ratagram-key.pem")
    os.environ["RATAGRAM_TLS_PIN"] = fingerprint

    spec = importlib.util.spec_from_file_location(
        "ratagram_server_mod", os.path.join(REPO, "ratagram-server.py"))
    srv = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(srv)

    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", port))
    listener.listen(16)
    listener.settimeout(1.0)

    tls_context = ratagram_tls.server_context()
    threading.Thread(target=srv.accept_loop, args=(listener, tls_context),
                     daemon=True).start()

    workdir = tempfile.mkdtemp(prefix="ratagram-client-")
    env = dict(os.environ)
    env.update({
        "RATAGRAM_HOST": "127.0.0.1",
        "RATAGRAM_PORT": str(port),
        "RATAGRAM_TOKEN": token,
        "RATAGRAM_TLS": "1",
        "RATAGRAM_TLS_PIN": fingerprint,
    })
    client = subprocess.Popen(
        [sys.executable, os.path.join(REPO, "ratagram-client.py")],
        cwd=workdir, env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )

    session = None
    deadline = time.time() + 25
    while time.time() < deadline and session is None:
        sessions = srv.snapshot()
        if sessions:
            session = sessions[0]
            break
        time.sleep(0.2)
    if not check("client connects over TLS", session is not None):
        client.kill()
        listener.close()
        return

    try:
        # A command over the TLS channel proves the handshake carried data.
        bc.send_msg(session.sock, {"cmd": "sh", "line": "echo tls-roundtrip"})
        reply = bc.recv_msg(session.sock)
        check("command round-trips over TLS",
              isinstance(reply, dict) and "tls-roundtrip" in (reply.get("text") or ""),
              reply)

        # --- pivot ------------------------------------------------------- #
        session.pivot_hub = pivot.PivotHub(session.client_id)
        bc.send_msg(session.sock, {"cmd": "pivot", "action": "start"})
        reply = bc.recv_msg(session.sock)
        check("client acknowledges pivot start",
              isinstance(reply, dict) and reply.get("type") == "ok", reply)

        check("pivot control channel attaches", session.pivot_hub.wait_control(20))

        origin = start_origin()
        origin_port = origin.server_address[1]

        socks_port = free_port()
        socks_server = pivot.Socks5Frontend(session.pivot_hub, port=socks_port)
        socks_server.start()

        try:
            body = socks5_get("127.0.0.1", socks_port, "127.0.0.1", origin_port,
                              "/through-socks")
            check("SOCKS5 CONNECT reaches the origin through the client",
                  b"pivot-ok:/through-socks" in body, body[:200])
        except Exception as exc:  # noqa: BLE001
            check("SOCKS5 CONNECT reaches the origin through the client", False, exc)

        # Two concurrent streams must not interfere.
        results = {}

        def one(index):
            try:
                results[index] = socks5_get("127.0.0.1", socks_port, "127.0.0.1",
                                            origin_port, "/concurrent-%d" % index)
            except Exception as exc:  # noqa: BLE001
                results[index] = exc

        threads = [threading.Thread(target=one, args=(i,)) for i in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        ok = all(isinstance(results.get(i), bytes)
                 and ("/concurrent-%d" % i).encode() in results[i] for i in range(4))
        check("four concurrent SOCKS streams stay separate", ok,
              {k: (v if isinstance(v, Exception) else v[:60]) for k, v in results.items()})

        # --- fixed port forward ------------------------------------------ #
        forward_port = free_port()
        forwarder = pivot.ForwardFrontend(session.pivot_hub, forward_port,
                                          "127.0.0.1", origin_port)
        forwarder.start()
        try:
            body = http_get("127.0.0.1", forward_port, "/via-forward")
            check("port forward reaches the origin",
                  b"pivot-ok:/via-forward" in body, body[:200])
        except Exception as exc:  # noqa: BLE001
            check("port forward reaches the origin", False, exc)

        # --- teardown ---------------------------------------------------- #
        socks_server.stop()
        forwarder.stop()
        bc.send_msg(session.sock, {"cmd": "pivot", "action": "stop"})
        reply = bc.recv_msg(session.sock)
        check("pivot stops cleanly",
              isinstance(reply, dict) and reply.get("type") == "ok", reply)

        socks_closed = False
        try:
            socket.create_connection(("127.0.0.1", socks_port), timeout=3).close()
        except OSError:
            socks_closed = True
        check("SOCKS listener is gone after stop", socks_closed)
        origin.shutdown()

    finally:
        client.kill()
        try:
            client.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass
        srv.stop_event.set()
        for leftover in srv.snapshot():
            srv.unregister(leftover)
        listener.close()


# --------------------------------------------------------------------------- #
def main():
    print("Ratagram capability tests")
    print("python:", sys.version.split()[0], "platform:", persist.PLATFORM)

    cert_dir = tempfile.mkdtemp(prefix="ratagram-tls-")
    try:
        fingerprint = test_tls_primitives(cert_dir)
        test_single_instance()
        test_persistence()
        test_c2_and_pivot(cert_dir, fingerprint)
    finally:
        for leftover in ("ratagram-cert.pem", "ratagram-key.pem"):
            path = os.path.join(cert_dir, leftover)
            if os.path.exists(path):
                try:
                    os.remove(path)
                except OSError:
                    pass

    total = len(PASS) + len(FAIL)
    print("\n%d/%d passed" % (len(PASS), total))
    if FAIL:
        print("failed:")
        for name in FAIL:
            print("  - %s" % name)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

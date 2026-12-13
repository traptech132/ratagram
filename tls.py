"""TLS transport for Ratagram.

The client pins the server certificate by SHA-256 fingerprint, and refuses to
connect if it cannot verify the server. That restriction is the whole point:
TLS with ``verify_mode=CERT_NONE`` and no pin stops passive sniffing and
nothing else, because any attacker on the path can present their own
certificate and read the same traffic.

The generated certificate marks itself as a CA, so the same ``ratagram-cert.pem``
works both as the pin target and as ``RATAGRAM_TLS_CA`` for full chain validation.

Environment
-----------
==================  =========================================================
RATAGRAM_TLS           ``1``/``true``/``yes``/``on`` enables TLS
RATAGRAM_TLS_CERT      server certificate path (default ``ratagram-cert.pem``)
RATAGRAM_TLS_KEY       server private key path (default ``ratagram-key.pem``)
RATAGRAM_TLS_PIN       client-side SHA-256 fingerprint of the server cert
RATAGRAM_TLS_CA        client-side certificate/CA file for chain validation
RATAGRAM_TLS_INSECURE  ``1`` to accept an unverified server (unsafe, lab only)
==================  =========================================================
"""

from __future__ import annotations

import hashlib
import hmac
import os
import socket
import ssl
import sys

ENABLE_ENV = "RATAGRAM_TLS"
CERT_ENV = "RATAGRAM_TLS_CERT"
KEY_ENV = "RATAGRAM_TLS_KEY"
PIN_ENV = "RATAGRAM_TLS_PIN"
CA_ENV = "RATAGRAM_TLS_CA"
INSECURE_ENV = "RATAGRAM_TLS_INSECURE"

DEFAULT_CERT = "ratagram-cert.pem"
DEFAULT_KEY = "ratagram-key.pem"

_TRUTHY = ("1", "true", "yes", "on")
_warned_insecure = False


class TLSError(Exception):
    """Base class for TLS setup and verification failures."""


class TLSConfigError(TLSError):
    """TLS is enabled but the local configuration is unusable."""


class TLSVerifyError(TLSError):
    """The peer presented a certificate we do not trust."""


# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #
def enabled() -> bool:
    return os.environ.get(ENABLE_ENV, "").strip().lower() in _TRUTHY


def cert_path() -> str:
    return os.environ.get(CERT_ENV) or DEFAULT_CERT


def key_path() -> str:
    return os.environ.get(KEY_ENV) or DEFAULT_KEY


def normalize_pin(pin: str) -> str:
    """Reduce a fingerprint to lowercase hex, tolerating colons and spaces."""
    return "".join(ch for ch in str(pin or "").lower() if ch in "0123456789abcdef")


def fingerprint(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


def fingerprint_cert_file(path: str) -> str:
    """SHA-256 fingerprint of a PEM certificate file."""
    with open(path, "rb") as handle:
        pem = handle.read().decode("ascii")
    return fingerprint(ssl.PEM_cert_to_DER_cert(pem))


def format_pin(pin: str) -> str:
    """Group a fingerprint into colon-separated bytes for easy comparison."""
    clean = normalize_pin(pin)
    return ":".join(clean[i:i + 2] for i in range(0, len(clean), 2))


# --------------------------------------------------------------------------- #
# Certificate generation
# --------------------------------------------------------------------------- #
def ensure_cert(cert: str = None, key: str = None, days: int = 825,
                common_name: str = "ratagram") -> str:
    """Create a self-signed certificate if one is missing. Returns fingerprint.

    Requires ``cryptography`` only when a certificate actually has to be made,
    so a deployment that ships its own cert needs no extra dependency.
    """
    cert = cert or cert_path()
    key = key or key_path()
    if os.path.exists(cert) and os.path.exists(key):
        return fingerprint_cert_file(cert)

    try:
        from datetime import datetime, timedelta, timezone

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
    except ImportError as exc:  # pragma: no cover - depends on the host
        raise TLSConfigError(
            "no certificate at %s and the 'cryptography' module is missing; "
            "install it (pip install cryptography) or supply %s/%s" % (cert, cert, key)
        ) from exc

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=days))
        # Self-signed and self-issued: acting as its own CA lets the same file
        # be used for pinning and for RATAGRAM_TLS_CA chain validation.
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(common_name)]), critical=False
        )
        .sign(private_key, hashes.SHA256())
    )

    key_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    cert_bytes = certificate.public_bytes(serialization.Encoding.PEM)

    with open(key, "wb") as handle:
        handle.write(key_bytes)
    if os.name != "nt":
        os.chmod(key, 0o600)  # the private key must not be world readable
    with open(cert, "wb") as handle:
        handle.write(cert_bytes)

    return fingerprint_cert_file(cert)


# --------------------------------------------------------------------------- #
# Contexts
# --------------------------------------------------------------------------- #
def server_context(cert: str = None, key: str = None) -> ssl.SSLContext:
    cert = cert or cert_path()
    key = key or key_path()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    return context


def client_context(ca: str = None) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    # Hostname checking is meaningless for a pinned self-signed cert, and it
    # would reject every connection; identity comes from the fingerprint.
    context.check_hostname = False
    if ca:
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(ca)
    else:
        context.verify_mode = ssl.CERT_NONE
    return context


def verify_pin(sock: ssl.SSLSocket, pin: str) -> str:
    """Compare the peer certificate against ``pin``. Closes the socket on failure."""
    try:
        der = sock.getpeercert(binary_form=True)
    except (OSError, ValueError):
        der = None
    if not der:
        _close(sock)
        raise TLSVerifyError("server presented no certificate")
    actual = fingerprint(der)
    if not hmac.compare_digest(actual, normalize_pin(pin)):
        _close(sock)
        raise TLSVerifyError(
            "certificate fingerprint mismatch: expected %s, got %s"
            % (format_pin(pin), format_pin(actual))
        )
    return actual


def _close(sock) -> None:
    try:
        sock.close()
    except OSError:
        pass


# --------------------------------------------------------------------------- #
# Connection helper
# --------------------------------------------------------------------------- #
def connect(host: str, port: int, timeout: float = 15.0):
    """Open a TCP connection, upgrading to TLS when it is enabled.

    Returns a blocking socket ready for framing, or raises ``TLSError``.
    """
    global _warned_insecure

    raw = socket.create_connection((host, int(port)), timeout=timeout)
    if not enabled():
        raw.settimeout(None)
        return raw

    pin = os.environ.get(PIN_ENV, "").strip()
    ca = os.environ.get(CA_ENV, "").strip()
    insecure = os.environ.get(INSECURE_ENV, "").strip().lower() in _TRUTHY

    if not pin and not ca and not insecure:
        _close(raw)
        raise TLSConfigError(
            "TLS is enabled but the server cannot be verified: set %s to the "
            "server fingerprint or %s to its certificate" % (PIN_ENV, CA_ENV)
        )

    try:
        sock = client_context(ca).wrap_socket(raw, server_hostname=None)
    except (ssl.SSLError, OSError) as exc:
        _close(raw)
        raise TLSError("TLS handshake failed: %s" % exc) from exc

    if pin:
        verify_pin(sock, pin)
    elif insecure and not _warned_insecure:
        _warned_insecure = True
        print(
            "[!] %s is set: the server certificate is NOT verified. "
            "Lab use only." % INSECURE_ENV,
            file=sys.stderr,
        )

    sock.settimeout(None)
    return sock

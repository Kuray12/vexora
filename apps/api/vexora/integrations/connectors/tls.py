"""TLS for connectors. Verification is never disabled.

Supported trust models (per connector):

* ``ca_pem``: trust a private CA (e.g. Wazuh's self-signed root CA). The chain
  must verify to it.
* ``server_name``: the name/IP that must appear in the certificate when it
  differs from the address used to connect (e.g. a certificate issued for
  127.0.0.1 reached via 172.32.20.12). Hostname verification still happens,
  against this value.
* ``pinned_sha256``: the leaf certificate's SHA-256 must match, so a different
  certificate signed by the same CA is still rejected.

Pin-only mode (no CA configured): the certificate is pinned on first use
("trust on first use", like SSH known_hosts). Chain/hostname validation is
replaced by the exact-certificate pin, which is checked immediately after the
TLS handshake and BEFORE any HTTP bytes (including credentials) are sent.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import socket
import ssl
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import httpcore
import httpx
from cryptography import x509


class TLSPinMismatch(Exception):
    pass


def normalize_fingerprint(fp: str | None) -> str | None:
    if not fp:
        return None
    clean = fp.replace(":", "").replace(" ", "").strip().lower()
    if len(clean) != 64 or any(c not in "0123456789abcdef" for c in clean):
        raise ValueError("pinned_sha256 must be a SHA-256 fingerprint (64 hex characters)")
    return clean


def validate_ca_pem(pem: str) -> None:
    try:
        certs = x509.load_pem_x509_certificates(pem.encode())
    except ValueError as exc:
        raise ValueError("ca_pem is not a valid PEM certificate") from exc
    if not certs:
        raise ValueError("ca_pem contains no certificate")
    if "PRIVATE KEY" in pem:
        raise ValueError("ca_pem must not contain a private key")


def build_context(ca_pem: str | None, *, pin_only: bool = False) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if pin_only:
        # Authenticity comes from the pinned certificate (checked by PinningBackend).
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    if ca_pem:
        ctx.load_verify_locations(cadata=ca_pem)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


class _PinnedStream(httpcore.AsyncNetworkStream):
    def __init__(self, inner: httpcore.AsyncNetworkStream, pin: str) -> None:
        self._inner, self._pin = inner, pin

    async def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        return await self._inner.read(max_bytes, timeout)

    async def write(self, buffer: bytes, timeout: float | None = None) -> None:
        await self._inner.write(buffer, timeout)

    async def aclose(self) -> None:
        await self._inner.aclose()

    def get_extra_info(self, info: str) -> Any:
        return self._inner.get_extra_info(info)

    async def start_tls(
        self,
        ssl_context: ssl.SSLContext,
        server_hostname: str | None = None,
        timeout: float | None = None,
    ) -> httpcore.AsyncNetworkStream:
        tls_stream = await self._inner.start_tls(ssl_context, server_hostname, timeout)
        ssl_obj = tls_stream.get_extra_info("ssl_object")
        der = ssl_obj.getpeercert(binary_form=True) if ssl_obj is not None else None
        try:
            check_pin(der, self._pin)
        except TLSPinMismatch:
            await tls_stream.aclose()  # nothing has been sent yet
            raise
        return tls_stream


class PinningBackend(httpcore.AsyncNetworkBackend):
    """Network backend that enforces the certificate pin right after the handshake."""

    def __init__(self, pin: str) -> None:
        self._inner = httpcore.AnyIOBackend()
        self._pin = pin

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        stream = await self._inner.connect_tcp(host, port, timeout, local_address, socket_options)
        return _PinnedStream(stream, self._pin)

    async def connect_unix_socket(
        self, path: str, timeout: float | None = None, socket_options: Any = None
    ) -> httpcore.AsyncNetworkStream:
        raise TLSPinMismatch("unix sockets are not supported for pinned connections")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


class PinnedTransport(httpx.AsyncHTTPTransport):
    """httpx transport whose connection pool uses PinningBackend."""

    def __init__(self, ssl_context: ssl.SSLContext, pin: str) -> None:
        super().__init__(verify=ssl_context)
        # httpx exposes no public hook for the network backend; replace its pool.
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=ssl_context, network_backend=PinningBackend(pin), max_connections=5
        )


def check_pin(der: bytes | None, pinned: str | None) -> None:
    if not pinned:
        return
    actual = hashlib.sha256(der or b"").hexdigest()
    if actual != pinned:
        raise TLSPinMismatch(
            f"certificate fingerprint {actual} does not match the pinned fingerprint"
        )


@dataclass
class CertificateInfo:
    sha256: str
    subject: str
    issuer: str
    san_dns: list[str]
    san_ip: list[str]
    not_before: str
    not_after: str
    self_signed: bool

    def as_dict(self) -> dict[str, Any]:
        return self.__dict__


def describe(der: bytes) -> CertificateInfo:
    cert = x509.load_der_x509_certificate(der)
    dns: list[str] = []
    ips: list[str] = []
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns = list(san.get_values_for_type(x509.DNSName))
        ips = [str(i) for i in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        pass
    return CertificateInfo(
        sha256=hashlib.sha256(der).hexdigest(),
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        san_dns=dns,
        san_ip=ips,
        not_before=cert.not_valid_before_utc.isoformat(),
        not_after=cert.not_valid_after_utc.isoformat(),
        self_signed=cert.issuer == cert.subject,
    )


def _host_port(url: str) -> tuple[str, int]:
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise ValueError("URL must be https://host:port")
    return parts.hostname, parts.port or 443


class ProbeFailed(OSError):
    """The certificate could not be retrieved. The message is generic on purpose: socket error
    text (refused / timed out / reset) would turn the probe into an internal port scanner."""


async def probe_certificate(
    url: str, connect_timeout: float = 8.0, *, vet: Any = None
) -> CertificateInfo:
    """Fetch the server certificate WITHOUT trusting it and WITHOUT sending
    credentials, so an administrator can review and pin it.

    The destination goes through netguard (by default the connector policy: never a
    metadata / link-local address; ``vet`` can be stricter) and the socket connects to the
    vetted address.
    """
    from vexora.core.security import netguard

    host, port = _host_port(url)
    try:
        addrs = await (vet or netguard.vet_not_metadata)(host, port)
    except netguard.UnsafeDestination as exc:
        raise ProbeFailed("the destination is not allowed") from exc
    ip = str(addrs[0])

    def _probe() -> bytes:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # inspection only; nothing is sent
        with socket.create_connection((ip, port), timeout=connect_timeout) as raw:
            sni = None if _is_ip(host) else host
            with ctx.wrap_socket(raw, server_hostname=sni) as tls:
                der = tls.getpeercert(binary_form=True)
                if not der:
                    raise ssl.SSLError("server presented no certificate")
                return der

    try:
        der = await asyncio.to_thread(_probe)
    except OSError as exc:  # includes ssl.SSLError and socket timeouts
        raise ProbeFailed("connection failed, timed out or no TLS certificate") from exc
    return describe(der)


async def probe_untrusted_certificate(url: str) -> CertificateInfo:
    """The stand-alone probe endpoint (POST /integrations/tls-probe): additionally refuses
    loopback and unspecified addresses, so it cannot inspect the API host's own ports."""
    from vexora.core.security import netguard

    return await probe_certificate(url, vet=netguard.vet_probe)


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False

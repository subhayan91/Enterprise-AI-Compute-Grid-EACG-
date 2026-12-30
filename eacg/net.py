"""Private-network rules and the HTTPS client used by agents and the CLI."""

import hashlib
import http.client
import ipaddress
import json
import socket
import ssl
import threading
from urllib.parse import urlparse

PRIVATE = [ipaddress.ip_network(n) for n in
           ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8")]


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


class OffVpn(OSError):
    pass


def parse_networks(values) -> list:
    """Accept only private address ranges, so the grid cannot be opened to the internet."""
    nets = [ipaddress.ip_network(v) for v in values]
    for net in nets:
        if net.version != 4 or not any(net.subnet_of(p) for p in PRIVATE):
            raise ValueError(f"{net} is not a private IPv4 network")
    if not nets:
        raise ValueError("at least one private network is required")
    return nets


def allowed(ip: str, networks) -> bool:
    addr = ipaddress.ip_address(ip)
    return addr.is_loopback or any(addr in n for n in networks)


def source_ip(target: str):
    """The local address the OS would use to reach target. Sends no packets."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect((target, 9))
            return s.getsockname()[0]
        except OSError:
            return None


class Client:
    """Keeps one connection per thread, so TLS is set up once rather than per call.

    Proxy settings are ignored and redirects are never followed: traffic goes
    straight to the server over the private network or not at all.
    """

    def __init__(self, url: str, token: str = "", pin: str = "", networks=()):
        parsed = urlparse(url)
        if parsed.scheme != "https":
            raise ValueError("server URL must use https")
        self.host, self.port = parsed.hostname, parsed.port or 443
        self.token, self.pin = token, pin
        self.networks = parse_networks(networks)
        self._local = threading.local()

    def on_vpn(self) -> bool:
        try:
            ip = socket.gethostbyname(self.host)
        except OSError:
            return False
        source = source_ip(ip)
        return bool(source) and allowed(ip, self.networks) and allowed(source, self.networks)

    def _connect(self, timeout):
        raw = socket.create_connection((self.host, self.port), timeout=min(timeout, 10))
        try:
            for ip in (raw.getpeername()[0], raw.getsockname()[0]):
                if not allowed(ip, self.networks):
                    raise OffVpn("not connected through the company VPN")
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            ctx = ssl.create_default_context()
            if self.pin:  # exact certificate match replaces CA and name checks
                ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            tls = ctx.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise
        if self.pin and hashlib.sha256(tls.getpeercert(True)).hexdigest() != self.pin:
            tls.close()
            raise ssl.SSLError("server certificate does not match the pinned fingerprint")
        conn = http.client.HTTPSConnection(self.host, self.port)
        conn.sock = tls
        return conn

    def close(self):
        conn = getattr(self._local, "conn", None)
        if conn:
            conn.close()
        self._local.conn = None

    def raw(self, method, path, body=None, timeout=40.0, headers=None):
        data = None if body is None else json.dumps(body).encode()
        headers = {"Authorization": f"Bearer {self.token}",
                   "Content-Type": "application/json", **(headers or {})}
        while True:
            conn = getattr(self._local, "conn", None)
            reused = conn is not None
            if not reused:
                conn = self._local.conn = self._connect(timeout)
            try:
                conn.sock.settimeout(timeout)
                conn.request(method, path, data, headers)
                resp = conn.getresponse()
                payload = resp.read()
            except (OSError, http.client.HTTPException) as e:
                self.close()
                # an idle connection the server already closed: safe to retry once
                if reused and isinstance(e, (ConnectionError, http.client.BadStatusLine, ssl.SSLEOFError)):
                    continue
                raise e if isinstance(e, OSError) else OSError(type(e).__name__)
            if resp.will_close:
                self.close()
            if resp.status >= 400:
                try:
                    message = json.loads(payload)["error"]
                except (ValueError, KeyError, TypeError):
                    message = "request failed"
                raise ApiError(resp.status, message)
            return payload

    def call(self, method, path, body=None, timeout=40.0, headers=None):
        return json.loads(self.raw(method, path, body, timeout, headers))

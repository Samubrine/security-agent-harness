"""Authenticated sender for ``POST /api/v1/alerts/ingest`` (auth-and-ai-governance.md section 9.2).

Wire format, per request:

* ``Authorization: Bearer <per-server token>``
* ``X-AEGIS-Timestamp: <unix seconds>``
* ``X-AEGIS-Signature: v1=<hex HMAC-SHA256(secret, "<timestamp>.<raw body>")>``

The body is serialised **once** and the exact bytes that were signed are the bytes sent, so the
receiver can verify over the raw body before parsing (ING-03).

The HMAC key is the per-server *signing secret*, configured separately from the bearer token: the
server keeps only a SHA-256 hash of the token (ING-01) and so cannot use the token itself as a
key. Neither value is ever logged or put on argv; both come from environment variables.

The alerts table is the outbox. ``202`` (new) and ``200`` (duplicate ``alert_id``, ING-05) both
mark an alert as delivered; ``401/403/413/422`` are permanent refusals recorded with their
status; ``429``, ``5xx`` and transport errors are retried with capped exponential backoff.

Every attempt, retries included, takes a fresh timestamp and signature: a backed-off retry that
reused its first headers would fall outside the receiver's 300 s window and come back ``401``.

Each token is bound to one server, and an alert for any other ``target.host_alias`` is refused
with a permanent ``403`` (ING-02). ``IngestRouter`` therefore picks the client by the alert's
alias. An alert for an alias it holds no credentials for is never sent with the wrong token: it
stays in the outbox until that server's credentials are configured.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Callable, Mapping
from urllib.parse import urlsplit

import httpx

from harness.siem.store import PERMANENT_STATUSES, EventStore

if TYPE_CHECKING:
    from harness.siem.config import IngestConfig

SIGNATURE_VERSION = "v1"
BACKOFF_BASE_S = 2.0
BACKOFF_MAX_S = 300.0


def canonical_body(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode()


def sign(body: bytes, *, secret: str | bytes, timestamp: int) -> str:
    key = secret.encode() if isinstance(secret, str) else secret
    message = str(int(timestamp)).encode() + b"." + body
    return f"{SIGNATURE_VERSION}=" + hmac.new(key, message, hashlib.sha256).hexdigest()


def verify(body: bytes, *, secret: str | bytes, timestamp: int, signature: str,
           now: int | None = None, tolerance_s: int = 300) -> bool:
    """Reference verifier (mirrors ING-03/ING-04) used by tests and the Laravel port."""
    current = int(now if now is not None else time.time())
    if abs(current - int(timestamp)) > tolerance_s:
        return False
    return hmac.compare_digest(sign(body, secret=secret, timestamp=timestamp), signature)


def check_endpoint(url: str, *, allow_http_loopback: bool = True) -> None:
    """HTTPS only (ING-06), except plain HTTP to a loopback/lab address in dev mode."""
    parts = urlsplit(url)
    if parts.scheme == "https" and parts.hostname:
        return
    if parts.scheme == "http" and parts.hostname and allow_http_loopback and _is_local(parts.hostname):
        return
    raise ValueError(f"refusing ingest endpoint {url!r}: HTTPS is required for non-local hosts")


_LAB_NETWORKS = tuple(ipaddress.ip_network(n) for n in
                      ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"))


def _is_local(host: str) -> bool:
    if host in {"localhost", "host.docker.internal"}:
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if getattr(ip, "ipv4_mapped", None) is not None:
        ip = ip.ipv4_mapped  # type: ignore[assignment]
    if ip.is_loopback:
        return True
    # Plain HTTP is for lab networks only: RFC 1918 (and IPv6 unique-local) ranges. ``is_private``
    # is wider than that -- it includes link-local 169.254.0.0/16 (cloud metadata endpoints),
    # 0.0.0.0/8, CGNAT-adjacent and documentation ranges -- none of which is a lab.
    if ip.is_link_local or ip.is_unspecified or ip.is_multicast:
        return False
    return any(ip in net for net in _LAB_NETWORKS)


@dataclass(frozen=True, slots=True)
class SendResult:
    alert_id: str
    status: int | None
    delivered: bool
    permanent: bool
    error: str | None = None


class IngestClient:
    """Signs and posts one payload. Never disables TLS verification (SVC-03)."""

    def __init__(
        self,
        url: str,
        *,
        token: str,
        secret: str,
        timeout_s: float = 10.0,
        allow_http_loopback: bool = True,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not token or not secret:
            raise ValueError("ingest token and signing secret are both required")
        check_endpoint(url, allow_http_loopback=allow_http_loopback)
        self.url = url
        self._token = token
        self._secret = secret
        self._clock = clock
        self._http = httpx.Client(timeout=timeout_s, transport=transport, verify=True,
                                  follow_redirects=False)

    def close(self) -> None:
        self._http.close()

    def send(self, payload: dict[str, Any]) -> SendResult:
        alert_id = str(payload.get("alert_id", ""))
        body = canonical_body(payload)
        ts = int(self._clock())  # per attempt, never cached: see the module docstring
        headers = {
            "Authorization": f"Bearer {self._token}",
            "X-AEGIS-Timestamp": str(ts),
            "X-AEGIS-Signature": sign(body, secret=self._secret, timestamp=ts),
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "aegis-siem/1.0",
        }
        try:
            response = self._http.post(self.url, content=body, headers=headers)
        except httpx.HTTPError as exc:
            return SendResult(alert_id, None, False, False, f"{type(exc).__name__}: {exc}"[:300])
        status = response.status_code
        if status in (200, 202):
            return SendResult(alert_id, status, True, False)
        error = f"HTTP {status}: {response.text[:300]}"
        return SendResult(alert_id, status, False, status in PERMANENT_STATUSES, error)


class IngestRouter:
    """One ``IngestClient`` per server alias (ING-02), plus an optional fallback for the rest.

    ``default`` is the single-server client: a collector that watches one host needs nothing
    else. With ``servers`` and no ``default``, only the listed aliases are sent.
    """

    def __init__(self, default: IngestClient | None = None,
                 servers: Mapping[str, IngestClient] | None = None) -> None:
        self.default = default
        self.servers = dict(servers or {})

    @classmethod
    def from_config(cls, settings: IngestConfig, *, url: str | None = None,
                    factory: Callable[..., IngestClient] = IngestClient) -> IngestRouter:
        """Build every client the config names. Raises if a listed server's variables are unset."""
        def make(token: str, secret: str) -> IngestClient:
            return factory(url or settings.url, token=token, secret=secret,
                           timeout_s=settings.timeout_s,
                           allow_http_loopback=settings.allow_http_loopback)

        router = cls()
        try:
            for alias in settings.servers:
                router.servers[alias] = make(*settings.server_credentials(alias))
            default = settings.default_credentials()
            if default is not None:
                router.default = make(*default)
        except Exception:
            router.close()
            raise
        return router

    def client_for(self, alias: str) -> IngestClient | None:
        return self.servers.get(alias, self.default)

    def hosts(self) -> frozenset[str] | None:
        """The aliases this router can send for; None means every alias (there is a default)."""
        return None if self.default is not None else frozenset(self.servers)

    def close(self) -> None:
        for client in {id(c): c for c in [self.default, *self.servers.values()] if c}.values():
            client.close()


class IngestSender:
    """Drains the alert outbox, sending each alert with its own server's credentials."""

    def __init__(self, store: EventStore, client: IngestClient | IngestRouter,
                 clock: Callable[[], float] = time.time) -> None:
        self.store = store
        self.router = client if isinstance(client, IngestRouter) else IngestRouter(client)
        self._clock = clock

    def close(self) -> None:
        self.router.close()

    def held(self) -> dict[str, int]:
        """Unsent alerts per alias that no configured credential can send."""
        return {host: n for host, n in self.store.unsent_by_host().items()
                if self.router.client_for(host) is None}

    def flush(self, *, limit: int = 50) -> list[SendResult]:
        results: list[SendResult] = []
        hosts = self.router.hosts()
        for alert in self.store.pending_alerts(limit=limit, now=self._clock(), hosts=hosts):
            alias = str((alert.payload.get("target") or {}).get("host_alias") or alert.host)
            client = self.router.client_for(alias)
            if client is None:
                continue  # no credentials for this server: wait, never send with another's
            result = client.send(alert.payload)
            retry_at = None
            if not result.delivered and not result.permanent:
                delay = min(BACKOFF_MAX_S, BACKOFF_BASE_S * (2 ** min(alert.send_attempts, 8)))
                retry_at = self._clock() + delay
            self.store.record_send(alert.alert_id, status=result.status, error=result.error,
                                   sent=result.delivered, retry_at=retry_at)
            results.append(result)
            if result.status == 429:
                break  # rate limited (ING-06): stop this round, the rest keep their place
        return results

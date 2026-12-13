"""Stage 3: decode one line into one ECS-subset event (design 10, section 3.3).

The whole-artifact parsers in ``harness.parsers`` stay as they are for Layer 2. Their line
grammars are reused here so a line means the same thing in the stream as it does in a file, but
whole-file rollups (burst thresholds) are *not*: a stream has no "whole file", so those become
window rules in :mod:`harness.siem.rules`.

Every decoded event keeps the exact raw line and its SHA-256, and is labelled T2 with its
attacker-authored fields listed as T3 (``SiemEvent.to_doc``). Nothing here touches the network.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from datetime import UTC, datetime
from typing import Any

from harness.parsers import auth_log as _auth
from harness.parsers import nginx_access as _web
from harness.siem.events import RAW_LIMIT, RawRecord, SiemEvent, derive_event_id, raw_hash
from harness.util import clamp_text, detect_injection, strip_control_chars

_IP = r"(?P<ip>[0-9A-Fa-f:.]+)"
_INVALID_USER = re.compile(r"^Invalid user (?P<user>.*?) from " + _IP + r"(?: port (?P<port>\d+))?")
_FAILED_PORT = re.compile(r" port (?P<port>\d+)")
_SUDO = re.compile(
    r"^\s*(?P<user>\S+)\s*:\s*(?:(?P<failed>\d+ incorrect password attempts?|"
    r"user NOT in sudoers)\s*;\s*)?.*?COMMAND=(?P<cmd>.*)$"
)
_USERADD = re.compile(r"new user: name=(?P<user>[^,\s]+)")
_GROUP_ADD = re.compile(
    r"(?:add '(?P<user1>[^']+)' to (?:shadow )?group '(?P<group1>[^']+)'|"
    r"user (?P<user2>\S+) added by \S+ to group (?P<group2>\S+))"
)
_XSS = re.compile(
    r"(<\s*script|javascript:|on(?:error|load|mouseover|focus)\s*=|<\s*img[^>]+src|"
    r"<\s*svg|<\s*iframe|alert\s*\(|document\.cookie)",
    re.IGNORECASE,
)
_DOCKER_TS = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2}))\s(?P<rest>.*)$"
)
_ISO_FRACTION = re.compile(r"\.(\d+)")


def decode(record: RawRecord) -> SiemEvent:
    """Decode one raw record. Never raises: an unrecognised line becomes a ``log_line`` event."""
    if record.preset is not None:
        return _from_preset(record)

    line = record.line.rstrip("\r\n")
    docker_ts: datetime | None = None
    stream: str | None = None
    fmt = "auto" if record.fmt == "docker" else record.fmt
    # Container sources arrive wrapped (json-file) or prefixed (``docker logs --timestamps``)
    # whatever their inner format, so the wrapper is always peeled first.
    line, docker_ts, stream = unwrap_docker(line)

    event = None
    if fmt in {"auth", "auto"}:
        event = _decode_auth(line, record, docker_ts)
    if event is None and fmt in {"access", "auto"}:
        event = _decode_access(line, record)
    if event is None:
        event = _base(record, line, dataset="raw", category="other", action="log_line")
        event.message = clamp_text(strip_control_chars(line), 2048)
    if docker_ts is not None:
        event.fields.setdefault("container.log.timestamp", docker_ts.isoformat())
        if event.dataset == "raw":
            event.timestamp = docker_ts
    if stream:
        event.fields["container.log.stream"] = stream
    _tag_injection(event)
    return event


def unwrap_docker(line: str) -> tuple[str, datetime | None, str | None]:
    """Strip the Docker json-file wrapper or the ``docker logs --timestamps`` prefix."""
    stripped = line.strip()
    if stripped.startswith("{") and '"log"' in stripped:
        try:
            doc = json.loads(stripped)
        except ValueError:
            doc = None
        if isinstance(doc, dict) and isinstance(doc.get("log"), str):
            ts = parse_rfc3339(doc["time"]) if isinstance(doc.get("time"), str) else None
            stream = doc.get("stream") if isinstance(doc.get("stream"), str) else None
            return doc["log"].rstrip("\r\n"), ts, stream
    match = _DOCKER_TS.match(line)
    if match:
        return match.group("rest"), parse_rfc3339(match.group("ts")), None
    return line, None, None


def parse_rfc3339(value: str) -> datetime | None:
    """Parse Docker's RFC3339Nano (up to 9 fractional digits) at microsecond precision."""
    text = value.strip().replace("Z", "+00:00")
    text = _ISO_FRACTION.sub(lambda m: "." + m.group(1)[:6].ljust(6, "0"), text, count=1)
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def docker_ts_ns(value: str) -> int | None:
    """Docker timestamp as integer nanoseconds, so cursors compare exactly (no float rounding)."""
    match = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$",
                     value.strip())
    if not match:
        return None
    base = parse_rfc3339(match.group(1) + match.group(3))
    if base is None:
        return None
    nanos = int((match.group(2) or "0").ljust(9, "0"))
    return int(base.timestamp()) * 1_000_000_000 + nanos


# --------------------------------------------------------------------------- auth (sshd, sudo)
def _decode_auth(line: str, record: RawRecord,
                 docker_ts: datetime | None = None) -> SiemEvent | None:
    match = _auth._SYSDLOG.match(line.strip())
    if match:
        stamp = _auth._timestamp(match)
        if stamp is None:
            return None
        proc = match.group("proc")
        message = match.group("message")
    elif docker_ts is not None and _is_bare_sshd(line.strip()):
        # ``sshd -D -e`` in a container logs to stderr with no syslog header, so the only
        # clock is Docker's. Only sshd's own login lines qualify, so an access line in an
        # ``auto`` source still falls through to the access grammar.
        match, stamp, proc, message = None, docker_ts, "sshd", line.strip()
    else:
        return None
    event = _base(record, line, dataset="auth", category="authentication", action="log_line")
    event.timestamp = stamp
    event.message = clamp_text(strip_control_chars(message), 2048)
    event.fields["process.name"] = proc
    if match is not None:
        if match.group("pid"):
            event.fields["process.pid"] = int(match.group("pid"))
        event.fields["log.syslog.hostname"] = match.group("host")
        if not record.host:
            event.host = match.group("host")

    if (failed := _auth._FAILED.search(message)) is not None:
        event.action, event.outcome = "failed_password", "failure"
        _user_src(event, failed.group("user"), failed.group("ip"), _FAILED_PORT.search(message))
        if "invalid user" in message:
            event.tags.append("invalid_user")
        event.fields["destination.port"] = 22
    elif (accepted := _auth._ACCEPTED.search(message)) is not None:
        event.action, event.outcome = "accepted_login", "success"
        _user_src(event, accepted.group("user"), accepted.group("ip"), _FAILED_PORT.search(message))
        event.fields["auth.method"] = accepted.group("method")
        event.fields["destination.port"] = 22
    elif (invalid := _INVALID_USER.match(message)) is not None:
        event.action, event.outcome = "invalid_user", "failure"
        _user_src(event, invalid.group("user"), invalid.group("ip"), None)
        if invalid.group("port"):
            event.fields["source.port"] = int(invalid.group("port"))
    elif proc == "sudo" and (sudo := _SUDO.match(message)) is not None:
        event.category = "process"
        event.action = "sudo_denied" if sudo.group("failed") else "sudo_command"
        event.outcome = "failure" if sudo.group("failed") else "success"
        event.fields["user.name"] = clamp_text(strip_control_chars(sudo.group("user")), 128)
        event.fields["process.command_line"] = clamp_text(strip_control_chars(sudo.group("cmd")), 1024)
    elif (added := _USERADD.search(message)) is not None:
        event.category, event.action, event.outcome = "iam", "user_created", "success"
        event.fields["user.name"] = clamp_text(added.group("user"), 128)
    elif (group := _GROUP_ADD.search(message)) is not None:
        event.category, event.action, event.outcome = "iam", "user_added_to_group", "success"
        event.fields["user.name"] = clamp_text(group.group("user1") or group.group("user2"), 128)
        event.fields["group.name"] = clamp_text(group.group("group1") or group.group("group2"), 64)
    return event


def _is_bare_sshd(message: str) -> bool:
    return bool(_auth._FAILED.search(message) or _auth._ACCEPTED.search(message)
                or _INVALID_USER.match(message))


def _user_src(event: SiemEvent, user: str, ip: str, port: re.Match[str] | None) -> None:
    event.fields["user.name"] = clamp_text(strip_control_chars(user), 128)
    event.fields["source.ip"] = normalise_ip(ip)
    if port is not None:
        event.fields["source.port"] = int(port.group("port"))


# --------------------------------------------------------------------------- access logs
def _decode_access(line: str, record: RawRecord) -> SiemEvent | None:
    """nginx/Apache ``combined`` and morgan ``combined`` (Juice Shop) share one grammar."""
    match = _web._COMBINED.match(line.strip())
    if not match:
        return None
    path = strip_control_chars(match.group("path"))
    agent = strip_control_chars(match.group("agent"))
    status = int(match.group("status"))
    event = _base(record, line, dataset="http", category="web", action="http_request")
    stamp = _web._timestamp(match.group("time"))
    if stamp is not None:
        event.timestamp = stamp
    event.outcome = "success" if status < 400 else "failure"
    event.message = clamp_text(f"{match.group('method')} {path} {status}", 2048)
    size = match.group("size")
    event.fields.update(
        {
            "source.ip": normalise_ip(match.group("ip")),
            "http.request.method": match.group("method"),
            "url.original": clamp_text(path, 2048),
            "http.response.status_code": status,
            "http.version": match.group("proto").split("/", 1)[-1],
            "user_agent.original": clamp_text(agent, 512),
            "http.request.referrer": clamp_text(strip_control_chars(match.group("referer")), 512),
        }
    )
    if size.isdigit():
        event.fields["http.response.body.bytes"] = int(size)
    event.tags.extend(web_tags(path, agent))
    return event


def web_tags(path: str, agent: str) -> list[str]:
    """The nginx parser's structural reasons, plus XSS, over raw, %-decoded and +-decoded forms."""
    tags: list[str] = []
    for candidate in {path, _unquote(path, plus=True)}:
        for reason in _web._reasons(candidate, agent):
            if reason not in tags:
                tags.append(reason)
    decoded = _unquote(path, plus=True)
    if _XSS.search(path) or _XSS.search(decoded) or _XSS.search(_unquote(decoded, plus=False)):
        tags.append("xss")
    if set(tags) & _web.STRUCTURAL_REASONS or "xss" in tags:
        tags.append("probe_shaped")
    return tags


def _unquote(value: str, *, plus: bool) -> str:
    try:
        return urllib.parse.unquote_plus(value) if plus else urllib.parse.unquote(value)
    except Exception:  # noqa: BLE001 - undecodable input simply matches nothing extra
        return value


def normalise_ip(value: str) -> str:
    """``::ffff:10.0.0.1`` (Node/morgan) and ``10.0.0.1`` are the same actor."""
    value = value.strip()
    if value.lower().startswith("::ffff:") and value.count(".") == 3:
        return value[7:]
    return value


# --------------------------------------------------------------------------- shared helpers
def _base(record: RawRecord, line: str, *, dataset: str, category: str, action: str) -> SiemEvent:
    digest = raw_hash(line)
    return SiemEvent(
        timestamp=record.received_at,
        host=record.host,
        source_id=record.source_id,
        dataset=dataset,
        category=category,
        action=action,
        raw=line if len(line) <= RAW_LIMIT else line[:RAW_LIMIT],
        raw_sha256=digest,
        event_id=derive_event_id(record.source_id, record.origin, digest),
        log_file=record.log_file,
        log_alias=record.log_alias,
        ingested_at=record.received_at,
    )


def _from_preset(record: RawRecord) -> SiemEvent:
    preset: dict[str, Any] = dict(record.preset or {})
    event = _base(
        record,
        record.line,
        dataset=str(preset.pop("event.dataset", "host")),
        category=str(preset.pop("event.category", "host")),
        action=str(preset.pop("event.action", "state")),
    )
    event.kind = str(preset.pop("event.kind", "event"))
    event.outcome = str(preset.pop("event.outcome", "unknown"))
    event.message = str(preset.pop("message", record.line))
    event.tags = list(preset.pop("tags", []))
    event.trust = str(preset.pop("aegis.trust", "T1"))
    ts = preset.pop("@timestamp", None)
    if isinstance(ts, datetime):
        event.timestamp = ts
    event.fields.update(preset)
    return event


def _tag_injection(event: SiemEvent) -> None:
    """Instruction-shaped text in attacker-authored fields is recorded as a tag, never obeyed."""
    texts = [event.message]
    for key in ("user.name", "url.original", "user_agent.original", "http.request.referrer"):
        value = event.fields.get(key)
        if isinstance(value, str):
            texts.append(value)
            texts.append(_unquote(value, plus=True))
    found = sorted({name for text in texts for name in detect_injection(text)})
    if found:
        event.tags.append("instruction_shaped")
        event.fields["aegis.injection_patterns"] = found

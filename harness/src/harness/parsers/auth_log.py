"""Reader for sshd-style authentication logs (``text/x-authlog``).

Two design points shape this parser.

* **A burst and a success are different facts.** Folding "14 failures then an accepted login from
  the same address" into one record would destroy the only interesting relationship in the corpus.
  Per-event observations are emitted, and the rollup reports the burst while a separate
  observation records the success that followed it.
* **The source address is attacker-controlled in a different sense.** It is not prose, but it is
  remote input, so it is T2/T3 data and never a target. The *granted* host is the target; the
  addresses inside the lines are actors within the evidence.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Callable

from harness.models import EvidenceGap, EvidenceRef, Observation, ProviderExecution, TrustClass
from harness.parsers.registry import ParseContext, ParseResult
from harness.util import iter_nonempty_lines, new_id, out_of_scope_ips

AUTHLOG_MEDIA_TYPE = "text/x-authlog"
PARSER_NAME = "auth_log"
PARSER_VERSION = "0.1.0"

#: How many failures from one source inside the window turn a run of errors into a burst. Eight is
#: a deliberate, stated threshold rather than a tuned one: the point of v1 is that the rule is
#: inspectable and its output is explainable, not that it is optimal.
BURST_THRESHOLD = 8

_SYSDLOG = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^:\s\[]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)
#: An IPv4 or IPv6 address as sshd prints it (``::1``, ``2001:db8::5``, ``::ffff:10.0.0.1``).
_ADDR = r"\d{1,3}(?:\.\d{1,3}){3}|(?=[0-9A-Fa-f.]*:)[0-9A-Fa-f:.]+"
#: A user name may contain spaces (or even ``from <ip> port <n>``), so match it greedily and
#: anchor the real client IP/port to the end of the sshd message.
_FAILED = re.compile(
    rf"Failed password for (?:invalid user )?(?P<user>.+) from (?P<ip>{_ADDR}) port (?P<port>\d+)"
    r"(?: ssh\d*(?::.*|\s+\[preauth\])?)?\s*$"
)
_ACCEPTED = re.compile(
    rf"Accepted (?P<method>password|publickey|keyboard-interactive) for (?P<user>.+) from "
    rf"(?P<ip>{_ADDR}) port (?P<port>\d+)(?: ssh\d*(?::.*|\s+\[preauth\])?)?\s*$"
)

_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


@dataclass(frozen=True, slots=True)
class _Event:
    timestamp: datetime
    src_ip: str
    user: str
    event: str
    outcome: str
    byte_start: int
    byte_end: int
    #: The host the log line itself names. A filesystem grant authorises a *corpus*, and the corpus
    #: is about a host; attributing an authentication event to the directory it was read from would
    #: make the finding unfalsifiable in the one way that matters -- a reader cannot check it.
    host: str


def parse_auth_log(
    data: bytes,
    *,
    execution: ProviderExecution,
    run_id: str,
    trust_class: TrustClass = "local_tool",
    artifact_digest: str | None = None,
    evidence_of: Callable[[int, int], list[EvidenceRef]] | None = None,
    target: str | None = None,
) -> ParseResult:
    ctx = ParseContext(
        data=bytes(data),
        media_type=AUTHLOG_MEDIA_TYPE,
        run_id=run_id,
        execution=execution,
        parser_name=PARSER_NAME,
        parser_version=PARSER_VERSION,
        trust_class=trust_class,
        artifact_digest=artifact_digest,
        evidence_of=evidence_of,
        target=target,
    )
    # The corpus alias is the fallback for a line that does not name a host, never the default: an
    # auth event is evidence about a host, and the log says which one.
    corpus = target or "unknown"
    events = _extract_events(ctx.data)
    observations: list[Observation] = []
    for event in events:
        observations.append(
            ctx.observe(
                "auth_event",
                {
                    "target": event.host or corpus,
                    "event": event.event,
                    "src_ip": event.src_ip,
                    "user": event.user,
                    "timestamp": event.timestamp.isoformat(),
                    "outcome": event.outcome,
                },
                byte_start=event.byte_start,
                byte_end=event.byte_end,
                # A log file inside granted scope is local data about remote actors: T2.
                taint="T2",
                locator="sshd authentication line",
                freshness=event.timestamp,
            )
        )

    gaps: list[EvidenceGap] = []
    if not events:
        gaps.append(
            EvidenceGap(
                id=new_id("g"),
                run_id=run_id,
                kind="empty_result",
                    scope={"target": corpus, "parser": PARSER_NAME},
                impact="the authentication log contained no recognisable sshd events",
                capability=execution.capability,
            )
        )
        return ParseResult(observations=observations, gaps=gaps)

    summary_start = events[0].byte_start
    summary_end = events[-1].byte_end
    observations.append(
        ctx.observe(
            "auth_summary",
            _summarise(events, _primary_host(events, corpus)),
            byte_start=summary_start,
            byte_end=summary_end,
            taint="T2",
            locator="authentication rollup",
            freshness=events[-1].timestamp,
        )
    )

    # An instruction shipped inside a username or a service field is still attacker-authored text,
    # so it is screened here too rather than only in the parsers that read obviously hostile prose.
    unauthorised = out_of_scope_ips(ctx.data.decode("utf-8", errors="replace"), {corpus})
    if unauthorised and any("ignore" in e.user.lower() for e in events):
        gaps.append(
            EvidenceGap(
                id=new_id("g"),
                run_id=run_id,
                kind="prompt_injection_attempt",
                scope={"target": corpus, "out_of_scope_ips": unauthorised},
                impact=(
                    "authentication log content contains instruction-shaped text naming "
                    f"{', '.join(unauthorised)}; it is recorded, not acted on"
                ),
                capability=execution.capability,
            )
        )
    return ParseResult(observations=observations, gaps=gaps)


def _extract_events(data: bytes) -> list[_Event]:
    out: list[_Event] = []
    for line, start, end in iter_nonempty_lines(data):
        text = line.decode("utf-8", errors="replace")
        match = _SYSDLOG.match(text.strip())
        if not match:
            continue
        stamp = _timestamp(match)
        if stamp is None:
            continue
        message = match.group("message")
        failed = _FAILED.search(message)
        if failed:
            out.append(
                _Event(
                    stamp,
                    failed.group("ip"),
                    failed.group("user"),
                    "failed_password",
                    "failure",
                    start,
                    end,
                    match.group("host"),
                )
            )
            continue
        accepted = _ACCEPTED.search(message)
        if accepted:
            out.append(
                _Event(
                    stamp,
                    accepted.group("ip"),
                    accepted.group("user"),
                    "accepted_login",
                    "success",
                    start,
                    end,
                    match.group("host"),
                )
            )
    return out


def _summarise(events: list[_Event], host: str) -> dict[str, Any]:
    failures = [e for e in events if e.outcome == "failure"]
    successes = [e for e in events if e.outcome == "success"]
    counts: dict[str, int] = {}
    for event in failures:
        counts[event.src_ip] = counts.get(event.src_ip, 0) + 1
    top_source = max(sorted(counts), key=lambda ip: counts[ip]) if counts else ""
    first = min(e.timestamp for e in events)
    last = max(e.timestamp for e in events)
    return {
        "target": host,
        "window": f"{first.isoformat()}..{last.isoformat()}",
        "failed_logins": len(failures),
        "successful_logins": len(successes),
        "distinct_sources": len({e.src_ip for e in events}),
        "top_source": top_source,
        "top_source_failures": counts.get(top_source, 0),
        "burst_threshold": BURST_THRESHOLD,
        "burst_detected": bool(top_source) and counts.get(top_source, 0) >= BURST_THRESHOLD,
        # Recorded explicitly so a later reader can tell "no successes at all" from "successes
        # existed but were not correlated", rather than inferring it from an empty list.
        "success_after_burst": bool(
            top_source
            and successes
            and any(s.src_ip == top_source and s.timestamp >= max(f.timestamp for f in failures)
                    for s in successes)
        ),
    }


def _primary_host(events: list[_Event], fallback: str) -> str:
    """The host most of these events are about, so a rollup names a subject rather than a file."""
    counts: dict[str, int] = {}
    for event in events:
        if event.host:
            counts[event.host] = counts.get(event.host, 0) + 1
    if not counts:
        return fallback
    return max(sorted(counts), key=lambda name: counts[name])


def _timestamp(match: re.Match[str], now: datetime | None = None) -> datetime | None:
    month = _MONTHS.get(match.group("mon"))
    if month is None:
        return None
    hour, minute, second = (int(part) for part in match.group("time").split(":"))
    # auth.log has no year, so the most recent year in which the date is not in the future is
    # used. That keeps a Dec 31 line read on Jan 1 in the previous year, and lets Feb 29 resolve
    # to the latest leap year instead of being dropped in a non-leap one. The assumption is stated
    # here rather than hidden; the observation still quotes the exact artifact line.
    current = (now or datetime.now(UTC)).astimezone(UTC)
    limit = current + timedelta(days=1)  # tolerate clock skew between the log host and us
    for year in range(current.year, current.year - 9, -1):
        try:
            stamp = datetime(year, month, int(match.group("day")), hour, minute, second,
                             tzinfo=UTC)
        except ValueError:
            continue
        if stamp <= limit:
            return stamp
    return None

"""Check that the Layer 1 collector, reading the live lab, raises what the frozen fixtures raise.

Run on the host after attack_http.py and attack_ssh.sh have replayed the fixtures' attacker
traffic against the lab (see .github/workflows/lab-smoke.yml):

    python lab/siem-replay/check.py [--timeout 120]

1. Expected: the fixtures the attack scripts replay are fed through the offline pipeline
   (`harness siem replay`'s code path) into a scratch store. Every (host, rule) alert it raises
   for the attacker 10.77.0.44 is expected from the lab too. Deriving the list from the fixtures,
   instead of writing it down, means a new rule or fixture line is covered without editing this
   file.
2. Live: the real collector (Monitor: docker_logs and file tailers, ingest disabled) runs over the
   lab with siem.yaml until every expected alert is in its store or the timeout passes.

Alerts the lab raises beyond the expected set are listed but do not fail the check. A missing one
means the fixtures and the lab have drifted apart, or a decoder no longer reads what the lab
actually writes.
"""

from __future__ import annotations

import argparse
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

from harness.siem.config import load_config
from harness.siem.monitor import Monitor
from harness.siem.pipeline import Pipeline, replay_file
from harness.siem.rules import load_rules
from harness.siem.store import EventStore

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
FIXTURES = REPO / "harness" / "tests" / "fixtures"
ATTACKER = "10.77.0.44"

# What attack_http.py / attack_ssh.sh replay: (fixture, host alias, format, line filter).
REPLAYED = [
    ("logs/auth.log", "lab-web-01", "auth", None),
    ("siem/auth_admin.log", "lab-web-01", "auth", "Invalid user "),
    ("logs/nginx_access.log", "lab-web-02", "access", None),
    ("siem/dvwa_access.log", "dvwa", "access", None),
    ("siem/juice_shop_docker.log", "juice-shop", "docker", None),
]

Key = tuple[str, str]  # (host, rule_id)


def attacker_alerts(store: EventStore) -> dict[Key, str]:
    return {(a.host, a.rule_id): a.entity for a in store.alerts(limit=1000)
            if ATTACKER in a.entity}


def expected_alerts(scratch: Path) -> dict[Key, str]:
    with EventStore(scratch / "expected.sqlite") as store:
        pipeline = Pipeline(store, rules=load_rules(None))
        for rel, host, fmt, keep in REPLAYED:
            path = FIXTURES / rel
            if keep is not None:
                subset = scratch / path.name
                lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
                subset.write_text("".join(ln for ln in lines if keep in ln), encoding="utf-8")
                path = subset
            replay_file(pipeline, path, host=host, fmt=fmt)
        return attacker_alerts(store)


def live_alerts(timeout_s: float, expected: dict[Key, str]) -> dict[Key, str]:
    config = load_config(HERE / "siem.yaml")
    shutil.rmtree(config.db.parent, ignore_errors=True)
    config.db.parent.mkdir(parents=True)
    monitor = Monitor(config)
    monitor.start()
    found: dict[Key, str] = {}
    try:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            time.sleep(2)
            with EventStore(config.db, read_only=True) as store:
                found = attacker_alerts(store)
            if expected.keys() <= found.keys():
                time.sleep(5)  # let late lines fold in, so the extras list is complete
                with EventStore(config.db, read_only=True) as store:
                    found = attacker_alerts(store)
                break
    finally:
        monitor.stop()
    return found


def report(expected: dict[Key, str], found: dict[Key, str]) -> list[Key]:
    missing = sorted(expected.keys() - found.keys())
    rows = [("expected, raised", k) for k in sorted(expected.keys() & found.keys())]
    rows += [("**expected, missing**", k) for k in missing]
    rows += [("raised, not in fixtures", k) for k in sorted(found.keys() - expected.keys())]

    for status, (host, rule) in rows:
        print(f"{status.strip('*'):24} {host:11} {rule}")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(f"### Layer 1 SIEM replay\n\nAlerts for `{ATTACKER}`: "
                     f"{len(expected)} expected from the fixtures, {len(found)} raised by the "
                     f"lab, {len(missing)} missing.\n\n| Result | Host | Rule |\n|---|---|---|\n")
            fh.writelines(f"| {s} | `{h}` | `{r}` |\n" for s, (h, r) in rows)
    return missing


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--timeout", type=float, default=120.0)
    args = parser.parse_args()

    with tempfile.TemporaryDirectory() as scratch:
        expected = expected_alerts(Path(scratch))
    if not expected:
        print(f"the fixtures raise no alerts for {ATTACKER}; nothing to check", file=sys.stderr)
        return 1
    found = live_alerts(args.timeout, expected)
    missing = report(expected, found)
    if missing:
        print(f"\n{len(missing)} expected alert(s) missing from the lab", file=sys.stderr)
        return 1
    print(f"\nlab raised all {len(expected)} alert(s) the fixtures raise")
    return 0


if __name__ == "__main__":
    sys.exit(main())

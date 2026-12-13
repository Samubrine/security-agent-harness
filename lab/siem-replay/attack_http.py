"""Re-send the attacker's HTTP requests from the Layer 1 fixtures to the live lab targets.

Runs inside labnet as 10.77.0.44, the attacker address the fixtures record, so the targets log
the same source the fixtures do. Standard library only: it runs in the harness image, which has
no egress to install anything.

Each fixture line from 10.77.0.44 becomes one request with the same method, request target and
User-Agent, sent to the host that fixture belongs to. Lines from other sources (the management
host, health probes) are the fixtures' background noise and are not replayed.

DVWA answers every page with a redirect to login.php until its database exists and a session
is logged in, while the fixture records the pages answering 200. So the script sets DVWA up and
logs in first (admin/password, the image's documented default) and sends the DVWA requests with
that session. Without it, NGINX-SENS-001 (traversal answered with success) could not fire.
"""

from __future__ import annotations

import http.client
import json
import re
import sys
import time
from pathlib import Path

FIXTURES = Path(sys.argv[1] if len(sys.argv) > 1 else "/workspace/tests/fixtures")
ATTACKER = "10.77.0.44"

# fixture file -> (scope alias, address, port, format)
TARGETS = [
    (FIXTURES / "logs/nginx_access.log", "lab-web-02", "10.77.0.12", 80, "access"),
    (FIXTURES / "siem/dvwa_access.log", "dvwa", "10.77.0.13", 80, "access"),
    (FIXTURES / "siem/juice_shop_docker.log", "juice-shop", "10.77.0.14", 3000, "docker"),
]

COMBINED = re.compile(
    r'^(?P<src>\S+) \S+ \S+ \[[^\]]+\] "(?P<method>[A-Z]+) (?P<target>\S+) [^"]*" '
    r'\d{3} \S+ "[^"]*" "(?P<ua>[^"]*)"'
)
TOKEN = re.compile(r"""name=['"]user_token['"]\s+value=['"]([0-9a-f]+)['"]""")


def requests_from(path: Path, fmt: str) -> list[tuple[str, str, str]]:
    out = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = json.loads(raw)["log"].rstrip("\n") if fmt == "docker" else raw
        match = COMBINED.match(line)
        if not match:
            continue
        src = match["src"].removeprefix("::ffff:")
        if src == ATTACKER:
            out.append((match["method"], match["target"], match["ua"]))
    return out


class Session:
    """One keep-nothing HTTP client per request, carrying cookies by hand."""

    def __init__(self, host: str, address: str, port: int) -> None:
        self.host, self.address, self.port = host, address, port
        self.cookies: dict[str, str] = {}

    def send(self, method: str, target: str, ua: str = "Mozilla/5.0 (X11; Linux x86_64)",
             body: str | None = None) -> tuple[int, dict[str, str], str]:
        headers = {"Host": self.host, "User-Agent": ua, "Connection": "close"}
        if self.cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        data = None
        if body is not None or method == "POST":
            data = (body or "").encode("ascii")
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        conn = http.client.HTTPConnection(self.address, self.port, timeout=15)
        try:
            # skip_host: the Host header above is the scope alias, not the address.
            conn.putrequest(method, target, skip_host=True, skip_accept_encoding=True)
            for name, value in headers.items():
                conn.putheader(name, value)
            if data is not None:
                conn.putheader("Content-Length", str(len(data)))
            conn.endheaders(data)
            resp = conn.getresponse()
            text = resp.read().decode("utf-8", "replace")
            for value in resp.headers.get_all("Set-Cookie") or []:
                name, _, rest = value.partition("=")
                self.cookies[name.strip()] = rest.split(";", 1)[0]
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, text
        finally:
            conn.close()


def dvwa_login(session: Session) -> None:
    """Create DVWA's database and log in, retrying while its bundled MySQL starts."""
    for attempt in range(30):
        try:
            status, _, page = session.send("GET", "/setup.php")
            token = TOKEN.search(page)
            if status == 200 and token:
                session.send("POST", "/setup.php",
                             body=f"create_db=Create+%2F+Reset+Database&user_token={token[1]}")
                _, _, page = session.send("GET", "/login.php")
                token = TOKEN.search(page)
                if token:
                    status, headers, _ = session.send(
                        "POST", "/login.php",
                        body=f"username=admin&password=password&Login=Login&user_token={token[1]}")
                    if status in (301, 302) and "index.php" in headers.get("location", ""):
                        session.cookies["security"] = "low"
                        print(f"dvwa: logged in (attempt {attempt + 1})")
                        return
        except OSError as exc:
            print(f"dvwa: not ready ({exc.__class__.__name__})")
        time.sleep(2)
    raise SystemExit("dvwa: could not set up the database and log in")


def main() -> None:
    total = 0
    for path, host, address, port, fmt in TARGETS:
        requests = requests_from(path, fmt)
        if not requests:
            raise SystemExit(f"{path}: no requests from {ATTACKER}; the fixture changed shape")
        session = Session(host, address, port)
        if host == "dvwa":
            dvwa_login(session)
        for method, target, ua in requests:
            status, _, _ = session.send(method, target, ua)
            print(f"{host:11} {status} {method} {target[:100]}")
            total += 1
            time.sleep(0.1)
    print(f"replayed {total} HTTP request(s) from {ATTACKER}")


if __name__ == "__main__":
    main()

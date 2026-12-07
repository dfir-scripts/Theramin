"""Joining a processor to the main machine (docs/GUIDE.md, "Several machines"; docs/REFERENCE.md, `theramin
add-processor`): the main machine leaves what a processor needs -- its ClickHouse address and the theramin user's
password -- in the resources folder they share (TH_RESOURCES_ROOT: theramin-resources beside the cases folder), the
password encrypted with a one-time code; the processor's installer (`install-forensic-tools.sh --join DIR --code
CODE`) reads it from its own path to that folder.

The standard library only, and no theramin import: a new processor runs this file with the system's python3 before
anything is installed (`python3 -I .../cluster_join.py read ...`).

The file is <resources folder>/join/<first 16 hex of SHA-256(code)>.json, so its name doesn't give the code
away. scrypt(code, salt) gives a key for an HMAC over the file and a pad the password is XORed with (used once: a
new salt and code each time). The code is 12 characters of 32 (60 bits), and scrypt makes each guess cost about
0.1 s: a copy of the file can't be opened without the code. A code expires (60 minutes by default) and its file is
removed when the processor's install ends (`done`); `make` removes expired ones."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Optional

FOLDER = "join"
ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"     # 32: no 0/O, 1/I
CODE_LEN = 12
MINUTES = 60
FORMAT = 1
_SCRYPT = {"n": 2 ** 15, "r": 8, "p": 1, "maxmem": 64 * 1024 * 1024}


class JoinError(Exception):
    pass


def new_code() -> str:
    c = "".join(secrets.choice(ALPHABET) for _ in range(CODE_LEN))
    return "-".join(c[i:i + 4] for i in range(0, CODE_LEN, 4))


def normal(code: str) -> str:
    """The code as typed: case, dashes and spaces don't matter."""
    return "".join(ch for ch in code.upper() if ch.isalnum())


def _path(root: Path, code: str) -> Path:
    return root / FOLDER / (hashlib.sha256(normal(code).encode()).hexdigest()[:16] + ".json")


def _keys(code: str, salt: bytes, n: int) -> tuple[bytes, bytes]:
    k = hashlib.scrypt(normal(code).encode(), salt=salt, dklen=32 + n, **_SCRYPT)
    return k[:32], k[32:]


def _signed(d: dict) -> bytes:
    return json.dumps({k: v for k, v in d.items() if k != "tag"}, sort_keys=True).encode()


def make(root: Path, clickhouse_url: str, password: str, theramin: str = "", minutes: int = MINUTES,
         now: Optional[float] = None) -> str:
    """Leave a join file in root (the resources folder) and return its code."""
    now = time.time() if now is None else now
    prune(root, now)
    code = new_code()
    salt = secrets.token_bytes(16)
    pw = password.encode()
    mac, pad = _keys(code, salt, len(pw))
    d = {"format": FORMAT, "made": int(now), "expires": int(now + minutes * 60), "clickhouse_url": clickhouse_url,
         "theramin": theramin, "salt": salt.hex(), "password": bytes(a ^ b for a, b in zip(pw, pad)).hex()}
    d["tag"] = hmac.new(mac, _signed(d), hashlib.sha256).hexdigest()
    p = _path(root, code)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(d, indent=1))
    tmp.replace(p)
    return code


def read(root: Path, code: str, now: Optional[float] = None) -> dict:
    """{clickhouse_url, password, theramin, expires} from the join file of `code` in root; JoinError says why not."""
    now = time.time() if now is None else now
    if len(normal(code)) != CODE_LEN:
        raise JoinError(f"{code!r} isn't a join code: 12 letters and digits, as `theramin add-processor` printed them")
    if not (root / FOLDER).is_dir():
        raise JoinError(f"no join codes in {root}: is it this machine's path to the main machine's theramin-resources "
                        "(beside its cases folder, or its TH_RESOURCES_ROOT: install-forensic-tools.sh --resources DIR), "
                        "and is the share mounted?")
    p = _path(root, code)
    try:
        d = json.loads(p.read_text())
    except FileNotFoundError:
        raise JoinError(f"no join code {code} in {root}: used already, or mistyped? On the main machine, "
                        "`sudo theramin add-processor` makes a new one") from None
    except (OSError, ValueError) as e:
        raise JoinError(f"{p} can't be read: {e}") from None
    if d.get("format") != FORMAT:
        raise JoinError(f"{p} was made by another version of theramin: use the same commit on both machines")
    if now > d["expires"]:
        raise JoinError(f"join code {code} expired at {time.strftime('%Y-%m-%d %H:%M', time.localtime(d['expires']))}:"
                        " on the main machine, `sudo theramin add-processor` makes a new one")
    enc = bytes.fromhex(d["password"])
    mac, pad = _keys(code, bytes.fromhex(d["salt"]), len(enc))
    if not hmac.compare_digest(hmac.new(mac, _signed(d), hashlib.sha256).hexdigest(), d.get("tag", "")):
        raise JoinError(f"{p} doesn't match code {code} (changed since it was made?)")
    return {"clickhouse_url": d["clickhouse_url"], "password": bytes(a ^ b for a, b in zip(enc, pad)).decode(),
            "theramin": d.get("theramin", ""), "expires": d["expires"]}


def done(root: Path, code: str) -> None:
    _path(root, code).unlink(missing_ok=True)


def prune(root: Path, now: Optional[float] = None) -> int:
    """Remove expired join files (and unreadable ones); how many."""
    now = time.time() if now is None else now
    n = 0
    for p in (root / FOLDER).glob("*.json") if (root / FOLDER).is_dir() else ():
        try:
            gone = now > json.loads(p.read_text())["expires"]
        except (OSError, ValueError, KeyError, TypeError):
            gone = True
        if gone:
            p.unlink(missing_ok=True)
            n += 1
    return n


def check(url: str, password: str, timeout: float = 10) -> Optional[str]:
    """None when the theramin user can query ClickHouse at url; else what went wrong, in words."""
    req = urllib.request.Request(url.rstrip("/") + "/?query=SELECT%201", headers={
        "X-ClickHouse-User": "theramin", "X-ClickHouse-Key": password})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read().decode(errors="replace").strip()
            return None if body == "1" else f"ClickHouse answered {body[:80]!r}"
    except urllib.error.HTTPError as e:
        text = e.read().decode(errors="replace")
        # ClickHouse says the same for a wrong password and an address it doesn't take (checked on 26.8)
        if "AUTHENTICATION_FAILED" in text or "Authentication failed" in text or "IP_ADDRESS_NOT_ALLOWED" in text:
            return ("ClickHouse refused the theramin user: this machine's address isn't in the main machine's "
                    "THERAMIN_CLICKHOUSE_CLIENTS (add it there: sudo theramin add-processor --clients LIST, the list with "
                    "this machine's address), or the password changed after the code was made")
        return f"ClickHouse: HTTP {e.code} {text.strip()[:160]}"
    except (urllib.error.URLError, OSError) as e:
        return f"ClickHouse at {url} doesn't answer ({getattr(e, 'reason', e)}): is it running, is a firewall between?"


def main(argv: Optional[list] = None) -> int:
    ap = argparse.ArgumentParser(prog="th_join.py", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("make", help="leave a join file in the resources folder; print its code")
    m.add_argument("--resources", required=True, type=Path)
    m.add_argument("--clickhouse-url", required=True)
    m.add_argument("--password-file", required=True, type=Path)
    m.add_argument("--theramin", default="")
    m.add_argument("--minutes", type=int, default=MINUTES)
    r = sub.add_parser("read", help="the join file's values (the code on standard input), one per line: "
                                    "ClickHouse URL, password, the main machine's theramin")
    r.add_argument("--resources", required=True, type=Path)
    r.add_argument("--check", action="store_true", help="and check that ClickHouse lets this machine in")
    d = sub.add_parser("done", help="remove the join file (the code on standard input)")
    d.add_argument("--resources", required=True, type=Path)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "make":
            pw = a.password_file.read_text().splitlines()[0].strip()
            print(make(a.resources, a.clickhouse_url, pw, a.theramin, a.minutes))
        elif a.cmd == "read":
            v = read(a.resources, sys.stdin.readline().strip())
            if a.check and (why := check(v["clickhouse_url"], v["password"])):
                raise JoinError(why)
            print(v["clickhouse_url"], v["password"], v["theramin"], sep="\n")
        else:
            done(a.resources, sys.stdin.readline().strip())
    except JoinError as e:
        print(f"th_join.py: {e}", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"th_join.py: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

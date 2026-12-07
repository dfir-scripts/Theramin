"""A live UAC collection's packages, storage, containers and network settings (live_response/packages, storage,
containers, network), for th_linux_live_parser.py. UAC 3.4.0's artifacts (live_response/*/*.yaml) run, among others:

- packages: `dpkg -l` (status, name, version, architecture, description; columns as its ruler line lays them out),
  `dpkg -V` and `rpm -V -a` (each installed file that differs from its package's metadata: rpm(8)'s nine flags --
  S size, M mode, 5 digest, D device, L link, U user, G group, T time, P capabilities; . the same, ? not checked --
  or "missing", then c for a configuration file), `rpm -q -a --queryformat '%{INSTALLTIME}~%{NAME}~%{VERSION}-
  %{RELEASE}'` (the install time), `snap list --all`; with no `dpkg -l` (an offline collection of an image),
  /var/lib/dpkg/status, the database dpkg -l reads (the same rows: checked on a real Ubuntu 24.04 collection). A dpkg package's time is its file list's
  (/var/lib/dpkg/info/<name>[:<arch>].list, from the bodyfile): dpkg writes it at an install or an upgrade that changes
  the package's files. Checked against dpkg.log on a real Ubuntu 24.04 collection: 1,701 of 1,812 within 2 minutes of
  its last install or upgrade line (the rest: upgrades that left the files as they were). A snap's time is its
  /var/lib/snapd/snaps/<name>_<rev>.snap's.
- storage: `findmnt -J` (every mount: target, source, type, options) and `lsblk -J` with `lsblk -f -J` (each block
  device: type, size, file system, label, UUID, mount points).
- containers: `docker inspect <id>` and `podman inspect <id>` (each container's JSON: name, image, command, created,
  state, privileged, mounts, published ports, network mode, user), `docker diff <id>` (files added, changed, deleted in
  it), and `docker image ls --all` / `podman image ls --all` (columns by the header's positions). Checked on Docker
  29.10.1's own output for a container made for the purpose (privileged, a bind mount, a published port, a copied file).
- network settings: `ip addr show` (each interface: state, MAC, addresses), `ip route show`, `ip neighbor show`,
  `iptables -L -v -n` and `-t nat` (each chain's policy and rules), `nft list ruleset` (kept as text; iptables-nft writes protocol 0 for all),
  and the name servers: each interface's from `nmcli device show` (IP4.DNS, IP6.DNS), and /etc/resolv.conf's when it
  is a file the collection holds (often a link to systemd-resolved's runtime stub, which it doesn't).

Records (the collection's time unless said): linux:package, linux:package_check, linux:mount, linux:block_device,
linux:container (its created time), linux:container_change, linux:container_image, linux:interface, linux:route,
linux:neighbor, linux:firewall_rule, linux:firewall_ruleset, linux:dns.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, Optional

from .common import iso, iter_lines, read_text, record, system_root, uac_info

SOURCE_TOOL = "linux_live_parser.py"
_VERIFY = re.compile(r"^(missing|[.?SM5DLUGTP]{8,9})\s+(?:([cdglr])\s+)?(/.*)$")
VERIFY_FLAGS = {"S": "size", "M": "mode", "5": "digest", "D": "device", "L": "link", "U": "user", "G": "group",
                "T": "time", "P": "capabilities"}


def _lines(path: Path) -> list[str]:
    return list(iter_lines(path)) if path.is_file() else []


def _json(path: Path):
    if not path.is_file():
        return None
    try:
        return json.loads(read_text(path))
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# packages

def _bodyfile_times(uac_root: Path, prefixes: tuple[str, ...]) -> dict[str, int]:
    """{path: mtime} of the bodyfile's entries under prefixes (one pass)."""
    out: dict[str, int] = {}
    bf = uac_root / "bodyfile" / "bodyfile.txt"
    if not bf.is_file():
        return out
    for line in iter_lines(bf):
        f = line.split("|")
        if len(f) > 9 and f[1].startswith(prefixes) and f[8].isdigit():
            out[f[1]] = int(f[8])
    return out


def dpkg_list(path: Path) -> list[dict]:
    """dpkg -l's rows, by its ruler line (+++-====-====-...): each column's start and end."""
    rows, cuts = [], None
    for line in _lines(path):
        if line.startswith("+++-"):
            cuts = [m.start() for m in re.finditer(r"-(?==)", line)]   # each - before a run of = starts a column
            continue
        if cuts is None or len(line) < 4 or not re.match(r"^[a-zA-Z ][a-zA-Z ][a-zA-Z ] ", line):
            continue
        bounds = [0, 3] + [c + 1 for c in cuts[1:]] + [None]
        cols = [line[a:b].strip() if a < len(line) else "" for a, b in zip(bounds, bounds[1:])]
        if len(cols) >= 5:
            status, name, version, arch, desc = cols[0], cols[1], cols[2], cols[3], " ".join(cols[4:])
            rows.append({"status": status, "name": name, "version": version, "architecture": arch, "description": desc})
    return rows


# dpkg -l's two status letters from the status file's "want flag status" (dpkg-query's ${db:Status-Abbrev})
_WANT = {"unknown": "u", "install": "i", "hold": "h", "deinstall": "r", "purge": "p"}
_STATE = {"not-installed": "n", "config-files": "c", "half-installed": "H", "unpacked": "U", "half-configured": "F",
          "triggers-awaited": "W", "triggers-pending": "t", "installed": "i"}


def dpkg_status(path: Path) -> list[dict]:
    """/var/lib/dpkg/status's packages (an offline collection has no dpkg -l): the same fields, status as dpkg -l
    writes it; packages with nothing installed (not-installed) left out, as dpkg -l leaves them out."""
    rows, cur, last = [], {}, None
    def done():
        st = (cur.get("Status") or "").split()
        if cur.get("Package") and len(st) == 3 and st[2] != "not-installed":
            arch = cur.get("Architecture") or ""
            multi = (cur.get("Multi-Arch") or "") == "same"
            rows.append({"status": (_WANT.get(st[0], "?") + _STATE.get(st[2], "?") + ("" if st[1] == "ok" else "R")),
                         "name": cur["Package"] + (f":{arch}" if multi else ""), "version": cur.get("Version") or "",
                         "architecture": arch, "description": (cur.get("Description") or "").split("\n")[0]})
    for line in _lines(path):
        if not line.strip():
            done()
            cur, last = {}, None
        elif line[0] in " \t":
            continue                           # a field's continuation (Description's long text, Conffiles)
        else:
            k, _, v = line.partition(":")
            cur[k], last = v.strip(), k
    done()
    return rows


def verify_lines(path: Path, manager: str) -> list[dict]:
    out = []
    for line in _lines(path):
        m = _VERIFY.match(line.strip())
        if not m:
            continue
        flags, attr, file = m.groups()
        changed = [] if flags == "missing" else [VERIFY_FLAGS[c] for c in flags if c in VERIFY_FLAGS]
        out.append({"manager": manager, "path": file, "flags": flags, "config_file": attr == "c", "attribute": attr,
                    "missing": flags == "missing", "changed": changed})
    return out


def packages(uac_root: Path, comp: Optional[str], when: Optional[str]) -> Iterator[dict]:
    d = uac_root / "live_response" / "packages"
    times = _bodyfile_times(uac_root, ("/var/lib/dpkg/info/", "/var/lib/snapd/snaps/"))
    listed = dpkg_list(d / "dpkg_-l.txt") if d.is_dir() else []
    status_file = system_root(uac_root) / "var" / "lib" / "dpkg" / "status"
    source = "live_response/packages/dpkg_-l.txt"
    if not listed and status_file.is_file():
        listed, source = dpkg_status(status_file), "/var/lib/dpkg/status"
    for r in listed:
        name = r["name"].split(":")[0]
        t = next((times[p] for p in (f"/var/lib/dpkg/info/{r['name']}.list", f"/var/lib/dpkg/info/{name}.list",
                                    f"/var/lib/dpkg/info/{name}:{r['architecture']}.list") if p in times), None)
        data = {"manager": "dpkg", **r, "files_listed": iso(t) if t else None}
        yield record(SOURCE_TOOL, "linux:package", data, comp, source,
                     iso(t) if t else when, "Package Files Listed" if t else "Collected", "config" if not t else "event",
                     summary=f"dpkg {r['status']} {r['name']} {r['version']}")
    if not d.is_dir():
        return
    rpm = d / "rpm_-q_-a_--queryformat_installtime_name_version_release.txt"
    for line in _lines(rpm):
        parts = line.strip().split("~")
        if len(parts) == 3 and parts[0].isdigit():
            t = iso(int(parts[0]))
            data = {"manager": "rpm", "name": parts[1], "version": parts[2], "installed": t}
            yield record(SOURCE_TOOL, "linux:package", data, comp, f"live_response/packages/{rpm.name}", t or when,
                         "Package Installed" if t else "Collected", "event", summary=f"rpm {parts[1]} {parts[2]}")
    snaps = d / "snap_list_--all.txt"
    if not snaps.is_file():
        snaps = d / "snap_list.txt"
    for line in _lines(snaps)[1:]:
        f = line.split()
        if len(f) >= 4:
            name, version, rev = f[0], f[1], f[2]
            t = times.get(f"/var/lib/snapd/snaps/{name}_{rev}.snap")
            notes = f[5] if len(f) > 5 else (f[4] if len(f) > 4 and f[4] in ("-",) else None)
            data = {"manager": "snap", "name": name, "version": version, "revision": rev, "tracking": f[3] if len(f) > 3 else None,
                    "publisher": f[4] if len(f) > 4 else None, "notes": f[5] if len(f) > 5 else None,
                    "files_listed": iso(t) if t else None}
            yield record(SOURCE_TOOL, "linux:package", data, comp, f"live_response/packages/{snaps.name}",
                         iso(t) if t else when, "Snap File Written" if t else "Collected", "event" if t else "config",
                         summary=f"snap {name} {version} (rev {rev})")
    for name, manager in (("dpkg_-V.txt", "dpkg"), ("rpm_-V_-a.txt", "rpm")):
        for v in verify_lines(d / name, manager):
            what = "missing" if v["missing"] else "changed: " + ", ".join(v["changed"] or ["?"])
            yield record(SOURCE_TOOL, "linux:package_check", v, comp, f"live_response/packages/{name}", when, "Collected",
                         "event", summary=f"{manager} -V: {v['path']} {what}" + (" (a configuration file)" if v["config_file"] else ""))


# ---------------------------------------------------------------------------
# storage

def _flatten(nodes, key="children"):
    for n in nodes or []:
        yield n
        yield from _flatten(n.get(key), key)


def storage(uac_root: Path, comp: Optional[str], when: Optional[str]) -> Iterator[dict]:
    d = uac_root / "live_response" / "storage"
    fm = _json(d / "findmnt_-J.txt") or {}
    for m in _flatten(fm.get("filesystems")):
        data = {k: m.get(k) for k in ("target", "source", "fstype", "options")}
        yield record(SOURCE_TOOL, "linux:mount", data, comp, "live_response/storage/findmnt_-J.txt", when, "Collected",
                     summary=f"{data['source']} on {data['target']} ({data['fstype']}, {data['options']})")
    devs: dict = {}
    for name in ("lsblk_-J.txt", "lsblk_-f_-J.txt"):
        for b in _flatten((_json(d / name) or {}).get("blockdevices")):
            cur = devs.setdefault(b.get("name"), {})
            cur.update({k: v for k, v in b.items() if k != "children" and v not in (None, [], [None])})
    for name, b in devs.items():
        mps = [x for x in (b.get("mountpoints") or [b.get("mountpoint")]) if x]
        data = {"name": name, "type": b.get("type"), "size": b.get("size"), "fstype": b.get("fstype"), "label": b.get("label"),
                "uuid": b.get("uuid"), "mountpoints": mps, "removable": b.get("rm"), "read_only": b.get("ro"),
                "fsuse": b.get("fsuse%")}
        yield record(SOURCE_TOOL, "linux:block_device", data, comp, "live_response/storage/lsblk_-J.txt", when, "Collected",
                     summary=f"{name} {data['type'] or ''} {data['size'] or ''} {data['fstype'] or ''} {' '.join(mps)}".strip())


# ---------------------------------------------------------------------------
# containers

def _columns(lines: list[str]) -> list[dict]:
    """A table whose columns start where its header's names do (docker/podman ls)."""
    if not lines:
        return []
    head = lines[0]
    starts = [m.start() for m in re.finditer(r"(?:^|(?<=\s{2}))\S", head)]
    names = [head[a:b].strip() for a, b in zip(starts, starts[1:] + [None])]
    out = []
    for line in lines[1:]:
        if line.strip():
            out.append({n: line[a:b].strip() if a < len(line) else "" for n, a, b in zip(names, starts, starts[1:] + [None])})
    return out


def containers(uac_root: Path, comp: Optional[str], when: Optional[str]) -> Iterator[dict]:
    d = uac_root / "live_response" / "containers"
    if not d.is_dir():
        return
    for tool in ("docker", "podman"):
        for f in sorted(d.glob(f"{tool}_inspect_*.txt")):
            data = _json(f)
            for c in data if isinstance(data, list) else []:
                if not isinstance(c, dict) or "State" not in c:
                    continue   # an image's or a network's inspect
                hc, cfg, st = c.get("HostConfig") or {}, c.get("Config") or {}, c.get("State") or {}
                ports = [f"{(b or {}).get('HostIp') or '*'}:{(b or {}).get('HostPort')}->{p}"
                         for p, binds in (hc.get("PortBindings") or {}).items() for b in (binds or [])]
                mounts = [{"type": m.get("Type"), "source": m.get("Source"), "destination": m.get("Destination"), "rw": m.get("RW")}
                          for m in c.get("Mounts") or []]
                cmd = " ".join([c.get("Path") or ""] + [str(a) for a in c.get("Args") or []]).strip()
                created = (c.get("Created") or "")[:19] + "Z" if c.get("Created") else None
                rec = {"tool": tool, "id": (c.get("Id") or "")[:12], "name": (c.get("Name") or "").lstrip("/"),
                       "image": cfg.get("Image") or c.get("Image"), "command": cmd, "created": created, "state": st.get("Status"),
                       "started": None if (st.get("StartedAt") or "").startswith("0001-") else st.get("StartedAt"), "privileged": bool(hc.get("Privileged")), "user": cfg.get("User") or None,
                       "network_mode": hc.get("NetworkMode"), "pid_mode": hc.get("PidMode") or None, "ports": ports,
                       "mounts": mounts, "cap_add": hc.get("CapAdd") or [], "restart": (hc.get("RestartPolicy") or {}).get("Name")}
                yield record(SOURCE_TOOL, "linux:container", rec, comp, f"live_response/containers/{f.name}", created or when,
                             "Container Created" if created else "Collected", "event",
                             summary=f"{tool} container {rec['name']} ({rec['image']}) {rec['state']}: {cmd}"
                                     + (" privileged" if rec["privileged"] else ""))
                diff = d / f"{tool}_diff_{f.name[len(tool) + 9:-4]}.txt"
                for line in _lines(diff):
                    m = re.match(r"^([ACD]) (/.*)$", line.strip())
                    if m:
                        kind = {"A": "added", "C": "changed", "D": "deleted"}[m[1]]
                        yield record(SOURCE_TOOL, "linux:container_change", {"tool": tool, "container": rec["name"], "id": rec["id"],
                                                                              "change": kind, "path": m[2]},
                                     comp, f"live_response/containers/{diff.name}", when, "Collected", "event",
                                     summary=f"{tool} diff {rec['name']}: {kind} {m[2]}")
        for row in _columns(_lines(d / f"{tool}_image_ls_--all.txt")):
            repo = row.get("REPOSITORY") or row.get("IMAGE")
            data = {"tool": tool, "image": repo if not row.get("TAG") else f"{repo}:{row['TAG']}",
                    "id": row.get("IMAGE ID") or row.get("ID"), "created": row.get("CREATED"),
                    "size": row.get("SIZE") or row.get("DISK USAGE")}
            yield record(SOURCE_TOOL, "linux:container_image", data, comp, f"live_response/containers/{tool}_image_ls_--all.txt",
                         when, "Collected", summary=f"{tool} image {data['image']} {data['id']}")


# ---------------------------------------------------------------------------
# network settings

def interfaces(lines: list[str]) -> list[dict]:
    out, cur = [], None
    for line in lines:
        m = re.match(r"^\d+: ([^:@\s]+)(?:@\S+)?: <([^>]*)>(.*)$", line)
        if m:
            cur = {"name": m[1], "flags": m[2].split(","), "addresses": [], "mac": None}
            rest = m[3]
            for k in ("mtu", "state", "master"):
                mm = re.search(rf"\b{k} (\S+)", rest)
                cur[k] = mm[1] if mm else None
            out.append(cur)
            continue
        if cur is None:
            continue
        s = line.strip()
        m = re.match(r"^link/(\S+) (\S+)", s)
        if m:
            cur["link"], cur["mac"] = m[1], m[2]
            continue
        m = re.match(r"^(inet6?) (\S+)(.*)$", s)
        if m:
            scope = re.search(r"\bscope (\S+)", m[3])
            cur["addresses"].append({"family": m[1], "address": m[2], "scope": scope[1] if scope else None,
                                     "dynamic": " dynamic" in m[3], "secondary": " secondary" in m[3]})
    return out


def routes(lines: list[str]) -> list[dict]:
    out = []
    for line in lines:
        f = line.split()
        if not f:
            continue
        r: dict = {"destination": f[0], "raw": line.strip()}
        i = 1
        while i < len(f):
            if f[i] in ("via", "dev", "proto", "scope", "src", "metric", "table", "type") and i + 1 < len(f):
                r[f[i]] = f[i + 1]
                i += 2
            else:
                r.setdefault("flags", []).append(f[i])
                i += 1
        out.append(r)
    return out


def neighbors(lines: list[str]) -> list[dict]:
    out = []
    for line in lines:
        m = re.match(r"^(\S+) dev (\S+)(?: lladdr (\S+))?(?: (router))?\s*(\S+)?\s*$", line.strip())
        if m:
            out.append({"address": m[1], "device": m[2], "mac": m[3], "router": bool(m[4]), "state": m[5]})
    return out


def firewall(lines: list[str], table: str) -> list[dict]:
    """iptables -L -v -n: each chain's policy (a row with no rule) and each rule."""
    out, chain = [], None
    for line in lines:
        m = re.match(r"^Chain (\S+) \((?:policy (\S+) (\d+) packets, (\d+) bytes|(\d+) references)\)", line)
        if m:
            chain = m[1]
            if m[2]:
                out.append({"table": table, "chain": chain, "policy": m[2], "packets": m[3], "bytes": m[4]})
            continue
        f = line.split()
        if chain is None or len(f) < 8 or not f[0].isdigit() and not re.match(r"^\d+[KMGT]?$", f[0]):
            continue
        # pkts bytes target prot opt in out source destination [match...]; a rule with no target has none
        opt = 4 if len(f) > 4 and re.match(r"^(--|!?-f)$", f[4]) else 3 if re.match(r"^(--|!?-f)$", f[3]) else None
        if opt is None:
            continue
        target = f[2] if opt == 4 else None
        prot = f[opt - 1]
        cols = f[opt + 1:opt + 5]
        if len(cols) < 4:
            continue
        out.append({"table": table, "chain": chain, "packets": f[0], "bytes": f[1], "target": target, "protocol": prot,
                    "in": cols[0], "out": cols[1], "source": cols[2], "destination": cols[3],
                    "match": " ".join(f[opt + 5:]) or None})
    return out


def network_settings(uac_root: Path, comp: Optional[str], when: Optional[str]) -> Iterator[dict]:
    d = uac_root / "live_response" / "network"
    src = lambda n: f"live_response/network/{n}"
    if d.is_dir():
        for i in interfaces(_lines(d / "ip_addr_show.txt")):
            addrs = " ".join(a["address"] for a in i["addresses"])
            yield record(SOURCE_TOOL, "linux:interface", i, comp, src("ip_addr_show.txt"), when, "Collected",
                         summary=f"{i['name']} {i.get('state') or ''} {i.get('mac') or ''} {addrs}".strip())
        for r in routes(_lines(d / "ip_route_show.txt")):
            yield record(SOURCE_TOOL, "linux:route", r, comp, src("ip_route_show.txt"), when, "Collected", summary=f"route {r['raw']}")
        for n in neighbors(_lines(d / "ip_neighbor_show.txt")):
            yield record(SOURCE_TOOL, "linux:neighbor", n, comp, src("ip_neighbor_show.txt"), when, "Collected",
                         summary=f"neighbor {n['address']} {n['mac'] or ''} {n['state'] or ''} on {n['device']}")
        for name, table in (("iptables_-L_-v_-n.txt", "filter"), ("iptables_-t_nat_-L_-v_-n.txt", "nat")):
            for r in firewall(_lines(d / name), table):
                what = f"policy {r['policy']}" if "policy" in r else \
                    f"{r['target'] or '(no target)'} {r['protocol']} {r['source']} -> {r['destination']} {r['match'] or ''}".strip()
                yield record(SOURCE_TOOL, "linux:firewall_rule", r, comp, src(name), when, "Collected",
                             summary=f"iptables {table} {r['chain']}: {what}")
        nft = d / "nft_list_ruleset.txt"
        if nft.is_file() and read_text(nft).strip():
            text = read_text(nft)
            yield record(SOURCE_TOOL, "linux:firewall_ruleset", {"tool": "nft", "text": text, "lines": text.count("\n")},
                         comp, src(nft.name), when, "Collected", summary=f"nft list ruleset ({text.count(chr(10))} lines)")
    # the servers each interface uses, as NetworkManager has them (resolv.conf is often a link to systemd-resolved's
    # stub, a runtime file a collection doesn't hold, naming only 127.0.0.53)
    dev = None
    per: dict = {}
    for line in _lines(d / "nmcli_device_show.txt") if d.is_dir() else []:
        k, _, v = line.partition(":")
        k, v = k.strip(), v.strip()
        if k == "GENERAL.DEVICE":
            dev = v
        elif dev and re.match(r"^IP[46]\.DNS\[\d+\]$", k) and v:
            per.setdefault(dev, {"ns": [], "search": []})["ns"].append(v)
        elif dev and re.match(r"^IP4\.DOMAIN\[\d+\]$", k) and v:
            per.setdefault(dev, {"ns": [], "search": []})["search"].append(v)
    for dev_name, v in per.items():
        if not v["ns"]:
            continue
        yield record(SOURCE_TOOL, "linux:dns", {"nameservers": v["ns"], "search": v["search"], "device": dev_name,
                                                "file": "nmcli device show"}, comp, src("nmcli_device_show.txt"), when,
                     "Collected", summary=f"DNS {' '.join(v['ns'])} on {dev_name}" + (f" search {' '.join(v['search'])}" if v["search"] else ""))
    resolv = system_root(uac_root) / "etc" / "resolv.conf"
    if resolv.is_file():
        ns, search = [], []
        for line in read_text(resolv).splitlines():
            f = line.split()
            if len(f) >= 2 and f[0] == "nameserver":
                ns.append(f[1])
            elif len(f) >= 2 and f[0] in ("search", "domain"):
                search += f[1:]
        if ns or search:
            yield record(SOURCE_TOOL, "linux:dns", {"nameservers": ns, "search": search, "file": "/etc/resolv.conf"}, comp,
                         "/etc/resolv.conf", when, "Collected", summary=f"DNS {' '.join(ns)}" + (f" search {' '.join(search)}" if search else ""))


def run(uac_root: Path, comp: Optional[str]) -> Iterator[dict]:
    when = uac_info(uac_root).get("started")
    yield from packages(uac_root, comp, when)
    yield from storage(uac_root, comp, when)
    yield from containers(uac_root, comp, when)
    yield from network_settings(uac_root, comp, when)

"""The Domain controller page: Kerberos and NTLM authentication on a DC (Security 4768, 4769, 4770, 4771, 4776), read
from the host's DuckDB file with the work done in SQL (a busy DC has tens of thousands of these events).

What it looks for, with the conditions of the bundled event reference (reference/windows_event_reference.json, the
dfir-scripts site: its detections for these events):
- Kerberoasting: a service ticket (4769, success) with RC4 encryption (0x17, 0x18) for a service that isn't a
  machine account ($) or krbtgt. The reference adds TicketOptions 0x40810000 (shown, not required). A ticket whose
  service is a domain this DC logged a trust with is a referral across that trust, listed apart (RC4 when the trust
  has no AES keys): TESTDC03's 45 tickets for BASE.EXAMPLE, after a 4706 for base.example.
- Trusts created, removed or changed (4706, 4707, 4716; a forest trust's names: 4865-4867), decoded as Microsoft's
  pages for these events document TdoType, TdoDirection, TdoAttributes and EntryType. SidFilteringEnabled is left
  out: the log holds a message-string number (%%1796) whose text these pages don't give.
- AS-REP roasting: a TGT (4768, success) issued without pre-authentication (PreAuthType 0) to a user account.
- RC4 TGTs (4768, success, 0x17) for a user account: legacy clients, or a hash used as a key (overpass-the-hash).
- Account enumeration: TGT requests for unknown names (4768 status 0x6) and NTLM validation of unknown names (4776
  0xC0000064), by source.
- Failed authentication: Kerberos pre-authentication failures (4771) and TGT failures (4768), and NTLM failures
  (4776), by account and source, the code decoded; brute force: BRUTE_COUNT failures for one account within
  BRUTE_MINUTES; password spray: SPRAY_ACCOUNTS accounts failing from one source within SPRAY_MINUTES. Machine
  accounts ($) are listed apart and not flagged: their bursts of bad passwords follow password changes and rejoins
  (on the real DCs here: 6 to 13 in two seconds). Unknown names (0x6, 0xC0000064) count as enumeration, not spray.
Thresholds checked against the DCs here (TESTDC03: 28,301 TGTs, 31,861 service tickets).
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime

BRUTE_COUNT, BRUTE_MINUTES = 5, 10
SPRAY_ACCOUNTS, SPRAY_MINUTES = 5, 60
ROW_LIMIT = 500   # rows per table per host
DC_EVENTS = (4768, 4769, 4770, 4771, 4776)

# Kerberos result codes (RFC 4120, as Microsoft documents them for 4768/4771)
KERBEROS_STATUS = {
    "0x6": "unknown user (KDC_ERR_C_PRINCIPAL_UNKNOWN)", "0x7": "unknown service (KDC_ERR_S_PRINCIPAL_UNKNOWN)",
    "0x9": "no key for the account (KDC_ERR_NULL_KEY)", "0xc": "logon restriction (KDC_ERR_POLICY)",
    "0xe": "encryption type not supported (KDC_ERR_ETYPE_NOSUPP)", "0x10": "smart card logon not supported",
    "0x12": "account disabled, expired or locked out (KDC_ERR_CLIENT_REVOKED)",
    "0x17": "password expired (KDC_ERR_KEY_EXPIRED)", "0x18": "bad password (KDC_ERR_PREAUTH_FAILED)",
    "0x1f": "integrity check failed", "0x20": "ticket expired", "0x25": "clock skew too great (KRB_AP_ERR_SKEW)",
}
# NTLM (4776) and logon status codes
NTLM_STATUS = {
    "0xc0000064": "unknown user", "0xc000006a": "bad password", "0xc000006d": "bad user name or password",
    "0xc000006f": "outside logon hours", "0xc0000070": "workstation restriction", "0xc0000071": "password expired",
    "0xc0000072": "account disabled", "0xc0000193": "account expired", "0xc0000224": "must change password",
    "0xc0000234": "account locked out", "0xc0000371": "no secret for the account in the local store",
}
TRUST_EVENTS = {4706: "trust created", 4707: "trust removed", 4716: "trust changed",
                4865: "forest trust name added", 4866: "forest trust name removed", 4867: "forest trust name changed"}
TRUST_TYPE = {"1": "downlevel (Windows NT)", "2": "Active Directory", "3": "Kerberos realm (MIT)", "4": "DCE"}
TRUST_DIRECTION = {"0": "disabled", "1": "inbound (it trusts this domain)", "2": "outbound (this domain trusts it)",
                   "3": "both ways"}
TRUST_ATTRIBUTES = {0x1: "non-transitive", 0x2: "uplevel only", 0x4: "quarantined (SID filtering)",
                    0x8: "forest transitive", 0x10: "cross-organization", 0x20: "within the forest",
                    0x40: "treat as external", 0x80: "uses RC4", 0x200: "no TGT delegation", 0x400: "PIM trust"}
FOREST_ENTRY = {"0": "top-level name", "1": "top-level name exclusion", "2": "domain"}
ENCRYPTION = {"0x1": "DES-CBC-CRC", "0x3": "DES-CBC-MD5", "0x11": "AES128", "0x12": "AES256", "0x17": "RC4-HMAC",
              "0x18": "RC4-HMAC-EXP", "0xffffffff": "failed"}


def trust_attributes(value) -> str:
    """TdoAttributes (decimal in the log, or hex) as its flags' names."""
    try:
        n = int(str(value), 0)
    except ValueError:
        return str(value or "")
    names = [name for bit, name in TRUST_ATTRIBUTES.items() if n & bit]
    rest = n & ~sum(TRUST_ATTRIBUTES)
    return ", ".join(names + ([hex(rest)] if rest else [])) or "none"


def status_text(code) -> str:
    c = (code or "").lower()
    return KERBEROS_STATUS.get(c) or NTLM_STATUS.get(c) or (code or "")


def _e(key: str) -> str:
    return f"json_extract_string(data['event'], '$.Event.EventData.{key}')"


# One row per authentication event of interest, its fields picked once (a temporary table the queries below share:
# parsing the events' JSON again for each query took 7.8 s on TESTDC03)
_FIELDS = ("TargetUserName", "ServiceName", "Status", "TicketEncryptionType", "PreAuthType", "TicketOptions", "IpAddress",
           "Workstation")
_AUTH_TABLE = f"""
create or replace temporary table dc_auth as
    select host, time, doc_id, eid,
        regexp_replace(v[1], '@.*$', '') as account, v[2] as service, lower(v[3]) as status, lower(v[4]) as enc,
        v[5] as preauth, v[6] as options, nullif(regexp_replace(coalesce(v[7], ''), '^::ffff:', ''), '') as ip,
        nullif(v[8], '') as workstation
    from (
        select computer_name as host, timestamp_utc as time, doc_id, try_cast(substr(artifact_type, 15) as integer) as eid,
            -- every field from one parse of the event
            json_extract_string(data['event'], {list('$.Event.EventData.' + f for f in _FIELDS)!r}) as v
        from records
        where artifact_type in ('evtx:event_id_4768', 'evtx:event_id_4769', 'evtx:event_id_4770', 'evtx:event_id_4771',
                                'evtx:event_id_4776')
            and json_extract_string(data['event'], '$.Event.System.Channel') = 'Security')
"""
_AUTH = "with a as (select * from dc_auth)\n"


def read_dc_auth(con) -> dict:
    """{computer: {...}} for every host with Kerberos events (only a DC logs 4768/4769/4771)."""
    out: dict = defaultdict(lambda: {"counts": {}, "failures": [], "kerberoast": [], "asrep": [], "rc4_tgt": [],
                                     "enumeration": [], "spray": [], "accounts": [], "trusts": []})
    con.execute(_AUTH_TABLE)
    for host, eid, n in con.execute(_AUTH + "select host, eid, count(*) from a group by all").fetchall():
        out[host]["counts"][str(eid)] = n
    dcs = {h for h, d in out.items() if any(d["counts"].get(str(e)) for e in (4768, 4769, 4771))}
    for h in list(out):
        if h not in dcs:
            del out[h]
    if not dcs:
        return {}

    def rows(sql: str, keys: tuple, key: str) -> None:
        for r in con.execute(_AUTH + sql).fetchall():
            host, *vals = r
            if host in dcs and len(out[host][key]) < ROW_LIMIT:
                out[host][key].append(dict(zip(keys, vals)))

    # Failed authentication by account and source; the most failures within BRUTE_MINUTES of any one
    rows(f"""
        , f as (select *, case when eid = 4776 then 'NTLM' else 'Kerberos' end as protocol,
                coalesce(ip, workstation) as source from a
            where (eid in (4768, 4771) and status <> '0x0') or (eid = 4776 and status <> '0x0'))
        , w as (select *, count(*) over (partition by host, account order by time
                range between interval {BRUTE_MINUTES} minutes preceding and current row) as in_window from f)
        select host, account, protocol, source, status, count(*), min(time), max(time), max(in_window),
            ends_with(account, '$'), arg_min(doc_id, time)
        from w group by host, account, protocol, source, status order by host, count(*) desc""",
         ("account", "protocol", "source", "status", "count", "first", "last", "max_window", "machine", "doc_id"),
         "failures")
    # Kerberoasting: RC4 service tickets for user services
    rows("""
        select host, service, account, ip, options, enc, count(*), min(time), max(time), arg_min(doc_id, time)
        from a where eid = 4769 and status = '0x0' and enc in ('0x17', '0x18')
            and not ends_with(service, '$') and lower(service) <> 'krbtgt'
        group by all order by host, count(*) desc""",
         ("service", "account", "ip", "options", "enc", "count", "first", "last", "doc_id"), "kerberoast")
    rows("""
        select host, account, ip, enc, count(*), min(time), max(time), arg_min(doc_id, time)
        from a where eid = 4768 and status = '0x0' and preauth = '0' and not ends_with(account, '$')
        group by all order by host, count(*) desc""",
         ("account", "ip", "enc", "count", "first", "last", "doc_id"), "asrep")
    rows("""
        select host, account, ip, count(*), min(time), max(time), arg_min(doc_id, time)
        from a where eid = 4768 and status = '0x0' and enc = '0x17' and not ends_with(account, '$')
        group by all order by host, count(*) desc""",
         ("account", "ip", "count", "first", "last", "doc_id"), "rc4_tgt")
    rows("""
        select host, coalesce(ip, workstation) as source, case when eid = 4776 then 'NTLM' else 'Kerberos' end,
            count(*), count(distinct account), list(distinct account)[:20], min(time), max(time), arg_min(doc_id, time)
        from a where (eid = 4768 and status = '0x6') or (eid = 4776 and status = '0xc0000064')
        group by all order by host, count(*) desc""",
         ("source", "protocol", "count", "accounts", "names", "first", "last", "doc_id"), "enumeration")
    # Password spray: user accounts failing from one source, the most within SPRAY_MINUTES
    rows(f"""
        , f as (select host, time, account, coalesce(ip, workstation) as source from a
            where ((eid in (4768, 4771) and status <> '0x0') or (eid = 4776 and status <> '0x0'))
                -- unknown names are enumeration (below), not a spray of existing accounts
                and status not in ('0x6', '0xc0000064')
                and not ends_with(account, '$') and coalesce(ip, workstation) is not null)
        , w as (select f1.host, f1.source, f1.time, count(distinct f2.account) as accounts
            from f f1 join f f2 on f1.host = f2.host and f1.source = f2.source
                and f2.time between f1.time - interval {SPRAY_MINUTES} minutes and f1.time
            group by f1.host, f1.source, f1.time)
        select w.host, w.source, max(w.accounts), (select count(distinct account) from f where f.host = w.host
            and f.source = w.source), min(w.time), max(w.time)
        from w group by w.host, w.source having max(w.accounts) >= {SPRAY_ACCOUNTS} order by w.host, 3 desc""",
         ("source", "max_window", "accounts", "first", "last"), "spray")
    # Who got TGTs, from where: user accounts
    rows("""
        select host, account, count(*), count(distinct ip), list(distinct ip)[:8], min(time), max(time),
            count(*) filter (where enc = '0x17')
        from a where eid = 4768 and status = '0x0' and not ends_with(account, '$')
        group by all order by host, count(*) desc""",
         ("account", "tgts", "sources", "ips", "first", "last", "rc4"), "accounts")
    # Trusts created, removed or changed: a handful of events, read straight from the records
    fields = ("DomainName", "DomainSid", "TdoType", "TdoDirection", "TdoAttributes", "ForestRoot", "TopLevelName",
              "DnsName", "NetbiosName", "EntryType", "Flags", "SubjectUserName", "SubjectDomainName")
    rows(f"""
        select host, time, eid, v[1], v[2], v[3], v[4], v[5], v[6], v[7], v[8], v[9], v[10], v[11], v[12], v[13], doc_id
        from (select computer_name as host, timestamp_utc as time, doc_id,
                try_cast(substr(artifact_type, 15) as integer) as eid,
                json_extract_string(data['event'], {list('$.Event.EventData.' + f for f in fields)!r}) as v
            from records where artifact_type in ({", ".join(f"'evtx:event_id_{e}'" for e in TRUST_EVENTS)})
                and json_extract_string(data['event'], '$.Event.System.Channel') = 'Security')
        order by host, time""",
         ("time", "eid", "domain", "domain_sid", "type", "direction", "attributes", "forest_root", "top_level_name",
          "dns_name", "netbios_name", "entry_type", "flags", "by", "by_domain", "doc_id"), "trusts")
    return dict(out)


def dc_auth_section(recs: dict) -> dict | None:
    """The page's data for a DC (None for another host): each table, codes decoded, and the flags Start here reads."""
    d = recs.get("_dc_auth")
    if not d:
        return None
    d.setdefault("trusts", [])
    for key in ("failures", "kerberoast", "asrep", "rc4_tgt", "enumeration", "spray", "accounts", "trusts"):
        for row in d[key]:
            for k, v in row.items():
                if isinstance(v, datetime):   # DuckDB's UTC times, as the other sections write them
                    row[k] = v.strftime("%Y-%m-%dT%H:%M:%SZ")
    for f in d["failures"]:
        f["meaning"] = status_text(f["status"])
        f["brute_force"] = not f["machine"] and (f["max_window"] or 0) >= BRUTE_COUNT
    for k in d["kerberoast"]:
        k["encryption"] = ENCRYPTION.get(k["enc"], k["enc"])
    for t in d["trusts"]:
        blank = lambda v: None if v in (None, "", "-") else v
        t["change"] = TRUST_EVENTS.get(t["eid"], str(t["eid"]))
        t["domain_sid"] = None if t["domain_sid"] == "S-1-0-0" else blank(t["domain_sid"])   # a name entry's null SID
        # the domain the event is about: a trust's DomainName, a forest trust entry's DNS or top-level name
        t["name"] = blank(t["domain"]) or blank(t["dns_name"]) or blank(t["top_level_name"]) or blank(t["forest_root"])
        t["type_text"] = TRUST_TYPE.get(str(t["type"]), blank(t["type"]))
        t["direction_text"] = TRUST_DIRECTION.get(str(t["direction"]), blank(t["direction"]))
        t["attributes_text"] = trust_attributes(t["attributes"]) if blank(t["attributes"]) else None
        t["entry_text"] = FOREST_ENTRY.get(str(t["entry_type"]), blank(t["entry_type"]))
        t["by"] = "\\".join(x for x in (blank(t.pop("by_domain")), blank(t["by"])) if x) or None
    # A service ticket for a domain this DC logged a trust with is a referral across it, not Kerberoasting
    trusted = {n.lower() for t in d["trusts"] for n in (t["domain"], t["dns_name"], t["netbios_name"],
                                                         t["top_level_name"], t["forest_root"]) if n and n != "-"}
    d["trust_tickets"] = [k for k in d["kerberoast"] if (k["service"] or "").lower() in trusted]
    d["kerberoast"] = [k for k in d["kerberoast"] if (k["service"] or "").lower() not in trusted]
    for k in d["asrep"]:
        k["encryption"] = ENCRYPTION.get(k["enc"], k["enc"])
    users = [f for f in d["failures"] if not f["machine"]]
    d["summary"] = {
        "events": sum(d["counts"].values()), "failures": sum(f["count"] for f in users),
        "machine_failures": sum(f["count"] for f in d["failures"] if f["machine"]),
        "brute_force": sorted({f["account"] for f in users if f["brute_force"]}),
        "spray": [s["source"] for s in d["spray"]],
        "kerberoast_services": sorted({k["service"] for k in d["kerberoast"]}),
        "kerberoast_accounts": sorted({k["account"] for k in d["kerberoast"]}),
        "asrep": sorted({k["account"] for k in d["asrep"]}),
        "rc4_tgt": sorted({k["account"] for k in d["rc4_tgt"]}),
        "enumeration": [e["source"] for e in d["enumeration"] if e["accounts"] >= SPRAY_ACCOUNTS],
        "trusts_created": sorted({t["name"] for t in d["trusts"] if t["eid"] in (4706, 4865) and t["name"]}),
        "trusts_changed": sorted({t["name"] for t in d["trusts"] if t["eid"] not in (4706, 4865) and t["name"]}),
        "trust_tickets": sorted({k["service"] for k in d["trust_tickets"]}),
    }
    d["thresholds"] = {"brute_count": BRUTE_COUNT, "brute_minutes": BRUTE_MINUTES, "spray_accounts": SPRAY_ACCOUNTS,
                       "spray_minutes": SPRAY_MINUTES}
    return d


__all__ = ["dc_auth_section", "read_dc_auth", "status_text", "trust_attributes"]

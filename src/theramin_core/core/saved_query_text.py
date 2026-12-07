"""A saved query's text read into its name, description, parameters and SQL (reference/queries/*.sql).

Its own module, with nothing but the standard library, because the case summary uses it (case_report/ip_addresses.py)
and the summary's kept parts (case_report/summary_cache.py) are keyed on the code the summary imports: in
case_mcp.py it brought the Ask panel and the case server into that key, so editing either rebuilt every host's part.
case_mcp.py imports these names from here (its users and the tests read them there).
"""
import re

# a saved query's parameters, and how each is bound
QUERY_PARAMS = {"host": "text", "start": "time", "end": "time", "text": "text", "user": "text", "channel": "text",
                "event_id": "int"}

_QUERY_HEADER = re.compile(r"^--\s*(name|description|params):\s*(.*)$")
_QUERY_PARAM = re.compile(r"\$([a-z_]+)\b")


def parse_saved_query(text: str, name: str) -> dict:
    """{name, description, params: {name: required}, sql} from a .sql file's text; ValueError says what's wrong."""
    meta = {"name": name, "description": "", "params": ""}
    lines, key = text.splitlines(), None
    i = 0
    while i < len(lines) and lines[i].startswith("--"):
        m = _QUERY_HEADER.match(lines[i])
        if m:
            key = m[1]
            meta[key] = m[2].strip()
        elif key == "description":
            meta["description"] += " " + lines[i][2:].strip()
        i += 1
    sql = "\n".join(lines[i:]).strip()
    if not re.fullmatch(r"[a-z][a-z0-9_]*", meta["name"]):
        raise ValueError(f"name {meta['name']!r}: lowercase letters, digits and _")
    if not meta["description"]:
        raise ValueError("no '-- description:' line")
    params: dict[str, bool] = {}
    for item in filter(None, (x.strip() for x in meta["params"].split(","))):
        pname, _, flag = item.partition(" ")
        if pname not in QUERY_PARAMS:
            raise ValueError(f"parameter {pname!r}: one of {', '.join(QUERY_PARAMS)}")
        params[pname] = flag.strip() == "(required)"
    if ";" in sql:
        raise ValueError("no ';' (one statement)")
    if not re.match(r"(?i)(select|with|from)\b", sql):
        raise ValueError("the SQL must start with select, with or from")
    used = set(_QUERY_PARAM.findall(sql))
    if used - set(params):
        raise ValueError(f"${', $'.join(sorted(used - set(params)))} not in '-- params:'")
    if set(params) - used:
        raise ValueError(f"'-- params:' names {', '.join(sorted(set(params) - used))}, which the SQL doesn't use")
    return {"name": meta["name"], "description": meta["description"].strip(), "params": params, "sql": sql}

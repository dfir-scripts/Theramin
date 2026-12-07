"""The case summary's data packed for the page (render_html), and unpacked again (the page's script, unpackCase,
does the same; tests and tools reading a page's data use unpack).

Tables are where the data repeats itself: every row spells out its field names, and many columns repeat the same
texts (a task's channel, a path, a flag). Packed, a list of 8 or more objects (a table's rows) is written as its
field names once, each row as its values; a row whose fields differ from the first (one missing, another order)
says which of the table's field lists it has. A column whose values are all text (or null) and repeat is written
as its distinct texts once, each row holding a text's number. An object of 8 or more objects keyed by an id (file
history's $MFT records) is written as its ids and a packed table of its values.

Nothing is lost: each row unpacks to the same fields, in the same order, with the same values, so a row's content
-- and the flags keyed on it -- doesn't change.

Packed table:  {"\\u0000p": 1, "k": [field names], "s": [[field numbers], ...] (only when rows differ),
                "d": {"<field number>": [texts]}, "r": [[(field list number,) values], ...]}
Packed lookup: {"\\u0000p": 2, "i": [ids], "v": <packed table of the values>}
"""
from __future__ import annotations

from typing import Any

MARK = "\x00p"
MIN_ROWS = 8


def _table(rows: list) -> dict:
    keys: dict[str, int] = {}
    shapes: dict[tuple, int] = {}
    for r in rows:
        for k in r:
            keys.setdefault(k, len(keys))
        shapes.setdefault(tuple(keys[k] for k in r), len(shapes))
    names = list(keys)
    texts: dict[str, list] = {}
    index: dict[int, dict] = {}
    for k, i in keys.items():
        vals = [r[k] for r in rows if k in r and r[k] is not None]
        if vals and all(isinstance(x, str) for x in vals) and len(set(vals)) < len(vals):
            seen: dict[str, int] = {}
            for x in vals:
                seen.setdefault(x, len(seen))
            texts[str(i)] = list(seen)
            index[i] = seen
    one = len(shapes) == 1
    out_rows = []
    for r in rows:
        cells = [] if one else [shapes[tuple(keys[k] for k in r)]]
        for k, x in r.items():
            i = keys[k]
            cells.append((None if x is None else index[i][x]) if i in index else pack(x))
        out_rows.append(cells)
    out = {MARK: 1, "k": names, "d": texts, "r": out_rows}
    if not one:
        out["s"] = [list(s) for s in shapes]
    return out


def pack(v: Any) -> Any:
    if isinstance(v, dict):
        if len(v) >= MIN_ROWS and all(isinstance(x, dict) and x for x in v.values()):
            return {MARK: 2, "i": list(v), "v": _table(list(v.values()))}
        return {k: pack(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        v = list(v)
        if len(v) >= MIN_ROWS and all(isinstance(x, dict) and x for x in v):
            return _table(v)
        return [pack(x) for x in v]
    return v


def _rows(t: dict) -> list:
    names, texts, shapes = t["k"], t["d"], t.get("s")
    lookup = [texts.get(str(i)) for i in range(len(names))]
    out = []
    for row in t["r"]:
        if shapes is None:
            fields, cells = range(len(names)), row
        else:
            fields, cells = shapes[row[0]], row[1:]
        obj = {}
        for i, x in zip(fields, cells):
            words = lookup[i]
            obj[names[i]] = (None if x is None else words[x]) if words is not None else unpack(x)
        out.append(obj)
    return out


def unpack(v: Any) -> Any:
    if isinstance(v, list):
        return [unpack(x) for x in v]
    if isinstance(v, dict):
        kind = v.get(MARK)
        if kind == 1 and {"k", "d", "r"} <= set(v) <= {MARK, "k", "d", "r", "s"}:
            return _rows(v)
        if kind == 2 and set(v) == {MARK, "i", "v"}:
            return dict(zip(v["i"], _rows(v["v"])))
        return {k: unpack(x) for k, x in v.items()}
    return v

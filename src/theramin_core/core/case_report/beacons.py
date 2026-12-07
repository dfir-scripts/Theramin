"""Beaconing in network logs: connections from one source to one destination at regular intervals.

The score is RITA v5's (Active Countermeasures, github.com/activecm/rita, analysis/beacons.go, read 2026-12-05), four
parts of equal weight (default_config.hjson: 0.25 each), each from 0 to 1:

- timestamp: the intervals between a pair's connections, sorted, the leading zeros dropped. Bowley skewness
  (Q1 + Q3 - 2 Q2) / (Q3 - Q1), taken as 0 unless Q3 - Q1 >= 10 and the median differs from both quartiles, scores
  1 - |skew|; the median absolute deviation scores (median - MAD) / median (1 when the median is under 1). Their mean.
  At least 4 times and 3 intervals over 0.
- data size: the same over the bytes of each connection (0 for the MAD part when the median is under 1).
- histogram: the window cut into 24 bars, each the number of connections in it. The coefficient of variation of the
  24 bars (population standard deviation over the mean) scores 1 - cv (0 over 1); with 11 bars or more in use, the
  bimodal fit (bars grouped by height in steps of 5% of the tallest; the two largest groups over the bars in use less
  one) may score higher. The larger of the two.
- duration: with 6 bars or more in use, the larger of coverage (the pair's first to last connection over the window)
  and consistency (the longest run of bars in use, wrapping around, over 12). Else 0.

Quartiles and medians are montanaflynn/stats': Q1 and Q3 the medians of the halves, without the middle value when
the count is odd. RITA scores one window of 24 hours at a time; here each UTC day is one window, from the day's first
to its last connection or web request in the host's logs (what the logs cover of it). RITA's data size is the source's bytes per
connection; here it is the bytes each log gives (sent, received or a total). A pair is scored from 4 distinct times,
as RITA's unique_connection_threshold. Scores of 0.7 and up are listed (RITA's "low" threshold; 0.9 "medium").
"""
from __future__ import annotations

import math
from typing import Any, Iterable, Optional

LIST_FROM = 0.7
MIN_TIMES = 4
MAX_PAIRS = 200


def _median(v: list) -> float:
    s = sorted(v)
    n = len(s)
    if not n:
        return 0.0
    return float(s[n // 2]) if n % 2 else (s[n // 2 - 1] + s[n // 2]) / 2


def quartiles(v: list) -> tuple[float, float, float]:
    """montanaflynn/stats Quartile: Q1, Q2, Q3; the halves leave the middle value out when the count is odd."""
    s = sorted(v)
    n = len(s)
    c1 = c2 = n // 2
    if n % 2:
        c1, c2 = (n - 1) // 2, (n - 1) // 2 + 1
    return _median(s[:c1]), _median(s), _median(s[c2:])


def _r3(x: float) -> float:
    return math.floor(x * 1000 + 0.5) / 1000   # Go's math.Round for the non-negative scores here


def statistical_score(values: list, default_mad: float) -> float:
    """calculateStatisticalScore: the mean of the Bowley skewness score and the MAD score, to 3 decimals."""
    q1, q2, q3 = quartiles(values)
    num, den = q1 + q3 - 2 * q2, q3 - q1
    skew = num / den if den >= 10 and q2 != q1 and q2 != q3 else 0.0
    skew_score = 1.0 - abs(skew)
    median = _median(values)
    mad = _median([abs(x - median) for x in values])
    mad_score = default_mad
    if median >= 1:
        mad_score = (median - mad) / median
        if mad_score < 0 or math.isnan(mad_score):
            mad_score = 0.0
    return _r3((skew_score + mad_score) / 2)


def timestamp_score(times: list[int]) -> Optional[tuple[float, float]]:
    """(score, the median interval in seconds), or None with under 4 times or 3 intervals over 0."""
    ts = sorted(times)
    if len(ts) < 4:
        return None
    deltas = sorted(ts[i + 1] - ts[i] for i in range(len(ts) - 1))
    if sum(1 for d in deltas if d > 0) < 3:
        return None
    first = next(i for i, d in enumerate(deltas) if d > 0)
    scored = deltas[first:]
    return statistical_score(scored, 1.0), _median(scored)


def histogram(times: Iterable[int], start: float, end: float, n: int = 24) -> list[int]:
    """createHistogram: n bars between start and end, each the number of times in it (the end in the last)."""
    out = [0] * n
    step = (end - start) / n
    for t in times:
        i = int((t - start) // step) if step > 0 else 0
        out[min(max(i, 0), n - 1)] += 1
    return out


def longest_run(bars: list[int]) -> int:
    """The longest run of bars in use, wrapping around the end, at most the number of bars."""
    used = [b > 0 for b in bars]
    if all(used):
        return len(bars)
    best = run = 0
    for u in used + used:
        run = run + 1 if u else 0
        best = max(best, run)
    return min(best, len(bars))


def histogram_score(bars: list[int]) -> float:
    total = sum(bars)
    if total <= 0:
        return 0.0
    mean = total / len(bars)
    sd = math.sqrt(sum((b - mean) ** 2 for b in bars) / len(bars))
    cv = sd / abs(mean)
    cv_score = 0.0 if cv > 1.0 else min(1.0, _r3(1.0 - cv))
    in_use = sum(1 for b in bars if b > 0)
    bimodal = 0.0
    if in_use >= 11:
        size = math.ceil(max(bars) * 0.05)
        groups: dict[int, int] = {}
        for b in bars:
            if b > 0:
                key = int(math.floor(b / size) * size)
                groups[key] = groups.get(key, 0) + 1
        top = sorted(groups.values(), reverse=True) + [0]
        bimodal = min(1.0, _r3((top[0] + top[1]) / max(in_use - 1, 1)))
    return max(cv_score, bimodal)


def _ceil3(x: float) -> float:
    return math.ceil(x * 1000) / 1000


def duration_score(times: list[int], bars: list[int], start: float, end: float) -> float:
    if sum(1 for b in bars if b > 0) < 6:
        return 0.0
    coverage = min(1.0, _ceil3((max(times) - min(times)) / (end - start))) if end > start else 0.0
    consistency = min(1.0, _ceil3(longest_run(bars) / 12))
    return max(coverage, consistency)


def score(times: list[int], sizes: list[int], start: float, end: float) -> Optional[dict]:
    """The four parts and their mean for one pair in one window, or None when it has too few times to score."""
    if len(set(times)) < MIN_TIMES:
        return None
    ts = timestamp_score(times)
    if ts is None:
        return None
    ds = statistical_score(sorted(sizes), 0.0) if len(sizes) >= 3 else 0.0
    bars = histogram(times, start, end)
    hist = histogram_score(bars)
    dur = duration_score(times, bars, start, end)
    return {"score": _r3((ts[0] + ds + hist + dur) / 4), "timestamp": ts[0], "data_size": ds, "histogram": hist,
            "duration": dur, "interval": ts[1], "hours": sum(1 for b in bars if b > 0)}


SUMMARY = "netlog:connection_summary"


def find(con: Any, base: str, params: list, src: str, dst: str, port: str, size: str, when: str) -> list[dict]:
    """Every source -> destination (and port) pair of the records `base` selects, scored per UTC day; those at
    LIST_FROM or more, the best first (at most MAX_PAIRS). base: "from records where ..."; the others SQL expressions.
    An hourly summary (th_log_load.py --connections summary) counts as the connections in its data.times and
    data.sizes, so a source loaded either way scores the same."""
    t_list = "from_json(data['times'], '[\"BIGINT\"]')"
    s_list = "from_json(data['sizes'], '[\"BIGINT\"]')"
    ev = (f"with ev as (select epoch(timestamp_utc)::bigint as t, {src} as src, {dst} as dst, {port} as port, "
          f"{size} as size {base} and artifact_type <> '{SUMMARY}' and timestamp_utc is not null "
          f"union all select unnest({t_list}) as t, {src} as src, {dst} as dst, {port} as port, "   # unnested side by side
          f"unnest({s_list}) as size {base} and artifact_type = '{SUMMARY}'), "
          f"d as (select *, cast(to_timestamp(t) at time zone 'UTC' as date) as day from ev) ")
    window = {d: (lo, hi) for d, lo, hi in con.execute(f"{ev} select day, min(t), max(t) from d group by 1", params + params).fetchall()}
    iso = "strftime(to_timestamp({}) at time zone 'UTC', '%Y-%m-%dT%H:%M:%SZ')"
    rows = con.execute(
        f"{ev} select day, src, dst, port, count(*) as n, list(t order by t) as times, list(size order by t) as sizes, "
        f"{iso.format('min(t)')} as first, {iso.format('max(t)')} as last from d "
        f"where src is not null and dst is not null "
        f"group by 1, 2, 3, 4 having count(distinct t) >= {MIN_TIMES} and count(*) < 86400", params + params).fetchall()
    out = []
    for day, s, d, p, n, times, sizes, first, last in rows:
        lo, hi = window.get(day, (None, None))
        if lo is None:
            continue
        r = score(times, [int(x or 0) for x in sizes], float(lo), float(hi))
        if r and r["score"] >= LIST_FROM:
            out.append({"day": str(day), "src": s, "dst": d, "port": p, "count": n, "first": first, "last": last, **r})
    out.sort(key=lambda r: (-r["score"], -r["count"]))
    return out[:MAX_PAIRS]

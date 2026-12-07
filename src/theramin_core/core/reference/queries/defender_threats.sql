-- description: Microsoft Defender detections summed up, one row per threat and host, most detected first: how
--   many detections (1116) and actions on them (1117), first and last time, severity and category, how many paths
--   and processes, up to three of each, the accounts, and the first detection's record. A short list where
--   defender_detections lists every event: start here, then defender_detections (with start/end) for one threat.
-- params: host, start, end
with e as (
    select doc_id, computer_name as host, timestamp_utc as time, artifact_type,
        json_extract(data['event'], '$.Event.EventData') as d
    from records
    where artifact_type in ('evtx:event_id_1116', 'evtx:event_id_1117')
        and json_extract_string(data['event'], '$.Event.System.Channel') = 'Microsoft-Windows-Windows Defender/Operational'
        and ($host is null or computer_name = $host)
        and ($start is null or timestamp_utc >= $start)
        and ($end is null or timestamp_utc <= $end)),
f as (
    select doc_id, host, time, artifact_type,
        json_extract_string(d, '$."Threat Name"') as threat,
        json_extract_string(d, '$."Severity Name"') as severity,
        json_extract_string(d, '$."Category Name"') as category,
        json_extract_string(d, '$.Path') as path,
        json_extract_string(d, '$."Process Name"') as process,
        json_extract_string(d, '$."Detection User"') as detection_user
    from e)
select threat, host,
    count(*) filter (where artifact_type = 'evtx:event_id_1116') as detections,
    count(*) filter (where artifact_type = 'evtx:event_id_1117') as actions,
    min(time) as first_seen, max(time) as last_seen,
    string_agg(distinct severity, ', ') as severity,
    string_agg(distinct category, ', ') as category,
    count(distinct path) as paths,
    list(distinct path order by path)[1:3] as example_paths,
    count(distinct process) as processes,
    list(distinct process order by process)[1:3] as example_processes,
    string_agg(distinct detection_user, ', ') as accounts,
    arg_min(doc_id, (artifact_type <> 'evtx:event_id_1116', time, doc_id)) as doc_id
from f
group by threat, host
order by detections desc, first_seen, threat

-- description: Microsoft Defender detections (1116) and the actions taken on them (1117): threat, severity,
--   category, the path or command line detected, the user. 1117 a few seconds after a 1116 with the same
--   detection_id is Defender acting on that detection.
-- params: host, start, end
with e as (
    select doc_id, computer_name as host, timestamp_utc as time, artifact_type,
        json_extract(data['event'], '$.Event.EventData') as d
    from records
    where artifact_type in ('evtx:event_id_1116', 'evtx:event_id_1117')
        and json_extract_string(data['event'], '$.Event.System.Channel') = 'Microsoft-Windows-Windows Defender/Operational'
        and ($host is null or computer_name = $host)
        and ($start is null or timestamp_utc >= $start)
        and ($end is null or timestamp_utc <= $end))
select time, host, replace(artifact_type, 'evtx:event_id_', '') as event_id,
    json_extract_string(d, '$."Threat Name"') as threat,
    json_extract_string(d, '$."Severity Name"') as severity,
    json_extract_string(d, '$."Category Name"') as category,
    json_extract_string(d, '$.Path') as path,
    json_extract_string(d, '$."Detection User"') as detection_user,
    json_extract_string(d, '$."Process Name"') as process,
    json_extract_string(d, '$."Detection Time"') as detection_time,
    json_extract_string(d, '$."Detection ID"') as detection_id,
    doc_id
from e order by time, doc_id

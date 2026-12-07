-- description: When scheduled tasks ran (TaskScheduler/Operational 200 action started, 201 action completed with
--   its result code), grouped by task and the program it ran (action), with counts, first and last time and one
--   record. text: a substring of the task name or action.
-- params: host, start, end, text
with e as (
    select doc_id, computer_name as host, timestamp_utc as time, replace(artifact_type, 'evtx:event_id_', '') as event_id,
        json_extract(data['event'], '$.Event.EventData') as d
    from records
    where artifact_type in ('evtx:event_id_200', 'evtx:event_id_201')
        and json_extract_string(data['event'], '$.Event.System.Channel') = 'Microsoft-Windows-TaskScheduler/Operational'
        and ($host is null or computer_name = $host)
        and ($start is null or timestamp_utc >= $start)
        and ($end is null or timestamp_utc <= $end)),
f as (
    select host, time, doc_id, event_id, json_extract_string(d, '$.TaskName') as task_name,
        json_extract_string(d, '$.ActionName') as action, json_extract_string(d, '$.ResultCode') as result_code
    from e)
select host, task_name, action, count(*) filter (where event_id = '200') as started,
    count(*) filter (where event_id = '201') as completed,
    list(distinct result_code order by result_code) filter (where result_code is not null) as result_codes,
    min(time) as first, max(time) as last, arg_min(doc_id, time) as first_doc_id
from f
where $text is null or contains(lower(coalesce(task_name, '') || ' ' || coalesce(action, '')), lower($text))
group by all
order by host, first

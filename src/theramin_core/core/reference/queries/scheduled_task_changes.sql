-- description: Scheduled tasks created, changed or deleted, from the event logs: Security 4698 created, 4699
--   deleted, 4702 updated (with the task's XML: its actions) and TaskScheduler/Operational 106 registered, 140
--   updated, 141 deleted, with the account. For what each task runs now see scheduled_tasks; for when they ran,
--   scheduled_task_runs. text: a substring of the task name or XML.
-- params: host, start, end, text
with e as (
    select doc_id, computer_name as host, timestamp_utc as time, replace(artifact_type, 'evtx:event_id_', '') as event_id,
        json_extract_string(data['event'], '$.Event.System.Channel') as channel,
        json_extract(data['event'], '$.Event.EventData') as d
    from records
    where list_contains(['evtx:event_id_4698', 'evtx:event_id_4699', 'evtx:event_id_4702', 'evtx:event_id_106',
                         'evtx:event_id_140', 'evtx:event_id_141'], artifact_type)
        and ($host is null or computer_name = $host)
        and ($start is null or timestamp_utc >= $start)
        and ($end is null or timestamp_utc <= $end)),
f as (
    select time, host, channel || ' ' || event_id as event,
        case event_id when '4698' then 'created' when '106' then 'registered' when '4699' then 'deleted'
            when '141' then 'deleted' else 'updated' end as change,
        json_extract_string(d, '$.TaskName') as task_name,
        coalesce(nullif(concat_ws('\', nullif(json_extract_string(d, '$.SubjectDomainName'), ''),
                                  json_extract_string(d, '$.SubjectUserName')), ''),
                 json_extract_string(d, '$.UserContext'), json_extract_string(d, '$.UserName')) as account,
        coalesce(json_extract_string(d, '$.TaskContent'), json_extract_string(d, '$.TaskContentNew')) as task_xml,
        doc_id
    from e
    where (channel = 'Security' and event_id in ('4698', '4699', '4702'))
        or (channel = 'Microsoft-Windows-TaskScheduler/Operational' and event_id in ('106', '140', '141')))
select * from f
where $text is null or contains(lower(task_name || ' ' || coalesce(task_xml, '')), lower($text))
order by time, doc_id

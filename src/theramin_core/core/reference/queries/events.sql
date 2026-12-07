-- description: Windows event log records of one channel (and event ID), each with its fields decoded
--   (EventData, or UserData for events that use it). Channel names as in the records: Security, System,
--   Microsoft-Windows-Sysmon/Operational, Microsoft-Windows-TerminalServices-LocalSessionManager/Operational ...;
--   the part after "Microsoft-Windows-" is enough (Windows Defender/Operational, as Hayabusa writes it).
--   text: a substring anywhere in the fields.
-- params: channel (required), event_id, host, start, end, text
with e as (
    select doc_id, computer_name as host, timestamp_utc as time,
        coalesce(json_extract_string(data['event'], '$.Event.System.EventID."#text"'),
                 json_extract_string(data['event'], '$.Event.System.EventID')) as event_id,
        json_extract_string(data['event'], '$.Event.System.Provider."#attributes".Name') as provider,
        json_extract_string(data['event'], '$.Event.System.EventRecordID') as record_id,
        coalesce(json_extract(data['event'], '$.Event.EventData'), json_extract(data['event'], '$.Event.UserData')) as fields
    from records
    where artifact_type like 'evtx:event_id_%'
        and ($event_id is null or artifact_type = 'evtx:event_id_' || $event_id)
        and (lower(json_extract_string(data['event'], '$.Event.System.Channel')) = lower($channel)
             or ends_with(lower(json_extract_string(data['event'], '$.Event.System.Channel')), '-' || lower($channel)))
        and ($host is null or computer_name = $host)
        and ($start is null or timestamp_utc >= $start)
        and ($end is null or timestamp_utc <= $end))
select time, host, event_id, provider, record_id, fields, doc_id from e
where $text is null or contains(lower(cast(fields as varchar)), lower($text))
order by time, doc_id

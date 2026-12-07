-- description: PowerShell that ran, oldest first: script blocks (PowerShell/Operational 4104; a long script comes
--   in parts, part n of total), engine starts with their host application, i.e. the powershell command line
--   (Windows PowerShell 400), and PSReadLine console history (powershell:history_command: no time per command,
--   the file's own time). text: a substring of the script or command.
-- params: host, start, end, text
with e as (
    select doc_id, computer_name as host, timestamp_utc as time, artifact_type, "user", data,
        json_extract_string(data['event'], '$.Event.System.Channel') as channel
    from records
    where artifact_type in ('evtx:event_id_4104', 'evtx:event_id_400', 'powershell:history_command')
        and ($host is null or computer_name = $host)
        and ($start is null or timestamp_utc >= $start)
        and ($end is null or timestamp_utc <= $end)),
f as (
    select time, host, '4104 script block' as source,
        json_extract_string(data['event'], '$.Event.EventData.ScriptBlockText') as script,
        json_extract_string(data['event'], '$.Event.EventData.Path') as script_path,
        json_extract_string(data['event'], '$.Event.EventData.MessageNumber') || ' of ' ||
            json_extract_string(data['event'], '$.Event.EventData.MessageTotal') as part,
        json_extract_string(data['event'], '$.Event.EventData.ScriptBlockId') as script_block_id,
        null as "user", doc_id
    from e where artifact_type = 'evtx:event_id_4104' and channel = 'Microsoft-Windows-PowerShell/Operational'
    union all
    select time, host, '400 engine start',
        regexp_extract(json_extract_string(data['event'], '$.Event.EventData.Data."#text"[2]'), 'HostApplication=([^\r\n]*)', 1),
        null, null, null, null, doc_id
    from e where artifact_type = 'evtx:event_id_400' and channel = 'Windows PowerShell'
    union all
    select time, host, 'console history', json_extract_string(data['command'], '$'), null, null, null, "user", doc_id
    from e where artifact_type = 'powershell:history_command')
select * from f
where $text is null or contains(lower(script), lower($text))
order by time nulls last, doc_id

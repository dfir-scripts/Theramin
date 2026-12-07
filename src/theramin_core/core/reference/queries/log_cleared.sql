-- description: Event logs cleared: the Security log (Security 1102) and any other log (System 104, naming the log),
--   with the account that cleared it. Both come from the Microsoft-Windows-Eventlog provider; a log cleared with
--   wevtutil or Clear-EventLog leaves these too.
-- params: host, start, end
with e as (
    select doc_id, computer_name as host, timestamp_utc as time, artifact_type,
        json_extract(data['event'], '$.Event.UserData.LogFileCleared') as c
    from records
    where ((artifact_type = 'evtx:event_id_1102' and json_extract_string(data['event'], '$.Event.System.Channel') = 'Security')
        or (artifact_type = 'evtx:event_id_104' and json_extract_string(data['event'], '$.Event.System.Channel') = 'System'))
        and json_extract_string(data['event'], '$.Event.System.Provider."#attributes".Name') = 'Microsoft-Windows-Eventlog'
        and ($host is null or computer_name = $host)
        and ($start is null or timestamp_utc >= $start)
        and ($end is null or timestamp_utc <= $end))
select time, host, replace(artifact_type, 'evtx:event_id_', '') as event_id,
    case artifact_type when 'evtx:event_id_1102' then 'Security' else json_extract_string(c, '$.Channel') end as log_cleared,
    concat_ws('\', nullif(json_extract_string(c, '$.SubjectDomainName'), ''), json_extract_string(c, '$.SubjectUserName')) as account,
    json_extract_string(c, '$.SubjectUserSid') as account_sid,
    doc_id
from e order by time, doc_id

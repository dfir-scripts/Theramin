-- description: Processes started, from Security 4688 (needs process-creation auditing; the command line only
--   when its policy is on) and Sysmon 1: the program, command line, parent, user and (Sysmon) hashes, oldest
--   first. text: a substring of the program, command line or parent; user: of the account.
-- params: host, start, end, text, user
with e as (
    select doc_id, computer_name as host, timestamp_utc as time, artifact_type,
        json_extract_string(data['event'], '$.Event.System.Channel') as channel,
        json_extract(data['event'], '$.Event.EventData') as d
    from records
    where artifact_type in ('evtx:event_id_4688', 'evtx:event_id_1')
        and ($host is null or computer_name = $host)
        and ($start is null or timestamp_utc >= $start)
        and ($end is null or timestamp_utc <= $end)),
f as (
    select time, host, 'Security 4688' as source,
        json_extract_string(d, '$.NewProcessName') as program,
        json_extract_string(d, '$.CommandLine') as command_line,
        json_extract_string(d, '$.ParentProcessName') as parent,
        concat_ws('\', nullif(json_extract_string(d, '$.SubjectDomainName'), ''), json_extract_string(d, '$.SubjectUserName')) as account,
        null as hashes, doc_id
    from e where artifact_type = 'evtx:event_id_4688' and channel = 'Security'
    union all
    select time, host, 'Sysmon 1', json_extract_string(d, '$.Image'), json_extract_string(d, '$.CommandLine'),
        json_extract_string(d, '$.ParentImage'), json_extract_string(d, '$.User'), json_extract_string(d, '$.Hashes'), doc_id
    from e where artifact_type = 'evtx:event_id_1' and channel = 'Microsoft-Windows-Sysmon/Operational')
select * from f
where ($text is null or contains(lower(coalesce(program, '') || ' ' || coalesce(command_line, '') || ' ' || coalesce(parent, '')), lower($text)))
    and ($user is null or contains(lower(account), lower($user)))
order by time, doc_id

-- description: Processes started, stacked (what dfir-scripts' newprocesscount.sh counted from Security 4688, with
--   Sysmon 1 too): per host, program, parent and account, how many starts, how many different command lines and
--   logon sessions, first and last time, the first command line and one record; the rarest first, since a
--   program run once from an odd parent is what stacking is for. The account is 4688's subject (who started it)
--   or Sysmon's User. text: a substring of the program, parent or a command line; user: of the account.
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
        json_extract_string(d, '$.SubjectLogonId') as logon_id, doc_id
    from e where artifact_type = 'evtx:event_id_4688' and channel = 'Security'
    union all
    select time, host, 'Sysmon 1', json_extract_string(d, '$.Image'), json_extract_string(d, '$.CommandLine'),
        json_extract_string(d, '$.ParentImage'), json_extract_string(d, '$.User'), json_extract_string(d, '$.LogonId'),
        doc_id
    from e where artifact_type = 'evtx:event_id_1' and channel = 'Microsoft-Windows-Sysmon/Operational')
select host, program, parent, account, string_agg(distinct source, ', ' order by source) as sources,
    count(*) as starts, count(distinct command_line) as command_lines, count(distinct logon_id) as logon_sessions,
    min(time) as first, max(time) as last, arg_min(command_line, time) as first_command_line,
    arg_min(doc_id, time) as first_doc_id
from f
where ($user is null or contains(lower(account), lower($user)))
group by host, program, parent, account
having $text is null
    or contains(lower(coalesce(program, '') || ' ' || coalesce(parent, '') || ' '
                      || coalesce(string_agg(command_line, ' '), '')), lower($text))
order by host, starts, first

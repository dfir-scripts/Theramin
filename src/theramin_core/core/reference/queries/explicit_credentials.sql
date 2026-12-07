-- description: Logons with explicit credentials (Security 4648: runas, a mapped drive or tool given another
--   account's password): who used whose credentials, to which server, from which process; counts and one record.
--   user: a substring of either account; text: of the process.
-- params: host, start, end, user, text
with e as (
    select doc_id, computer_name as host, timestamp_utc as time, json_extract(data['event'], '$.Event.EventData') as d
    from records
    where artifact_type = 'evtx:event_id_4648'
        and json_extract_string(data['event'], '$.Event.System.Channel') = 'Security'
        and ($host is null or computer_name = $host)
        and ($start is null or timestamp_utc >= $start)
        and ($end is null or timestamp_utc <= $end)),
f as (
    select host, time, doc_id,
        concat_ws('\', nullif(json_extract_string(d, '$.SubjectDomainName'), ''), json_extract_string(d, '$.SubjectUserName')) as subject_account,
        concat_ws('\', nullif(json_extract_string(d, '$.TargetDomainName'), ''), json_extract_string(d, '$.TargetUserName')) as credentials_of,
        json_extract_string(d, '$.TargetServerName') as target_server,
        json_extract_string(d, '$.IpAddress') as ip_address,
        json_extract_string(d, '$.ProcessName') as process
    from e)
select host, subject_account, credentials_of, target_server, ip_address, process, count(*) as events,
    min(time) as first, max(time) as last, arg_min(doc_id, time) as first_doc_id
from f
where ($user is null or contains(lower(subject_account), lower($user)) or contains(lower(credentials_of), lower($user)))
    and ($text is null or contains(lower(process), lower($text)))
group by all
order by host, first

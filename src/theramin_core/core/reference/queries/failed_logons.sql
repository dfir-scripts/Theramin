-- description: Failed logons (Security 4625) grouped by account, logon type, source address and the failure
--   status, with counts, first and last time and one record. Status/SubStatus: 0xc000006a wrong password,
--   0xc0000064 no such user, 0xc0000234 locked out, 0xc0000072 disabled, 0xc000006f outside logon hours.
--   user: a substring of the account name.
-- params: host, start, end, user
with e as (
    select doc_id, computer_name as host, timestamp_utc as time, json_extract(data['event'], '$.Event.EventData') as d
    from records
    where artifact_type = 'evtx:event_id_4625'
        and json_extract_string(data['event'], '$.Event.System.Channel') = 'Security'
        and ($host is null or computer_name = $host)
        and ($start is null or timestamp_utc >= $start)
        and ($end is null or timestamp_utc <= $end)),
f as (
    select host, time, doc_id,
        concat_ws('\', nullif(json_extract_string(d, '$.TargetDomainName'), ''), json_extract_string(d, '$.TargetUserName')) as account,
        json_extract_string(d, '$.LogonType') as logon_type,
        json_extract_string(d, '$.IpAddress') as source_ip,
        json_extract_string(d, '$.WorkstationName') as workstation,
        json_extract_string(d, '$.Status') as status,
        json_extract_string(d, '$.SubStatus') as sub_status,
        json_extract_string(d, '$.ProcessName') as process
    from e)
select host, account, logon_type, source_ip, workstation, status, sub_status, process, count(*) as failures,
    min(time) as first, max(time) as last, arg_min(doc_id, time) as first_doc_id
from f
where $user is null or contains(lower(account), lower($user))
group by all
order by host, first

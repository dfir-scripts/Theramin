-- description: Successful logons (Security 4624) grouped by account, logon type, source address and workstation,
--   with counts, first and last time and one record. Logon types: 2 interactive, 3 network, 4 batch, 5 service,
--   7 unlock, 8 network cleartext, 9 new credentials (runas /netonly), 10 RemoteInteractive (RDP), 11 cached.
--   user: a substring of the account name.
-- params: host, start, end, user
with e as (
    select doc_id, computer_name as host, timestamp_utc as time, json_extract(data['event'], '$.Event.EventData') as d
    from records
    where artifact_type = 'evtx:event_id_4624'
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
        json_extract_string(d, '$.AuthenticationPackageName') as auth_package,
        json_extract_string(d, '$.LogonProcessName') as logon_process
    from e)
select host, account, logon_type, source_ip, workstation, auth_package, logon_process, count(*) as logons,
    min(time) as first, max(time) as last, arg_min(doc_id, time) as first_doc_id
from f
where $user is null or contains(lower(account), lower($user))
group by all
order by host, first

-- description: Domain controller: failed Kerberos and NTLM authentication (Security 4771 pre-authentication failed,
--   4768 TGT failed, 4776 NTLM validation failed) by account, source and failure code, with counts, first and last
--   time and one record. Codes: 0x18 bad password, 0x6 unknown user, 0x12 disabled, expired or locked out, 0x25 clock
--   skew, 0xc000006a bad password, 0xc0000064 unknown user, 0xc0000234 locked out. Many accounts from one source:
--   password spray. Many failures for one account: brute force. Machine accounts (ending in $) fail in bursts after
--   password changes. user: a substring of the account name.
-- params: host, start, end, user
with e as (
    select doc_id, computer_name as host, timestamp_utc as time, artifact_type,
        json_extract(data['event'], '$.Event.EventData') as d
    from records
    where artifact_type in ('evtx:event_id_4768', 'evtx:event_id_4771', 'evtx:event_id_4776')
        and json_extract_string(data['event'], '$.Event.System.Channel') = 'Security'
        and ($host is null or computer_name = $host)
        and ($start is null or timestamp_utc >= $start)
        and ($end is null or timestamp_utc <= $end)),
f as (
    select host, time, doc_id,
        case when artifact_type = 'evtx:event_id_4776' then 'NTLM' else 'Kerberos' end as protocol,
        regexp_replace(json_extract_string(d, '$.TargetUserName'), '@.*$', '') as account,
        coalesce(nullif(regexp_replace(coalesce(json_extract_string(d, '$.IpAddress'), ''), '^::ffff:', ''), ''),
                 nullif(json_extract_string(d, '$.Workstation'), '')) as source,
        lower(json_extract_string(d, '$.Status')) as status
    from e)
select host, account, protocol, source, status, count(*) as failures, min(time) as first, max(time) as last,
    arg_min(doc_id, time) as first_doc_id
from f
where status <> '0x0' and ($user is null or contains(lower(account), lower($user)))
group by all
order by host, failures desc

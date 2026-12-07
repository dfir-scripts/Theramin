-- description: Domain controller: TGTs (Security 4768, success) issued without Kerberos pre-authentication
--   (PreAuthType 0) to user accounts, the AS-REP roasting pattern: by account and address, with the encryption type,
--   counts, first and last time and one record. An account with "Do not require Kerberos preauthentication" set
--   gives these legitimately (rare). user: a substring of the account name.
-- params: host, start, end, user
with e as (
    select doc_id, computer_name as host, timestamp_utc as time, json_extract(data['event'], '$.Event.EventData') as d
    from records
    where artifact_type = 'evtx:event_id_4768'
        and json_extract_string(data['event'], '$.Event.System.Channel') = 'Security'
        and ($host is null or computer_name = $host)
        and ($start is null or timestamp_utc >= $start)
        and ($end is null or timestamp_utc <= $end)),
f as (
    select host, time, doc_id, json_extract_string(d, '$.TargetUserName') as account,
        regexp_replace(coalesce(json_extract_string(d, '$.IpAddress'), ''), '^::ffff:', '') as source_ip,
        lower(json_extract_string(d, '$.TicketEncryptionType')) as encryption,
        json_extract_string(d, '$.PreAuthType') as preauth_type, lower(json_extract_string(d, '$.Status')) as status
    from e)
select host, account, source_ip, encryption, count(*) as tgts, min(time) as first, max(time) as last,
    arg_min(doc_id, time) as first_doc_id
from f
where status = '0x0' and preauth_type = '0' and not ends_with(account, '$')
    and ($user is null or contains(lower(account), lower($user)))
group by all
order by host, tgts desc

-- description: Domain controller: who got Kerberos TGTs (Security 4768, success) from where: by account and source
--   address, with the encryption type (0x12 AES256, 0x11 AES128, 0x17 RC4), counts, first and last time and one
--   record. An account seen from an unexpected address, or an RC4 TGT for a user, is worth a look. Machine accounts
--   (ending in $) are left out unless user names one (contains $). user: a substring of the account name.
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
        lower(json_extract_string(d, '$.TicketEncryptionType')) as encryption, lower(json_extract_string(d, '$.Status')) as status
    from e)
select host, account, source_ip, encryption, count(*) as tgts, min(time) as first, max(time) as last,
    arg_min(doc_id, time) as first_doc_id
from f
where status = '0x0' and (contains(coalesce($user, ''), '$') or not ends_with(account, '$'))
    and ($user is null or contains(lower(account), lower($user)))
group by all
order by host, account, first

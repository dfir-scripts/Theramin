-- description: Domain controller: Kerberos service tickets (Security 4769) issued with RC4 encryption (0x17, 0x18) for
--   services that aren't machine accounts or krbtgt, the Kerberoasting pattern: by service, requesting account and
--   address, with ticket options (0x40810000 in the bundled reference's rule), counts, first and last time and one
--   record. Legacy systems that only speak RC4 request these too. user: a substring of the requesting account.
-- params: host, start, end, user
with e as (
    select doc_id, computer_name as host, timestamp_utc as time, json_extract(data['event'], '$.Event.EventData') as d
    from records
    where artifact_type = 'evtx:event_id_4769'
        and json_extract_string(data['event'], '$.Event.System.Channel') = 'Security'
        and ($host is null or computer_name = $host)
        and ($start is null or timestamp_utc >= $start)
        and ($end is null or timestamp_utc <= $end)),
f as (
    select host, time, doc_id, json_extract_string(d, '$.ServiceName') as service,
        regexp_replace(json_extract_string(d, '$.TargetUserName'), '@.*$', '') as account,
        regexp_replace(coalesce(json_extract_string(d, '$.IpAddress'), ''), '^::ffff:', '') as source_ip,
        lower(json_extract_string(d, '$.TicketEncryptionType')) as encryption,
        json_extract_string(d, '$.TicketOptions') as ticket_options,
        lower(json_extract_string(d, '$.Status')) as status
    from e)
select host, service, account, source_ip, encryption, ticket_options, count(*) as tickets, min(time) as first,
    max(time) as last, arg_min(doc_id, time) as first_doc_id
from f
where status = '0x0' and encryption in ('0x17', '0x18') and not ends_with(service, '$') and lower(service) <> 'krbtgt'
    and ($user is null or contains(lower(account), lower($user)))
group by all
order by host, tickets desc

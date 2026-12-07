-- description: Network connections from Sysmon 3: the process, user, protocol, source and destination address,
--   host name and port, and whether this host initiated it, oldest first. Sysmon must have been installed and
--   logging. text: a substring of the process, an address or a host name.
-- params: host, start, end, text
with e as (
    select doc_id, computer_name as host, timestamp_utc as time, json_extract(data['event'], '$.Event.EventData') as d
    from records
    where artifact_type = 'evtx:event_id_3'
        and json_extract_string(data['event'], '$.Event.System.Channel') = 'Microsoft-Windows-Sysmon/Operational'
        and ($host is null or computer_name = $host)
        and ($start is null or timestamp_utc >= $start)
        and ($end is null or timestamp_utc <= $end)),
f as (
    select time, host, json_extract_string(d, '$.Image') as process, json_extract_string(d, '$.User') as "user",
        json_extract_string(d, '$.Protocol') as protocol, json_extract_string(d, '$.Initiated') as initiated,
        json_extract_string(d, '$.SourceIp') as source_ip, json_extract_string(d, '$.SourcePort') as source_port,
        json_extract_string(d, '$.SourceHostname') as source_hostname,
        json_extract_string(d, '$.DestinationIp') as destination_ip,
        json_extract_string(d, '$.DestinationPort') as destination_port,
        json_extract_string(d, '$.DestinationHostname') as destination_hostname,
        json_extract_string(d, '$.RuleName') as rule_name, doc_id
    from e)
select * from f
where $text is null or contains(lower(concat_ws(' ', process, source_ip, source_hostname, destination_ip, destination_hostname)), lower($text))
order by time, doc_id

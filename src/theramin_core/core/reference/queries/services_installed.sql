-- description: Services installed, from the event logs: System 7045 (Service Control Manager) and Security 4697
--   (needs auditing of security system extensions). The service's name, its command line (image path), start
--   type and account, and for 4697 who installed it. For the services configured in the registry now, see
--   services_configured. text: a substring of the name or image path.
-- params: host, start, end, text
with e as (
    select doc_id, computer_name as host, timestamp_utc as time, artifact_type,
        json_extract(data['event'], '$.Event.EventData') as d
    from records
    where ((artifact_type = 'evtx:event_id_7045'
            and json_extract_string(data['event'], '$.Event.System.Channel') = 'System'
            and json_extract_string(data['event'], '$.Event.System.Provider."#attributes".Name') = 'Service Control Manager')
        or (artifact_type = 'evtx:event_id_4697'
            and json_extract_string(data['event'], '$.Event.System.Channel') = 'Security'))
        and ($host is null or computer_name = $host)
        and ($start is null or timestamp_utc >= $start)
        and ($end is null or timestamp_utc <= $end)),
f as (
    select time, host, doc_id, replace(artifact_type, 'evtx:event_id_', '') as event_id,
        json_extract_string(d, '$.ServiceName') as service_name,
        coalesce(json_extract_string(d, '$.ImagePath'), json_extract_string(d, '$.ServiceFileName')) as image_path,
        json_extract_string(d, '$.ServiceType') as service_type,
        coalesce(json_extract_string(d, '$.StartType'), json_extract_string(d, '$.ServiceStartType')) as start_type,
        coalesce(json_extract_string(d, '$.AccountName'), json_extract_string(d, '$.ServiceAccount')) as account,
        nullif(concat_ws('\', nullif(json_extract_string(d, '$.SubjectDomainName'), ''),
                         json_extract_string(d, '$.SubjectUserName')), '') as installed_by
    from e)
select time, host, event_id, service_name, image_path, service_type, start_type, account, installed_by, doc_id from f
where $text is null or contains(lower(service_name), lower($text)) or contains(lower(image_path), lower($text))
order by time, doc_id

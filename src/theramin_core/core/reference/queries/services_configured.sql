-- description: Services configured in the registry (SYSTEM\<control set>\Services) that run a program or DLL:
--   name, display name, image path, service DLL, start type, account, the control set and the key's last write
--   time; drivers and keys with neither an image path nor a DLL left out. For when services were installed see
--   services_installed. text: a substring of the name, image path or DLL.
-- params: host, text
with s as (
    select timestamp_utc as key_last_written, computer_name as host, doc_id,
        json_extract_string(data['service_name'], '$') as service_name,
        json_extract_string(data['display_name'], '$') as display_name,
        json_extract_string(data['image_path'], '$') as image_path,
        json_extract_string(data['service_dll'], '$') as service_dll,
        json_extract_string(data['start_type'], '$') as start_type,
        json_extract_string(data['service_type'], '$') as service_type,
        json_extract_string(data['object_name'], '$') as account,
        json_extract_string(data['control_set'], '$') as control_set
    from records
    where artifact_type = 'windows_service' and ($host is null or computer_name = $host))
select key_last_written, host, service_name, display_name, image_path, service_dll, start_type, service_type, account,
    control_set, doc_id from s
where (image_path is not null or service_dll is not null)
    and ($text is null or contains(lower(coalesce(service_name, '') || ' ' || coalesce(image_path, '') || ' ' ||
        coalesce(service_dll, '')), lower($text)))
order by host, key_last_written

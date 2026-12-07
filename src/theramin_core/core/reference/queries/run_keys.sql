-- description: Run and RunOnce registry entries (autostart:run_key): what starts at logon or boot, from which hive
--   and key, for which user, whether StartupApproved disabled it, and the key's last write time. text: a substring
--   of the value name or command.
-- params: host, text
select timestamp_utc as key_last_written, computer_name as host, "user",
    json_extract_string(data['hive'], '$') as hive,
    json_extract_string(data['key_path'], '$') as key_path,
    json_extract_string(data['value_name'], '$') as value_name,
    json_extract_string(data['command'], '$') as command,
    json_extract_string(data['startup_approved_enabled'], '$') as startup_approved_enabled,
    doc_id
from records
where artifact_type = 'autostart:run_key'
    and ($host is null or computer_name = $host)
    and ($text is null or contains(lower(coalesce(json_extract_string(data['value_name'], '$'), '') || ' ' ||
        coalesce(json_extract_string(data['command'], '$'), '')), lower($text)))
order by host, key_last_written

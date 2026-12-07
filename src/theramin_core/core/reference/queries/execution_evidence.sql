-- description: Every trace of a program running or being present, across artifacts, oldest first: Prefetch runs
--   (file name only), BAM, Amcache (present on disk; the time is the key's last write, not a run), Shimcache
--   (the file's modification time, not a run; "executed" as the parser reads it), UserAssist, PCA, Security 4688,
--   Sysmon 1, and SRUM (application resource usage, network data, App Timeline: one row per program and user about
--   every hour it used the machine, stamped when written -- the usage is of the time before it -- and the only one
--   of these on a server with Prefetch off). time_means says what each time is. text (required): a file name or path
--   fragment, e.g. psexec.
-- params: text (required), host, start, end
with r as (
    select doc_id, computer_name as host, timestamp_utc as time,
        case when artifact_type like 'srum:%' then 'SRUM row written (usage up to this time, about an hour)'
             else timestamp_desc end as time_means,
        artifact_type, coalesce("user", case when artifact_type like 'srum:%'
                                             then json_extract_string(data['user_identifier'], '$') end) as "user", data
    from records
    where artifact_type in ('prefetch_run_event', 'bam', 'amcache:file', 'shimcache', 'user_activity:userassist',
                            'pca:app_launch', 'evtx:event_id_4688', 'evtx:event_id_1',
                            'srum:application_resource_usage', 'srum:network_data_usage', 'srum:app_timeline')
        and ($host is null or computer_name = $host)
        and ($start is null or timestamp_utc >= $start)
        and ($end is null or timestamp_utc <= $end)),
f as (
    select time, time_means, host, artifact_type as source, doc_id, "user",
        case artifact_type
            when 'prefetch_run_event' then json_extract_string(data['executable_name'], '$')
            when 'bam' then json_extract_string(data['executable_path'], '$')
            when 'amcache:file' then json_extract_string(data['full_path'], '$')
            when 'shimcache' then json_extract_string(data['path'], '$')
            when 'user_activity:userassist' then json_extract_string(data['name'], '$')
            when 'pca:app_launch' then json_extract_string(data['full_path'], '$')
            when 'evtx:event_id_4688' then json_extract_string(data['event'], '$.Event.EventData.NewProcessName')
            when 'evtx:event_id_1' then json_extract_string(data['event'], '$.Event.EventData.Image')
            else json_extract_string(data['application'], '$') end as program,
        case artifact_type
            when 'prefetch_run_event' then 'run count ' || json_extract_string(data['run_count'], '$')
            when 'amcache:file' then 'sha1 ' || json_extract_string(data['sha1'], '$')
            when 'shimcache' then 'executed ' || json_extract_string(data['executed'], '$')
            when 'user_activity:userassist' then 'run count ' || json_extract_string(data['run_count'], '$')
            when 'evtx:event_id_4688' then json_extract_string(data['event'], '$.Event.EventData.CommandLine')
            when 'evtx:event_id_1' then json_extract_string(data['event'], '$.Event.EventData.CommandLine')
            when 'srum:application_resource_usage' then 'disk written ' || coalesce(try_cast(json_extract_string(data['foreground_bytes_written'], '$') as hugeint), 0)
                + coalesce(try_cast(json_extract_string(data['background_bytes_written'], '$') as hugeint), 0) || ' bytes, read '
                || coalesce(try_cast(json_extract_string(data['foreground_bytes_read'], '$') as hugeint), 0)
                + coalesce(try_cast(json_extract_string(data['background_bytes_read'], '$') as hugeint), 0) || ' bytes'
            when 'srum:network_data_usage' then 'sent ' || coalesce(json_extract_string(data['bytes_sent'], '$'), '0')
                || ' bytes, received ' || coalesce(json_extract_string(data['bytes_received'], '$'), '0') || ' bytes'
            when 'srum:app_timeline' then 'in use ' || coalesce(json_extract_string(data['duration_ms'], '$'), '?') || ' ms'
            end as detail,
        case artifact_type
            when 'evtx:event_id_4688' then json_extract_string(data['event'], '$.Event.System.Channel') = 'Security'
            when 'evtx:event_id_1' then json_extract_string(data['event'], '$.Event.System.Channel') = 'Microsoft-Windows-Sysmon/Operational'
            else true end as right_channel
    from r)
select time, time_means, host, source, program, detail, "user", doc_id from f
where right_channel and contains(lower(coalesce(program, '') || ' ' || coalesce(detail, '')), lower($text))
order by time nulls last, doc_id

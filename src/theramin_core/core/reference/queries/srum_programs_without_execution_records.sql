-- description: Programs SRUM recorded (application resource usage and network data: a path ending in .exe) whose
--   file name no execution artifact on the same host has -- Prefetch, BAM, Amcache, Shimcache, PCA, UserAssist,
--   Security 4688, Sysmon 1. A tool that ran and was then deleted, or a host whose other artifacts were cleared,
--   often shows up only here. Matched by file name, so a listed program has no trace of that name anywhere; one
--   with the same name elsewhere (a renamed copy) is not listed. Per host and path: the users (SIDs), the first and
--   last SRUM rows (each about an hour's usage, stamped when written), rows, bytes written to disk, bytes sent and
--   received. Programs on a share (\Device\Mup\) are kept. text: a substring of the path.
-- params: host, start, end, text
with s as (
    select doc_id, computer_name as host, timestamp_utc as time, artifact_type,
        -- "\Device\HarddiskVolume1\Windows\System32\svchost.exe [netsvcs]": the service group dropped
        regexp_replace(json_extract_string(data['application'], '$'), '\s+\[[^\]]*\]$', '') as path,
        json_extract_string(data['user_identifier'], '$') as user_sid,
        try_cast(json_extract_string(data['foreground_bytes_written'], '$') as hugeint)
            + coalesce(try_cast(json_extract_string(data['background_bytes_written'], '$') as hugeint), 0) as written,
        try_cast(json_extract_string(data['bytes_sent'], '$') as hugeint) as sent,
        try_cast(json_extract_string(data['bytes_received'], '$') as hugeint) as received
    from records
    where artifact_type in ('srum:application_resource_usage', 'srum:network_data_usage')
        and ($host is null or computer_name = $host)
        and ($start is null or timestamp_utc >= $start)
        and ($end is null or timestamp_utc <= $end)),
p as (
    select *, lower(regexp_extract(path, '[^\\/]+$')) as name from s
    where contains(path, '\') and lower(path) like '%.exe'
        and ($text is null or contains(lower(path), lower($text)))),
-- every executable name the execution artifacts give, per host (all time: absent anywhere, not only in the window)
known as (
    select distinct computer_name as host, lower(regexp_extract(x, '[^\\/]+$')) as name
    from (select computer_name, case artifact_type
                when 'prefetch_run_event' then json_extract_string(data['executable_name'], '$')
                when 'bam' then json_extract_string(data['executable_path'], '$')
                when 'amcache:file' then json_extract_string(data['full_path'], '$')
                when 'shimcache' then json_extract_string(data['path'], '$')
                when 'user_activity:userassist' then json_extract_string(data['name'], '$')
                when 'pca:app_launch' then json_extract_string(data['full_path'], '$')
                when 'evtx:event_id_4688' then json_extract_string(data['event'], '$.Event.EventData.NewProcessName')
                else json_extract_string(data['event'], '$.Event.EventData.Image') end as x
          from records
          where artifact_type in ('prefetch_run_event', 'bam', 'amcache:file', 'shimcache', 'user_activity:userassist',
                                  'pca:app_launch', 'evtx:event_id_4688', 'evtx:event_id_1')
              and ($host is null or computer_name = $host))
    where x is not null)
select p.host, min(p.path) as path, list(distinct p.user_sid order by p.user_sid) as user_sids,
    min(p.time) as first, max(p.time) as last, count(*) as srum_rows,
    sum(p.written) as bytes_written, sum(p.sent) as bytes_sent, sum(p.received) as bytes_received,
    list(distinct p.artifact_type order by p.artifact_type) as srum_tables,
    list(p.doc_id order by p.time desc, p.doc_id)[1] as doc_id
from p anti join known k on k.host = p.host and k.name = p.name
-- PREFETCH names are cut at 29 characters (and upper case): a longer name is also known when the cut matches
where not exists (select 1 from known k where k.host = p.host and length(k.name) = 29 and length(p.name) > 29
                  and starts_with(p.name, k.name))
group by p.host, lower(p.path)
order by last desc, host, path

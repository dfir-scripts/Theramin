-- description: Programs run or present in folders users can write to (\Users\, \ProgramData\, \Windows\Temp\,
--   \PerfLogs\, $Recycle.Bin, \Windows\Tasks\, \Windows\Tracing\), one row per path: which artifacts show it
--   (BAM, Amcache, Shimcache, PCA, Security 4688, Sysmon 1), first and last time and one record. Times mean
--   different things per artifact (see execution_evidence). text: a substring of the path.
-- params: host, start, end, text
with r as (
    select doc_id, computer_name as host, timestamp_utc as time, artifact_type, data
    from records
    where artifact_type in ('bam', 'amcache:file', 'shimcache', 'pca:app_launch', 'evtx:event_id_4688', 'evtx:event_id_1')
        and ($host is null or computer_name = $host)
        and ($start is null or timestamp_utc >= $start)
        and ($end is null or timestamp_utc <= $end)),
f as (
    select host, time, artifact_type, doc_id,
        case artifact_type
            when 'bam' then json_extract_string(data['executable_path'], '$')
            when 'amcache:file' then json_extract_string(data['full_path'], '$')
            when 'shimcache' then json_extract_string(data['path'], '$')
            when 'pca:app_launch' then json_extract_string(data['full_path'], '$')
            when 'evtx:event_id_4688' then case when json_extract_string(data['event'], '$.Event.System.Channel') = 'Security'
                then json_extract_string(data['event'], '$.Event.EventData.NewProcessName') end
            else case when json_extract_string(data['event'], '$.Event.System.Channel') = 'Microsoft-Windows-Sysmon/Operational'
                then json_extract_string(data['event'], '$.Event.EventData.Image') end end as path
    from r),
w as (
    select *, lower(path) as p from f
    where regexp_matches(lower(path), '\\(users|programdata|windows\\temp|perflogs|[$]recycle\.bin|windows\\tasks|windows\\tracing)\\'))
select host, arg_min(path, time) as path, list(distinct artifact_type order by artifact_type) as sources,
    count(*) as records, min(time) as first, max(time) as last, arg_min(doc_id, time) as first_doc_id
from w
where $text is null or contains(p, lower($text))
group by host, p
order by host, first nulls last

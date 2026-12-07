-- description: One program's use as SRUM saw it, in sessions: each run of consecutive hourly rows (no more than 90
--   minutes apart) is one row, with when it started and ended, how many hours it lasted, and the data it sent and
--   received and read and wrote to disk in that time. Read it as when the program was running and how hard: a
--   session of days with a steady amount every hour is a connection held open (a VPN, a tunnel, a beacon, or a sync
--   client), a short session that sent much is an upload. The break between sessions is usually a reboot or the
--   program being closed. Times are when SRUM wrote the rows (about once an hour), so a session began up to an hour
--   before its start. Paths on the Windows volume as C:, accounts by name. Each hour of one session:
--   srum_program_hours with its start and end. text (required): a substring of the program, e.g. vpnsmgr, rclone.
-- params: text (required), host, start, end, user
with s as (
    select doc_id, computer_name as host, timestamp_utc as time, artifact_type,
        json_extract_string(data['application'], '$') as app,
        json_extract_string(data['user_identifier'], '$') as user_sid,
        try_cast(json_extract_string(data['bytes_sent'], '$') as hugeint) as sent,
        try_cast(json_extract_string(data['bytes_received'], '$') as hugeint) as received,
        coalesce(try_cast(json_extract_string(data['foreground_bytes_written'], '$') as hugeint), 0)
            + coalesce(try_cast(json_extract_string(data['background_bytes_written'], '$') as hugeint), 0) as written,
        coalesce(try_cast(json_extract_string(data['foreground_bytes_read'], '$') as hugeint), 0)
            + coalesce(try_cast(json_extract_string(data['background_bytes_read'], '$') as hugeint), 0) as read
    from records
    where artifact_type in ('srum:application_resource_usage', 'srum:network_data_usage')
        and ($host is null or computer_name = $host)
        and ($start is null or timestamp_utc >= $start)
        and ($end is null or timestamp_utc <= $end)),
win as (
    select host, mode(regexp_extract(lower(app), '^(\\device\\harddiskvolume[0-9]+)\\windows\\', 1)) as dev
    from s where regexp_matches(lower(app), '^\\device\\harddiskvolume[0-9]+\\windows\\')
    group by host),
names as (
    select host, sid, arg_min(name, rank) as name from (
        select computer_name as host, json_extract_string(data['sid'], '$') as sid,
            json_extract_string(data['username'], '$') as name, 1 as rank
        from records where artifact_type = 'sam:user_account'
        union all
        select computer_name, json_extract_string(data['sid'], '$'),
            regexp_extract(json_extract_string(data['profile_image_path'], '$'), '[^\\/]+$'), 2
        from records where artifact_type = 'security:user_profile'
            and starts_with(json_extract_string(data['sid'], '$'), 'S-1-5-21-')
        union all
        select h.host, w.sid, w.name, 3
        from (select distinct host from s) h,
            (values ('S-1-5-18', 'SYSTEM'), ('S-1-5-19', 'LOCAL SERVICE'), ('S-1-5-20', 'NETWORK SERVICE')) w(sid, name))
    where sid is not null and name is not null
    group by host, sid),
p as (
    select s.*, coalesce(n.name, s.user_sid) as account,
        case when w.dev is not null and starts_with(lower(s.app), w.dev || '\')
             then 'C:' || substr(s.app, length(w.dev) + 1) else s.app end as program
    from s left join win w using (host) left join names n on n.host = s.host and n.sid = s.user_sid
    where s.app is not null and s.app <> '1' and contains(lower(s.app), lower($text))
        and ($user is null or contains(lower(coalesce(n.name, '') || ' ' || coalesce(s.user_sid, '')), lower($user)))),
q as (select * replace (min(program) over (partition by host, lower(program)) as program) from p),
-- one row per hour (the two tables written in the same flush share its time), then runs of hours
h as (
    select host, program, account, time,
        sum(sent) as sent, sum(received) as received,
        sum(written) filter (where artifact_type = 'srum:application_resource_usage') as written,
        sum(read) filter (where artifact_type = 'srum:application_resource_usage') as read,
        list(doc_id order by artifact_type, doc_id)[1] as doc_id
    from q group by all),
r as (
    select *, sum(case when time - prev > interval 90 minute then 1 else 0 end)
        over (partition by host, program, account order by time) as session
    from (select *, lag(time) over (partition by host, program, account order by time) as prev from h))
select host, program, account as "user", min(time) as start, max(time) as "end", count(*) as hours,
    round(sum(sent) / 1048576.0, 1) as mb_sent, round(sum(received) / 1048576.0, 1) as mb_received,
    round(max(sent) / 1048576.0, 1) as peak_hour_mb_sent,
    round(sum(written) / 1048576.0, 1) as mb_written_to_disk, round(sum(read) / 1048576.0, 1) as mb_read_from_disk,
    round((epoch(min(time)) - epoch(list(prev order by time)[1])) / 3600.0) as hours_since_previous,
    list(doc_id order by coalesce(sent, 0) desc, time)[1] as doc_id
from r
group by host, program, account, session
order by host, program, "user", start

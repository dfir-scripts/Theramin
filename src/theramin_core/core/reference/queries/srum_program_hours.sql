-- description: One program hour by hour, as SRUM recorded it: each hourly row with the data it sent and received
--   (Network Data Usage) and read and wrote to disk (Application Resource Usage) side by side, the account, and how
--   many hours passed since its previous row (gap_hours: 1 means the next hour, a larger number a break). Read it
--   as when the program was in use and how hard: a steady amount every hour around the clock is a connection held
--   open (a VPN, a tunnel, a beacon, a sync client), a burst of sent data is an upload. Times are when SRUM wrote
--   the row (about once an hour), each covering roughly the hour before. Paths on the Windows volume as C:,
--   accounts by name. text (required): a substring of the program, e.g. vpnsmgr, rclone, powershell.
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
-- one program however each table spells it (Network Data Usage writes paths in lower case): the mixed-case spelling
q as (select * replace (min(program) over (partition by host, lower(program)) as program) from p),
-- the two tables written in the same flush share its time: one row per host, program, account and time
h as (
    select host, program, account, time,
        sum(sent) as sent, sum(received) as received,
        sum(written) filter (where artifact_type = 'srum:application_resource_usage') as written,
        sum(read) filter (where artifact_type = 'srum:application_resource_usage') as read,
        list(doc_id order by artifact_type, doc_id)[1] as doc_id
    from q group by all)
select host, time, program, account as "user",
    round(sent / 1024.0, 1) as kb_sent, round(received / 1024.0, 1) as kb_received,
    round(written / 1024.0, 1) as kb_written_to_disk, round(read / 1024.0, 1) as kb_read_from_disk,
    round((epoch(time) - epoch(lag(time) over (partition by host, program, account order by time))) / 3600.0) as gap_hours,
    doc_id
from h
order by host, program, "user", time

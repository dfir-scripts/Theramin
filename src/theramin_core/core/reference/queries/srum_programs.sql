-- description: Every program SRUM recorded, one row per host, program and user, made readable: the path on its
--   drive (C: for the Windows volume, not \device\harddiskvolumeN), the account name, megabytes, and notes saying
--   why a row may matter (a per-user install of a well-known app -- OneDrive, Teams, a browser, Dropbox -- is named as
--   such, not flagged) -- a program in a user-writable folder, one that sent more than it received (10 MB or
--   more) or 100 MB or more, one outside Windows and Program Files active for 12 or more hours in a row (a
--   connection held open: a VPN, a tunnel, a beacon, or just a sync client), and an .exe no execution artifact on the host names (Prefetch, BAM, Amcache, Shimcache, PCA,
--   UserAssist, Security 4688, Sysmon 1: it may have run and been deleted). Rows with notes first, then most data
--   sent. How to read it: SRUM writes a row per program about once an hour, stamped when written, holding that
--   hour of use -- so first and last are hours, not process start and end, hours is how many hourly rows it has, and
--   longest_run_hours the most rows in consecutive hours. Network bytes come from the Network Data Usage table, disk
--   bytes from Application Resource Usage. Not proof of anything alone: open a program with srum_program_sessions
--   (its runs of consecutive hours) and srum_program_hours (each hour).
--   text: a substring of the program, user: a substring of the account name or SID.
-- params: host, start, end, text, user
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
-- the Windows volume: the device most \windows\ paths are on, shown as C:
win as (
    select host, mode(regexp_extract(lower(app), '^(\\device\\harddiskvolume[0-9]+)\\windows\\', 1)) as dev
    from s where regexp_matches(lower(app), '^\\device\\harddiskvolume[0-9]+\\windows\\')
    group by host),
-- account names: local accounts (SAM), profile folders (ProfileList), and the service accounts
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
    -- application 1 is the per-interface total, not a program
    where s.app is not null and s.app <> '1'
        and ($text is null or contains(lower(s.app), lower($text)))
        and ($user is null or contains(lower(coalesce(n.name, '') || ' ' || coalesce(s.user_sid, '')), lower($user)))),
-- one program however each table spells it (Network Data Usage writes paths in lower case): the mixed-case spelling
q as (select * replace (min(program) over (partition by host, lower(program)) as program) from p),
-- the longest run of consecutive hourly rows: SRUM writes about every 60 minutes, a minute later each time, so a
-- run goes on while rows are at most 90 minutes apart (clock hours would break it whenever the minute wraps)
slots as (
    select host, program, account, time,
        sum(case when time - prev > interval 90 minute then 1 else 0 end)
            over (partition by host, program, account order by time) as island
    from (select host, program, account, time, lag(time) over (partition by host, program, account order by time) as prev
          from (select distinct host, program, account, time from q))),
runs as (
    select host, program, account, max(n) as longest_run_hours
    from (select host, program, account, island, count(*) as n from slots group by all)
    group by all),
-- every executable name the execution artifacts give, per host (all time)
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
                                  'pca:app_launch', 'evtx:event_id_4688', 'evtx:event_id_1'))
    where x is not null),
agg as (
    select host, program, account, list(distinct user_sid) as user_sids,
        sum(sent) as sent, sum(received) as received, sum(written) filter (where artifact_type = 'srum:application_resource_usage') as written,
        sum(read) filter (where artifact_type = 'srum:application_resource_usage') as read,
        max(sent) as peak_sent, min(time) as first, max(time) as last,
        count(distinct time) as hours, count(distinct cast(time as date)) as days,
        list(doc_id order by coalesce(sent, 0) + coalesce(written, 0) desc, doc_id)[1] as doc_id,
        lower(regexp_extract(regexp_replace(min(app), '\s+\[[^\]]*\]$', ''), '[^\\/]+$')) as exe
    from q group by host, program, account),
-- an execution record of the program's file name (Prefetch keeps the first 29 characters of a long name)
ran as (
    select a.host, a.program, a.account, bool_or(k.name is not null) as has_record
    from agg a left join known k on k.host = a.host
        and (k.name = a.exe or (length(k.name) = 29 and starts_with(a.exe, k.name)))
    group by all),
-- what each program is: a file (a path), a per-user install of a well-known app (OneDrive, Teams, a browser,
-- Dropbox, Dashlane, Slack, Zoom: they live in the profile by design), in a user-writable folder (not Defender
-- platform updates, which Windows keeps under ProgramData\Microsoft)
kind as (
    select host, program, account,
        regexp_matches(lower(program), '^([a-z]:|\\device)\\') as is_file,
        regexp_matches(lower(program), '\\appdata\\(local|roaming)\\(microsoft\\(onedrive|teams|edgeupdate|edge)|bravesoftware|google\\chrome|mozilla firefox|dropbox|dashlane|slack|zoom)\\') as per_user_app,
        regexp_matches(lower(program), '\\(users|programdata|perflogs|[$]recycle\.bin)\\|\\windows\\temp\\')
            and not contains(lower(program), '\programdata\microsoft\windows defender\') as writable
    from agg)
select a.host, a.program, a.account as "user",
    list_filter([
        case when y.per_user_app then 'per-user install of a well-known app' end,
        case when y.writable and not y.per_user_app then 'user-writable folder' end,
        case when y.is_file and a.sent >= 10485760 and a.sent > coalesce(a.received, 0) then 'sent more than it received' end,
        case when a.sent >= 104857600 then 'sent 100 MB or more' end,
        -- Windows' own programs and installed software run around the clock: a long run means something elsewhere
        case when r.longest_run_hours >= 12 and y.is_file and not y.per_user_app
             and not regexp_matches(lower(a.program), '^c:\\(windows|program files|program files \(x86\))\\')
             then 'active ' || r.longest_run_hours || ' hours in a row' end,
        -- Windows Update runs its downloaded packages (Defender's AM_*_Patch) without leaving one
        case when a.exe like '%.exe' and contains(a.program, '\') and not x.has_record
             and not contains(lower(a.program), '\windows\softwaredistribution\')
             then 'no execution record' end], x -> x is not null) as notes,
    round(a.sent / 1048576.0, 1) as mb_sent, round(a.received / 1048576.0, 1) as mb_received,
    round(a.peak_sent / 1048576.0, 1) as peak_hour_mb_sent,
    round(a.written / 1048576.0, 1) as mb_written_to_disk, round(a.read / 1048576.0, 1) as mb_read_from_disk,
    a.first, a.last, a.hours, r.longest_run_hours, a.days, a.user_sids, a.doc_id
from agg a
left join runs r using (host, program, account)
left join ran x using (host, program, account)
left join kind y using (host, program, account)
-- no execution record first (the strongest), then the most notes (a per-user install's note doesn't count)
order by list_contains(notes, 'no execution record') desc,
    len(list_filter(notes, n -> n <> 'per-user install of a well-known app')) desc, a.sent desc nulls last, a.written desc nulls last, a.host, a.program

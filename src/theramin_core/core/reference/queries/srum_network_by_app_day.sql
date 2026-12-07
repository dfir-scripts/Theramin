-- description: SRUM network data per application, user and UTC day, most data sent first: bytes sent and received,
--   the hours that recorded it (SRUM writes a row per application about once an hour, stamped when it was written,
--   so a day's total is of the rows written that day) and the networks (Wi-Fi SSID or profile). A large upload by
--   a program that rarely sends -- rclone, curl, a browser, PowerShell, an unknown exe -- is the first thing to look
--   for. user is the SID SRUM recorded. Leaves out SRUM's per-interface total (application 1). text: a substring of
--   the application, e.g. rclone.
-- params: host, start, end, text
with n as (
    select doc_id, computer_name as host, timestamp_utc as time,
        json_extract_string(data['application'], '$') as application,
        json_extract_string(data['user_identifier'], '$') as user_sid,
        try_cast(json_extract_string(data['bytes_sent'], '$') as hugeint) as sent,
        try_cast(json_extract_string(data['bytes_received'], '$') as hugeint) as received,
        json_extract_string(data['l2_profile_name'], '$') as network
    from records
    where artifact_type = 'srum:network_data_usage'
        and ($host is null or computer_name = $host)
        and ($start is null or timestamp_utc >= $start)
        and ($end is null or timestamp_utc <= $end))
select host, cast(time as date) as day, application, user_sid,
    sum(sent) as bytes_sent, sum(received) as bytes_received,
    round(sum(sent) / 1048576.0, 1) as mb_sent, round(sum(received) / 1048576.0, 1) as mb_received,
    count(*) as hours, min(time) as first, max(time) as last,
    list(distinct network) filter (where network is not null) as networks,
    list(doc_id order by sent desc nulls last, doc_id)[1] as doc_id
from n
where coalesce(application, '') <> '1'
    and ($text is null or contains(lower(coalesce(application, '')), lower($text)))
group by all
order by bytes_sent desc nulls last, host, day, application

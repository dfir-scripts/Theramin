-- description: How many events of each ID every event log holds (what dfir-scripts' security.evtx.count.sh
--   printed for Security, for every log): per host, log and event ID, the provider, the reference's name,
--   category and criticality for that ID in that log (empty for an ID the reference doesn't describe), the count,
--   first and last time and one record; logs in name order, the most frequent ID first. channel: one log, as for
--   events (Security, or the part after Microsoft-Windows-); event_id: one ID across every log.
-- params: host, start, end, channel, event_id
with e as (
    select doc_id, computer_name as host, timestamp_utc as time,
        replace(artifact_type, 'evtx:event_id_', '') as event_id,
        json_extract_string(ecs_winlog, '$.channel') as channel,
        json_extract_string(ecs_winlog, '$.provider_name') as provider,
        event_ref
    from records
    where artifact_type like 'evtx:event_id_%'
        and ($event_id is null or artifact_type = 'evtx:event_id_' || $event_id)
        and ($host is null or computer_name = $host)
        and ($start is null or timestamp_utc >= $start)
        and ($end is null or timestamp_utc <= $end))
select host, channel, event_id, string_agg(distinct provider, ', ' order by provider) as provider,
    any_value(json_extract_string(event_ref, '$.name')) as description,
    any_value(json_extract_string(event_ref, '$.category')) as category,
    any_value(json_extract_string(event_ref, '$.criticality')) as criticality,
    count(*) as events, min(time) as first, max(time) as last, arg_min(doc_id, time) as first_doc_id
from e
where $channel is null or lower(channel) = lower($channel) or ends_with(lower(channel), '-' || lower($channel))
group by host, channel, event_id
order by host, channel, events desc, try_cast(event_id as integer)

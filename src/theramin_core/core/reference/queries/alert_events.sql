-- description: The event log records behind Hayabusa alerts: each alert whose rule title contains text,
--   with the EVTX record it fired on (same host, channel and record number) and that record's fields decoded.
--   Cite event_doc_id for the event itself, alert_doc_id for the alert. event_doc_id empty: that log's record
--   wasn't parsed; two rows for one alert: the same record in two copies of the log. text (required): a
--   substring of the rule title, e.g. Defender Alert.
-- params: text (required), host, start, end
with a as (
    select doc_id as alert_doc_id, computer_name as host, timestamp_utc as time, parser as source,
        json_extract_string(data['RuleTitle'], '$') as rule, lower(json_extract_string(data['Level'], '$')) as alert_level,
        json_extract_string(data['Channel'], '$') as channel, json_extract_string(data['EventID'], '$') as event_id,
        json_extract_string(data['RecordID'], '$') as record_id
    from records
    where parser = 'hayabusa' and contains(lower(json_extract_string(data['RuleTitle'], '$')), lower($text))
        and ($host is null or computer_name = $host)
        and ($start is null or timestamp_utc >= $start)
        and ($end is null or timestamp_utc <= $end)),
e as (
    select doc_id, computer_name, json_extract_string(data['event_record_id'], '$') as record_id,
        json_extract_string(data['event'], '$.Event.System.Channel') as channel,
        coalesce(json_extract(data['event'], '$.Event.EventData'), json_extract(data['event'], '$.Event.UserData')) as fields
    from records
    where list_contains((select list(distinct 'evtx:event_id_' || event_id) from a), artifact_type)
        and list_contains((select list(distinct host) from a), computer_name))
select a.time, a.host, a.source, a.rule, a.alert_level, a.channel, a.event_id, a.record_id, e.doc_id as event_doc_id,
    e.fields, a.alert_doc_id
from a left join e on e.computer_name = a.host and e.record_id = a.record_id and e.channel = a.channel
order by a.time, a.alert_doc_id, e.doc_id

-- description: Files downloaded in Chromium browsers (Chrome, Edge, Brave): the URL, the page it came from, where it
--   was saved, its size and state, the user, oldest first. Two parsers read the same History database (parser:
--   browser is Hindsight, chrome is theramin's own, which has no URL), so one download can be two rows.
--   text: a substring of the URL, page or saved path.
-- params: host, start, end, text
with d as (
    select doc_id, computer_name as host, timestamp_utc as time, "user", parser,
        case when source_path ilike '%/Microsoft/Edge/%' then 'Edge' when source_path ilike '%/BraveSoftware/%' then 'Brave'
             when source_path ilike '%/Google/Chrome/%' then 'Chrome' else json_extract_string(data['browser'], '$') end as browser,
        json_extract_string(data['url'], '$') as url,
        json_extract_string(data['tab_url'], '$') as tab_url,
        json_extract_string(data['referrer'], '$') as referrer,
        json_extract_string(data['target_path'], '$') as saved_to,
        json_extract_string(data['total_bytes'], '$') as total_bytes,
        coalesce(json_extract_string(data['state_friendly'], '$'), json_extract_string(data['state'], '$')) as state,
        coalesce(json_extract_string(data['danger_type_friendly'], '$'), json_extract_string(data['danger_type'], '$')) as danger_type
    from records
    where artifact_type = 'chrome:history:file_downloaded'
        and ($host is null or computer_name = $host)
        and ($start is null or timestamp_utc >= $start)
        and ($end is null or timestamp_utc <= $end))
select time, host, "user", browser, url, tab_url, referrer, saved_to, total_bytes, state, danger_type, parser, doc_id from d
where $text is null or contains(lower(concat_ws(' ', url, tab_url, saved_to)), lower($text))
order by time, doc_id

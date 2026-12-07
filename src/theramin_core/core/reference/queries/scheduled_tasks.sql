-- description: Scheduled tasks defined on disk (C:\Windows\System32\Tasks XML): the task's path, what it runs
--   (actions: command and arguments), triggers, the account it runs as, author, created date, enabled and hidden.
--   The record's time is the XML file's. text: a substring of the task path, actions or author.
-- params: host, text
select timestamp_utc as file_time, computer_name as host,
    json_extract_string(data['task_path'], '$') as task_path,
    json_extract(data['actions'], '$') as actions,
    json_extract(data['triggers'], '$') as triggers,
    json_extract_string(data['user_id'], '$') as runs_as,
    json_extract_string(data['author'], '$') as author,
    json_extract_string(data['created'], '$') as created,
    json_extract_string(data['enabled'], '$') as enabled,
    json_extract_string(data['hidden'], '$') as hidden,
    doc_id
from records
where artifact_type = 'scheduled_task:xml'
    and ($host is null or computer_name = $host)
    and ($text is null or contains(lower(coalesce(json_extract_string(data['task_path'], '$'), '') || ' ' ||
        coalesce(cast(data['actions'] as varchar), '') || ' ' || coalesce(json_extract_string(data['author'], '$'), '')), lower($text)))
order by host, task_path

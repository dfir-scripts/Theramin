-- description: Local and domain account and group changes (Security): 4720 created, 4722 enabled, 4724 password
--   reset, 4725 disabled, 4726 deleted, 4738 changed, 4781 renamed, 4728/4732/4756 member added to a global /
--   local / universal group, 4729/4733/4757 member removed. Who made the change (subject), the account changed
--   (target; for group events the group), and the member. user: a substring of any of them.
-- params: host, start, end, user
with e as (
    select doc_id, computer_name as host, timestamp_utc as time, replace(artifact_type, 'evtx:event_id_', '') as event_id,
        json_extract(data['event'], '$.Event.EventData') as d
    from records
    where list_contains(['evtx:event_id_4720', 'evtx:event_id_4722', 'evtx:event_id_4724', 'evtx:event_id_4725',
                         'evtx:event_id_4726', 'evtx:event_id_4738', 'evtx:event_id_4781', 'evtx:event_id_4728',
                         'evtx:event_id_4732', 'evtx:event_id_4756', 'evtx:event_id_4729', 'evtx:event_id_4733',
                         'evtx:event_id_4757'], artifact_type)
        and json_extract_string(data['event'], '$.Event.System.Channel') = 'Security'
        and ($host is null or computer_name = $host)
        and ($start is null or timestamp_utc >= $start)
        and ($end is null or timestamp_utc <= $end)),
f as (
    select time, host, event_id,
        case event_id when '4720' then 'account created' when '4722' then 'account enabled'
            when '4724' then 'password reset' when '4725' then 'account disabled' when '4726' then 'account deleted'
            when '4738' then 'account changed' when '4781' then 'account renamed'
            when '4729' then 'member removed from group' when '4733' then 'member removed from group'
            when '4757' then 'member removed from group' else 'member added to group' end as change,
        concat_ws('\', nullif(json_extract_string(d, '$.SubjectDomainName'), ''), json_extract_string(d, '$.SubjectUserName')) as changed_by,
        concat_ws('\', nullif(json_extract_string(d, '$.TargetDomainName'), ''),
            coalesce(json_extract_string(d, '$.TargetUserName'), json_extract_string(d, '$.OldTargetUserName'))) as target,
        json_extract_string(d, '$.NewTargetUserName') as new_name,
        coalesce(nullif(json_extract_string(d, '$.MemberName'), '-'), json_extract_string(d, '$.MemberSid')) as member,
        json_extract_string(d, '$.TargetSid') as target_sid,
        doc_id
    from e)
select * from f
where $user is null or contains(lower(coalesce(changed_by, '') || ' ' || coalesce(target, '') || ' ' || coalesce(member, '') || ' ' || coalesce(new_name, '')), lower($user))
order by time, doc_id

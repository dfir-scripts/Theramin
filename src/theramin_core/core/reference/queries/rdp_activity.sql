-- description: Remote Desktop on this host, one row per event, oldest first: RemoteInteractive logons (Security
--   4624 type 10), network authentications (RemoteConnectionManager 1149: the user connected, not necessarily
--   logged on), sessions (LocalSessionManager 21 logon, 22 shell start, 23 logoff, 24 disconnect, 25 reconnect)
--   and Security 4778 reconnect / 4779 disconnect. "LOCAL" as the address is a console session.
--   user: a substring of the account.
-- params: host, start, end, user
with e as (
    select doc_id, computer_name as host, timestamp_utc as time, artifact_type,
        json_extract_string(data['event'], '$.Event.System.Channel') as channel,
        json_extract(data['event'], '$.Event.EventData') as d,
        json_extract(data['event'], '$.Event.UserData.EventXML') as x
    from records
    where artifact_type in ('evtx:event_id_4624', 'evtx:event_id_4778', 'evtx:event_id_4779', 'evtx:event_id_1149',
                            'evtx:event_id_21', 'evtx:event_id_22', 'evtx:event_id_23', 'evtx:event_id_24', 'evtx:event_id_25')
        and ($host is null or computer_name = $host)
        and ($start is null or timestamp_utc >= $start)
        and ($end is null or timestamp_utc <= $end)),
f as (
    select time, host, doc_id, 'Security 4624 RDP logon' as event,
        concat_ws('\', nullif(json_extract_string(d, '$.TargetDomainName'), ''), json_extract_string(d, '$.TargetUserName')) as account,
        json_extract_string(d, '$.IpAddress') as source_address, json_extract_string(d, '$.TargetLogonId') as session,
        json_extract_string(d, '$.WorkstationName') as client_name
    from e where artifact_type = 'evtx:event_id_4624' and channel = 'Security' and json_extract_string(d, '$.LogonType') = '10'
    union all
    select time, host, doc_id, 'Security ' || replace(artifact_type, 'evtx:event_id_', '') ||
            (case artifact_type when 'evtx:event_id_4778' then ' reconnect' else ' disconnect' end),
        concat_ws('\', nullif(json_extract_string(d, '$.AccountDomain'), ''), json_extract_string(d, '$.AccountName')),
        json_extract_string(d, '$.ClientAddress'), json_extract_string(d, '$.SessionName'), json_extract_string(d, '$.ClientName')
    from e where artifact_type in ('evtx:event_id_4778', 'evtx:event_id_4779') and channel = 'Security'
    union all
    select time, host, doc_id, 'RemoteConnectionManager 1149 authenticated',
        concat_ws('\', nullif(json_extract_string(x, '$.Param2'), ''), json_extract_string(x, '$.Param1')),
        json_extract_string(x, '$.Param3'), null, null
    from e where artifact_type = 'evtx:event_id_1149'
        and channel = 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'
    union all
    select time, host, doc_id, 'LocalSessionManager ' || replace(artifact_type, 'evtx:event_id_', '') ||
            (case artifact_type when 'evtx:event_id_21' then ' logon' when 'evtx:event_id_22' then ' shell start'
                 when 'evtx:event_id_23' then ' logoff' when 'evtx:event_id_24' then ' disconnect' else ' reconnect' end),
        json_extract_string(x, '$.User'), json_extract_string(x, '$.Address'), json_extract_string(x, '$.SessionID'), null
    from e where artifact_type in ('evtx:event_id_21', 'evtx:event_id_22', 'evtx:event_id_23', 'evtx:event_id_24', 'evtx:event_id_25')
        and channel = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational')
select time, host, event, account, source_address, session, client_name, doc_id from f
where $user is null or contains(lower(account), lower($user))
order by time, doc_id

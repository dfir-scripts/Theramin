-- description: IP addresses (IPv4 and IPv6) named anywhere in the event logs' fields (EventData, UserData, not
--   System), one row per host and address: its version, its scope (public, private, shared/CGNAT, loopback,
--   link-local, unique local, multicast, broadcast, documentation, Teredo, 6to4, NAT64, reserved -- the IANA
--   special-purpose ranges), its role on the host when the registry's TCP/IP interface settings name it (own address,
--   gateway, DNS server, DHCP server, on its subnet, its broadcast; IPv4 only), how many events name it, first and last
--   time, the logs, event IDs and fields it appears in, one value as written and one record. Public addresses first,
--   then private, then the rest. IPv4: a run of four dot-separated numbers 0-255 with no leading zeros and no further
--   dotted number around it, so 10.0.19041.1 and 1.3.6.1.4.1 are not read as addresses; ::ffff:a.b.c.d counts as
--   a.b.c.d. IPv6: hex groups with at most one ::, grouped by the full form (fe80::1 = fe80:0:0:0:0:0:0:1) and shown
--   as first written, shortest; a %zone is dropped; a short form like 1::2 (a slice in a script) is not read as an
--   address; Teredo, 6to4 and NAT64 addresses are noted with the IPv4 address they carry. Some addresses that
--   remain are noted, not dropped, and listed last: a field named like a version or mask, an MsiInstaller product
--   version, an Application Error / Hang version, a Windows Error Reporting bucket parameter, a folder name inside a
--   path, an X.500 / X.509 OID (2.5.4.x, 2.5.6.x, 2.5.29.x). An event where any mention of an address is noted counts
--   as noted for it (not IPv4-mapped IPv6: that is a real address, written the IPv6 way). text: a substring of the
--   address, its scope or role, a log, a field or a value.
-- params: host, start, end, text
with ev as (
    select doc_id, computer_name as host, timestamp_utc as time,
        replace(artifact_type, 'evtx:event_id_', '') as event_id,
        json_extract_string(data['event'], '$.Event.System.Channel') as channel,
        json_extract_string(data['event'], '$.Event.System.Provider."#attributes".Name') as provider,
        json_extract_string(data['event'], '$.Event.EventData.TargetObject') as target,
        data['event'] as j
    from records
    where artifact_type like 'evtx:event_id_%'
        and ($host is null or computer_name = $host)
        and ($start is null or timestamp_utc >= $start)
        and ($end is null or timestamp_utc <= $end)
        and (regexp_matches(cast(data['event'] as varchar), '[0-9]\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]')
             -- IPv6: :: beside a hex digit, or eight full groups (not a time's 17:59:41)
             or regexp_matches(cast(data['event'] as varchar), '::[0-9A-Fa-f]|[0-9A-Fa-f]::|[0-9A-Fa-f]{1,4}(:[0-9A-Fa-f]{1,4}){7}')))
, leaf as (
    -- every string or number in the event outside System, with the field's name (the last named key of its path)
    select ev.doc_id, ev.host, ev.time, ev.event_id, ev.channel, ev.provider, ev.target,
        regexp_extract(t.fullkey, '([A-Za-z_][A-Za-z0-9_#]*)(\[[0-9]+\])*$', 1) as field,
        t.fullkey as path,
        coalesce(json_extract_string(t.value, '$'), cast(t.value as varchar)) as value
    from ev, json_tree(ev.j) as t
    where t.atom is not null
        and not starts_with(t.fullkey, '$.Event.System')
        and t.key is distinct from 'xmlns')  -- schema URIs (.../Microsoft.Windows/1.0.0.0)
, run as (
    -- maximal runs of dot-separated digits, with the character before (matched) and after (captured, must be
    -- empty): a letter, digit, _ or . on either side makes it part of a longer token (a package name's
    -- _1.0.38.0_, a correlation vector's .1.0.3.3, a file version). The character before isn't consumed twice,
    -- so 10.0.0.1,10.0.0.2 gives both
    select leaf.*, regexp_extract(m, '(^|[^A-Za-z0-9_.])([0-9]+(?:\.[0-9]+)+)((?:\.?[A-Za-z0-9_])?)', 2) as run,
        regexp_extract(m, '(^|[^A-Za-z0-9_.])([0-9]+(?:\.[0-9]+)+)((?:\.?[A-Za-z0-9_])?)', 3) as tail
    from (select leaf.*, unnest(regexp_extract_all(value, '(^|[^A-Za-z0-9_.])[0-9]+(?:\.[0-9]+)+(?:\.?[A-Za-z0-9_])?')) as m
          from leaf
          where regexp_matches(value, '[0-9]\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]')) as leaf)
, ip as (
    select *, cast(p[1] as integer) as a, cast(p[2] as integer) as b, cast(p[3] as integer) as c,
        cast(p[4] as integer) as d
    from (select * exclude (m), string_split(run, '.') as p from run)
    where tail = '' and len(p) = 4
        and list_bool_and(list_transform(p, x -> length(x) <= 3 and (x = '0' or not starts_with(x, '0'))
                                                and cast(x as integer) <= 255)))
, scoped as (
    select *, a || '.' || b || '.' || c || '.' || d as address,
        case
            when a = 0 then 'unspecified / this network'
            when a = 10 or (a = 172 and b between 16 and 31) or (a = 192 and b = 168) then 'private'
            when a = 100 and b between 64 and 127 then 'shared (CGNAT)'
            when a = 127 then 'loopback'
            when a = 169 and b = 254 then 'link-local'
            when a = 192 and b = 0 and c = 0 then 'IETF protocol assignments'
            when (a = 192 and b = 0 and c = 2) or (a = 198 and b = 51 and c = 100) or (a = 203 and b = 0 and c = 113)
                then 'documentation'
            when a = 198 and b in (18, 19) then 'benchmarking'
            when a between 224 and 239 then 'multicast'
            when a = 255 and b = 255 and c = 255 and d = 255 then 'broadcast'
            when a >= 240 then 'reserved'
            else 'public'
        end as scope,
        cast(a as bigint) * 16777216 + b * 65536 + c * 256 + d as n,
        case when regexp_matches(lower(field), 'version|revision|(^|_)ver$') then 'field named like a version'
             when regexp_matches(lower(value), '(version[^0-9\r\n]{0,10}|(^|[^a-z])ver[^a-z0-9\r\n]{0,3})' || regexp_escape(run) || '($|[^0-9])')
                 then 'follows the word version'
             -- a sigcheck-style file listing (PowerShell 800's ConvertFrom-Csv of Path, ..., Machine Type, Binary
             -- Version, ...): the binary version follows the machine type
             when regexp_matches(lower(value), '(16|32|64)-bit[^0-9a-z\r\n]{0,8}' || regexp_escape(run) || '($|[^0-9])')
                 or regexp_matches(lower(value), '(^|[^0-9.])' || regexp_escape(run) || '[^0-9\r\n]{0,16}(16|32|64)-bit')
                 then 'a file version (beside the machine type)'
             when lower(field) = 'correlationvector' then 'a correlation vector'
             -- a Windows package identity (Package_for_KB2808735~31bf3856ad364e35~x86~~6.0.1.3)
             when contains(value, '~' || run) then 'a package version (after ~)'
             -- service and performance-counter names that end in a version (Windows Presentation Foundation Font
             -- Cache 3.0.0.0, SMSvcHost 4.0.0.0), only in these providers' paramN fields, which hold a name, never an address
             when provider in ('Service Control Manager', 'Microsoft-Windows-LoadPerf') and regexp_matches(field, '^param[0-9]+$')
                 and regexp_matches(value, '[A-Za-z] ' || regexp_escape(run) || '$')
                 then 'the version in a service or counter name'
             -- Sysmon 13's Details is the data of the registry value TargetObject names
             when provider = 'Microsoft-Windows-Sysmon' and field = 'Details' and regexp_matches(lower(coalesce(target, '')), 'version')
                 then 'registry data of a value named like a version'
             when provider = 'MsiInstaller' then 'MsiInstaller: a product version'
             when provider = 'Application Error' then 'Application Error: an application or module version'
             when provider = 'Application Hang' then 'Application Hang: an application version'
             when provider = 'Windows Error Reporting' then 'Windows Error Reporting: a bucket parameter (often a version)'
             when provider = 'Microsoft-Windows-WindowsUpdateClient' and field = 'updateTitle'
                 then 'Windows Update: an update title (a version)'
             when (contains(value, '\' || run || '\') and not contains(value, '\\' || run || '\'))
                 or (contains(value, '/' || run || '/') and not contains(value, '//' || run || '/'))
                 -- the end of a folder name with more before it (C:\Windows\INF\MSDTC Bridge 3.0.0.0\0000): a local
                 -- path's, never a UNC host's
                 or (contains(value, run || '\') and not contains(value, '\\' || run || '\')
                     and regexp_matches(value, '(^|[^A-Za-z])[A-Za-z]:\\'))
                 then 'a folder name in a path'
             when regexp_matches(lower(field), 'mask') or (a = 255 and d in (0, 128, 192, 224, 240, 248, 252, 254))
                 then 'looks like a subnet mask'
             when contains(lower(value), '::ffff:' || a || '.' || b || '.' || c || '.' || d) then 'IPv4-mapped IPv6'
             -- X.500 attribute types, object classes and X.509 certificate extensions (certutil's "2.5.29.14: Flags = 0")
             when a = 2 and b = 5 and c in (4, 6, 29) then 'an X.500 / X.509 object identifier'
        end as note
    from ip)
, run6 as (
    -- IPv6 candidates: hex groups and colons, not inside a longer token (the same boundary rule as IPv4: a letter,
    -- digit, _ or . before, a letter, digit, _ or .x after -- so ::ffff:10.0.0.5 is IPv4's, and [Convert]::FromX
    -- is not ::f), with an optional %zone
    select leaf.*,
        lower(regexp_extract(m, '(^|[^0-9A-Za-z_:.])([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(%[0-9A-Za-z]+)?((?:\.?[0-9A-Za-z_])?)', 2)) as c,
        regexp_extract(m, '(^|[^0-9A-Za-z_:.])([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(%[0-9A-Za-z]+)?((?:\.?[0-9A-Za-z_])?)', 4) as tail
    from (select leaf.*, unnest(regexp_extract_all(value,
                 '(^|[^0-9A-Za-z_:.])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?:%[0-9A-Za-z]+)?(?:\.?[0-9A-Za-z_])?')) as m
          from leaf
          where regexp_matches(value, '::[0-9A-Fa-f]|[0-9A-Fa-f]::|::$|^::|[0-9A-Fa-f]{1,4}(:[0-9A-Fa-f]{1,4}){7}')) as leaf)
, ip6 as (
    -- valid layouts only, expanded to eight 4-digit groups
    select *, list_transform(groups, x -> lpad(x, 4, '0')) as g,
        array_to_string(list_transform(groups, x -> lpad(x, 4, '0')), ':') as full6
    from (select * exclude (lg, rg),
              case when contains(c, '::') then lg || list_transform(range(8 - len(lg) - len(rg)), x -> '0') || rg
                   else string_split(c, ':') end as groups,
              len(lg) + len(rg) as explicit
          from (select *, case when split_part(c, '::', 1) = '' then [] else string_split(split_part(c, '::', 1), ':') end as lg,
                        case when split_part(c, '::', 2) = '' then [] else string_split(split_part(c, '::', 2), ':') end as rg
                from run6
                where tail = '' and not contains(c, ':::')
                    and (length(c) - length(replace(c, '::', ''))) <= 2))
    where len(groups) = 8 and list_bool_and(list_transform(groups, x -> length(x) between 1 and 4))
        and (not contains(c, '::') and explicit = 0 or not contains(c, '::') or explicit <= 7)
        -- a short compressed form must look like an address (not a script's x[1::2] or a::b): ::1, ::, or a
        -- first group of 3+ characters (fe80::1, ff02::c, 2001:db8::5)
        and (not contains(c, '::') or explicit >= 4 or c = '::1' or c = '::'
             or (explicit >= 1 and starts_with(c, groups[1]) and length(groups[1]) >= 3)))
, scoped6 as (
    select *,
        case
            when full6 = '0000:0000:0000:0000:0000:0000:0000:0000' then 'unspecified / this network'
            when full6 = '0000:0000:0000:0000:0000:0000:0000:0001' then 'loopback'
            when starts_with(full6, '0000:0000:0000:0000:0000:ffff:') then 'IPv4-mapped'
            when starts_with(full6, '0064:ff9b:0000:0000:0000:0000:') then 'NAT64'
            when regexp_matches(full6, '^fe[89ab]') then 'link-local'
            when regexp_matches(full6, '^f[cd]') then 'unique local (private)'
            when starts_with(full6, 'ff') then 'multicast'
            when starts_with(full6, '2001:0db8:') then 'documentation'
            when starts_with(full6, '2001:0000:') then 'Teredo'
            when starts_with(full6, '2002:') then '6to4'
            when regexp_matches(full6, '^[23]') then 'public'
            else 'reserved'
        end as scope6,
        -- the IPv4 address in two groups (hex): 6to4's in groups 2-3, Teredo's server in 3-4, its client (XOR ffff)
        -- and NAT64's in 7-8
        list_transform([g[2], g[3]], x -> cast(('0x' || substr(x, 1, 2)) as integer) || '.' || cast(('0x' || substr(x, 3, 2)) as integer)) as v4_23,
        list_transform([g[3], g[4]], x -> cast(('0x' || substr(x, 1, 2)) as integer) || '.' || cast(('0x' || substr(x, 3, 2)) as integer)) as v4_34,
        list_transform([g[7], g[8]], x -> cast(('0x' || substr(x, 1, 2)) as integer) || '.' || cast(('0x' || substr(x, 3, 2)) as integer)) as v4_78,
        list_transform([g[7], g[8]], x -> (255 - cast(('0x' || substr(x, 1, 2)) as integer)) || '.' || (255 - cast(('0x' || substr(x, 3, 2)) as integer))) as teredo_client
    from ip6)
, found as (
    select doc_id, host, time, event_id, channel, field, value, address, address as written, 4 as version, scope, n, note
    from scoped
    union all
    select doc_id, host, time, event_id, channel, field, value, full6, c, 6, scope6, null,
        case scope6
            when '6to4' then '6to4: carries IPv4 ' || array_to_string(v4_23, '.')
            when 'NAT64' then 'NAT64: carries IPv4 ' || array_to_string(v4_78, '.')
            when 'IPv4-mapped' then 'IPv4-mapped: ' || array_to_string(v4_78, '.')
            when 'Teredo' then 'Teredo: client ' || array_to_string(teredo_client, '.') || ', server ' || array_to_string(v4_34, '.')
        end
    from scoped6)
, tcpip as (
    -- the host's own TCP/IP settings (SYSTEM Tcpip\Parameters\Interfaces), one row per address named
    select computer_name as host, r.role, r.field, r.mask_field,
        regexp_extract_all(cast(data[r.field] as varchar), '[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}') as addresses,
        regexp_extract_all(cast(data[r.mask_field] as varchar), '[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}') as masks
    from records,
        (values ('IPAddress', 'own address', 'SubnetMask'), ('DhcpIPAddress', 'own address', 'DhcpSubnetMask'),
                ('DefaultGateway', 'gateway', null), ('DhcpDefaultGateway', 'gateway', null),
                ('NameServer', 'DNS server', null), ('DhcpNameServer', 'DNS server', null),
                ('DhcpServer', 'DHCP server', null)) as r(field, role, mask_field)
    where artifact_type = 'network:tcpip_interface'
        and ($host is null or computer_name = $host)
        and data[r.field] is not null)
, roles as (
    select host, address, string_agg(distinct role, ', ' order by role) as role
    from (select host, role, unnest(addresses) as address from tcpip)
    group by all)
, subnets as (
    -- each own address with its mask (IPAddress pairs with SubnetMask by position): the subnet and its broadcast
    select distinct host, net, mask, net + (4294967295 - mask) as bcast
    from (select host, mask, own & mask as net
          from (select host,
                    list_reduce(list_transform(string_split(u.own, '.'), x -> cast(x as bigint)), (acc, x) -> acc * 256 + x)
                        as own,
                    list_reduce(list_transform(string_split(u.mask, '.'), x -> cast(x as bigint)), (acc, x) -> acc * 256 + x)
                        as mask
                from (select host, addresses[i] as own, masks[i] as mask
                      from (select *, unnest(range(1, len(addresses) + 1)) as i from tcpip where role = 'own address')) as u
                where u.mask is not null and u.mask <> '0.0.0.0'))
    where mask between 2147483648 and 4294967292)  -- /1 to /30
, docnote as (
    -- An event in which any mention of an address is noted as not being one (a version, a folder name, a mask, an
    -- OID) counts as noted for that address: PowerShell 800's file listings give each version twice, as
    -- "Binary Version=5.0.1.1" and as a bare CSV cell, and the second alone kept every such event "without a note".
    -- Notes that describe a real address don't count: IPv6's (Teredo, 6to4, NAT64), and IPv4-mapped IPv6
    -- (::ffff:a.b.c.d, how a dual-stack Windows service writes an IPv4 peer -- 4624's IpAddress, RDP, SMB -- counting
    -- it hid real connection addresses with the versions)
    select host, address, doc_id, bool_or(note is not null and version = 4 and note <> 'IPv4-mapped IPv6') as not_address
    from found group by all)
, grouped as (
    -- ties broken (same length, same second): the same row on every run
    select s.host, s.address, any_value(s.version) as version, arg_min(s.written, (length(s.written), s.written)) as shown,
        any_value(s.scope) as scope,
        nullif(concat_ws(', ', any_value(r.role),
            case when bool_or(s.n = sn.bcast) then 'the subnet''s broadcast'
                 when bool_or(sn.net is not null) and any_value(r.role) is null then 'on the host''s subnet' end), '')
            as role,
        count(distinct s.doc_id) as events, min(s.time) as first, max(s.time) as last,
        list_sort(list(distinct s.channel)) as logs,
        list_sort(list(distinct s.event_id)) as event_ids,
        list_sort(list(distinct s.field)) as fields,
        count(distinct s.doc_id) filter (where not dn.not_address) as events_without_note,
        string_agg(distinct s.note, ' | ' order by s.note) as notes,
        arg_min(left(s.value, 300), (s.time, s.doc_id, s.value)) as first_value,
        arg_min(s.doc_id, (s.time, s.doc_id)) as first_doc_id
    from found s
        join docnote dn on dn.host = s.host and dn.address = s.address and dn.doc_id = s.doc_id
        left join roles r on r.host = s.host and r.address = s.address
        left join subnets sn on sn.host = s.host and (s.n & sn.mask) = sn.net
    group by s.host, s.address)
select host, shown as address, version, scope, role, events, events_without_note, first, last, logs, event_ids,
    fields, notes, first_value, first_doc_id
from grouped
where $text is null
    or contains(lower(concat_ws(' ', shown, address, scope, role, notes, first_value, array_to_string(logs, ' '),
                                array_to_string(fields, ' '))), lower($text))
order by host, events_without_note = 0,
    case scope when 'public' then 0 when 'private' then 1 when 'unique local (private)' then 1
               when 'shared (CGNAT)' then 2 else 3 end,
    events desc, version, address

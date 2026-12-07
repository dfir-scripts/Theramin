-- description: Every program the LOLBAS catalogue lists (Windows binaries that can download, run, hide or bypass:
--   certutil, mshta, rundll32, regsvr32 ...) found in the execution evidence, one row per host, file_name, path and
--   source: Prefetch (the path from its loaded files), BAM, PCA, UserAssist, Security 4688, Sysmon 1, SRUM
--   (application resource usage), and Amcache and Shimcache (present on disk: their times aren't runs). Records,
--   first and last time, Prefetch's run count, Amcache's SHA-1s, users, and the command lines with their parents
--   (4688, Sysmon 1: up to 50 a row, newest first). Most of these are ordinary Windows use: the command lines and a
--   binary outside its usual folder are what to read. The case summary's LOLBAS page adds the catalogue's categories
--   and expected folders.
-- params: host, start, end
with names as (
  select unnest([
    -- lolbas names: written by scripts/update_lolbas.sh from reference/lolbas/lolbas.json, not by hand
    'acccheckconsole.exe', 'addinutil.exe', 'adplus.exe', 'advpack.dll', 'agentexecutor.exe', 'appcert.exe', 'appinstaller.exe', 'applaunch.exe',
    'applauncher.exe', 'appvlp.exe', 'aspnet_compiler.exe', 'at.exe', 'atbroker.exe', 'bash.exe', 'bcp.exe', 'bginfo.exe',
    'bitsadmin.exe', 'cdb.exe', 'certoc.exe', 'certreq.exe', 'certutil.exe', 'change.exe', 'cipher.exe', 'cl_invocation.ps1',
    'cl_loadassembly.ps1', 'cl_mutexverifiers.ps1', 'cmd.exe', 'cmdkey.exe', 'cmdl32.exe', 'cmstp.exe', 'colorcpl.exe', 'computerdefaults.exe',
    'comsvcs.dll', 'configsecuritypolicy.exe', 'conhost.exe', 'control.exe', 'coregen.exe', 'createdump.exe', 'csc.exe', 'cscript.exe',
    'csi.exe', 'customshellhost.exe', 'datasvcutil.exe', 'dbgsrv.exe', 'defaultpack.exe', 'desk.cpl', 'desktopimgdownldr.exe', 'devicecredentialdeployment.exe',
    'devinit.exe', 'devtoolslauncher.exe', 'devtunnel.exe', 'dfshim.dll', 'dfsvc.exe', 'diantz.exe', 'diskshadow.exe', 'dnscmd.exe',
    'dnx.exe', 'dotnet-counters.exe', 'dotnet-trace.exe', 'dotnet.exe', 'dsdbutil.exe', 'dtutil.exe', 'dump64.exe', 'dumpminitool.exe',
    'dxcap.exe', 'ecmangen.exe', 'esentutl.exe', 'eudcedit.exe', 'eventvwr.exe', 'excel.exe', 'expand.exe', 'explorer.exe',
    'extexport.exe', 'extrac32.exe', 'findstr.exe', 'finger.exe', 'fltmc.exe', 'forfiles.exe', 'fsi.exe', 'fsianycpu.exe',
    'fsutil.exe', 'ftp.exe', 'gpscript.exe', 'hh.exe', 'ie4uinit.exe', 'ieadvpack.dll', 'iediagcmd.exe', 'ieexec.exe',
    'ieframe.dll', 'ilasm.exe', 'imewdbld.exe', 'infdefaultinstall.exe', 'installutil.exe', 'intellitrace.exe', 'iscsicpl.exe', 'jsc.exe',
    'launch-vsdevshell.ps1', 'ldifde.exe', 'logger.exe', 'makecab.exe', 'manage-bde.wsf', 'mavinject.exe', 'mftrace.exe', 'microsoft.nodejstools.pressanykey.exe',
    'microsoft.workflow.compiler.exe', 'mmc.exe', 'mofcomp.exe', 'mpcmdrun.exe', 'mpiexec.exe', 'msaccess.exe', 'msbuild.exe', 'msconfig.exe',
    'mscopilot.exe', 'mscopilot_proxy.exe', 'msdeploy.exe', 'msdt.exe', 'msedge.exe', 'msedge_proxy.exe', 'msedgewebview2.exe', 'mshta.exe',
    'mshtml.dll', 'msiexec.exe', 'msohtmed.exe', 'msoxmled.exe', 'mspub.exe', 'msxsl.exe', 'netsh.exe', 'ngen.exe',
    'nmcap.exe', 'ntdsutil.exe', 'ntsd.exe', 'odbcad32.exe', 'odbcconf.exe', 'offlinescannershell.exe', 'onedrivestandaloneupdater.exe', 'openconsole.exe',
    'outlook.exe', 'pcalua.exe', 'pcwrun.exe', 'pcwutl.dll', 'pester.bat', 'photoviewer.dll', 'pixtool.exe', 'pktmon.exe',
    'pnputil.exe', 'powerpnt.exe', 'presentationhost.exe', 'print.exe', 'printbrm.exe', 'procdump.exe', 'protocolhandler.exe', 'provlaunch.exe',
    'psr.exe', 'pubprn.vbs', 'query.exe', 'rasautou.exe', 'rcsi.exe', 'rdrleakdiag.exe', 'reg.exe', 'regasm.exe',
    'regedit.exe', 'regini.exe', 'register-cimprovider.exe', 'regsvcs.exe', 'regsvr32.exe', 'remote.exe', 'replace.exe', 'reset.exe',
    'rpcping.exe', 'rundll32.exe', 'runexehelper.exe', 'runonce.exe', 'runscripthelper.exe', 'sc.exe', 'schtasks.exe', 'scp.exe',
    'scriptrunner.exe', 'scrobj.dll', 'setres.exe', 'settingsynchost.exe', 'setupapi.dll', 'setupugc.exe', 'sftp.exe', 'shdocvw.dll',
    'shell32.dll', 'shimgvw.dll', 'sigverif.exe', 'sqldumper.exe', 'sqlps.exe', 'sqltoolsps.exe', 'squirrel.exe', 'ssh.exe',
    'stordiag.exe', 'syncappvpublishingserver.exe', 'syncappvpublishingserver.vbs', 'syssetup.dll', 'tar.exe', 'te.exe', 'teams.exe', 'testwindowremoteagent.exe',
    'tracker.exe', 'ttdinject.exe', 'tttracer.exe', 'unregmp2.exe', 'update.exe', 'url.dll', 'utilityfunctions.ps1', 'vbc.exe',
    'verclsid.exe', 'visio.exe', 'visualuiaverifynative.exe', 'vsdiagnostics.exe', 'vshadow.exe', 'vsiisexelauncher.exe', 'vsjitdebugger.exe', 'vslaunchbrowser.exe',
    'vsls-agent.exe', 'vssadmin.exe', 'vstest.console.exe', 'wab.exe', 'wbadmin.exe', 'wbemtest.exe', 'wfc.exe', 'wfmformat.exe',
    'windbg.exe', 'winfile.exe', 'winget.exe', 'winproj.exe', 'winrm.vbs', 'winword.exe', 'wlrmdr.exe', 'wmic.exe',
    'workfolders.exe', 'write.exe', 'wsb.exe', 'wscript.exe', 'wsl.exe', 'wslc.exe', 'wsreset.exe', 'wt.exe',
    'wuauclt.exe', 'xbootmgr.exe', 'xbootmgrsleep.exe', 'xsd.exe', 'xwizard.exe', 'zipfldr.dll'
    -- lolbas names end
  ]) as name),
r as (
    select doc_id, computer_name as host, timestamp_utc as time, artifact_type, "user", data
    from records
    where artifact_type in ('prefetch_run_event', 'prefetch_metadata', 'bam', 'amcache:file', 'shimcache',
                            'user_activity:userassist', 'pca:app_launch', 'evtx:event_id_4688', 'evtx:event_id_1',
                            'srum:application_resource_usage')
        and ($host is null or computer_name = $host)
        and ($start is null or timestamp_utc >= $start or artifact_type = 'prefetch_metadata')
        and ($end is null or timestamp_utc <= $end or artifact_type = 'prefetch_metadata')),
-- Prefetch's own path: the loaded file whose name is the program's
pf as (
    select host, json_extract_string(data['prefetch_filename'], '$') as pf_file,
        list_filter(json_extract_string(data['loaded_files'], '$[*].filename'),
            f -> ends_with(upper(f), '\' || upper(json_extract_string(data['executable_name'], '$'))))[1] as pf_path
    from r where artifact_type = 'prefetch_metadata'),
e as (
    select r.doc_id, r.host, r.time, r.artifact_type as source,
        case r.artifact_type
            when 'prefetch_run_event' then coalesce(pf.pf_path, json_extract_string(r.data['executable_name'], '$'))
            when 'bam' then json_extract_string(r.data['executable_path'], '$')
            when 'amcache:file' then json_extract_string(r.data['full_path'], '$')
            when 'shimcache' then json_extract_string(r.data['path'], '$')
            when 'user_activity:userassist' then json_extract_string(r.data['name'], '$')
            when 'pca:app_launch' then json_extract_string(r.data['full_path'], '$')
            when 'evtx:event_id_4688' then json_extract_string(r.data['event'], '$.Event.EventData.NewProcessName')
            when 'evtx:event_id_1' then json_extract_string(r.data['event'], '$.Event.EventData.Image')
            else regexp_replace(json_extract_string(r.data['application'], '$'), '\s+\[[^\]]*\]\s*$', '') end as path,
        case r.artifact_type
            when 'evtx:event_id_4688' then nullif(json_extract_string(r.data['event'], '$.Event.EventData.CommandLine'), '')
            when 'evtx:event_id_1' then nullif(json_extract_string(r.data['event'], '$.Event.EventData.CommandLine'), '')
            end as command_line,
        case r.artifact_type
            when 'evtx:event_id_4688' then nullif(json_extract_string(r.data['event'], '$.Event.EventData.ParentProcessName'), '')
            when 'evtx:event_id_1' then nullif(json_extract_string(r.data['event'], '$.Event.EventData.ParentImage'), '')
            end as parent,
        case r.artifact_type
            when 'evtx:event_id_4688' then nullif(nullif(json_extract_string(r.data['event'], '$.Event.EventData.SubjectDomainName'), '-')
                || '\' || json_extract_string(r.data['event'], '$.Event.EventData.SubjectUserName'), '')
            when 'evtx:event_id_1' then json_extract_string(r.data['event'], '$.Event.EventData.User')
            when 'srum:application_resource_usage' then json_extract_string(r.data['user_identifier'], '$')
            else r."user" end as account,
        case r.artifact_type
            when 'prefetch_run_event' then try_cast(json_extract_string(r.data['run_count'], '$') as bigint)
            when 'user_activity:userassist' then try_cast(json_extract_string(r.data['run_count'], '$') as bigint)
            end as run_count,
        case when r.artifact_type = 'amcache:file' then lower(json_extract_string(r.data['sha1'], '$')) end as sha1,
        case when r.artifact_type = 'shimcache' then json_extract_string(r.data['executed'], '$') = 'true' end as executed,
        case r.artifact_type
            when 'evtx:event_id_4688' then json_extract_string(r.data['event'], '$.Event.System.Channel') = 'Security'
            when 'evtx:event_id_1' then json_extract_string(r.data['event'], '$.Event.System.Channel') = 'Microsoft-Windows-Sysmon/Operational'
            else true end as right_channel
    from r left join pf on r.artifact_type = 'prefetch_run_event' and pf.host = r.host
        and pf.pf_file = json_extract_string(r.data['prefetch_filename'], '$')
    where r.artifact_type <> 'prefetch_metadata'),
m as (
    select e.*, lower(regexp_extract(e.path, '[^\\/]+$')) as file_name
    from e where right_channel and e.path is not null),
hits as (select m.* from m join names on m.file_name = names.name),
cmd as (
    select host, file_name, path, source, command_line, parent, count(*) as n, max(time) as last
    from hits where command_line is not null group by all),
cmd_top as (
    select host, file_name, path, source, list({'command_line': command_line, 'parent': parent, 'count': n, 'last': last}
            order by last desc nulls last, command_line, parent)[1:50] as command_lines,
        count(*) as distinct_command_lines
    from cmd group by all)
select h.host, h.file_name, h.path, h.source, count(*) as records, min(h.time) as first, max(h.time) as last,
    max(h.run_count) as run_count, list_sort(list(distinct h.sha1) filter (where h.sha1 is not null)) as sha1s,
    list_sort(list(distinct h.account) filter (where h.account is not null and h.account <> '')) as users,
    bool_or(h.executed) as executed, c.distinct_command_lines, c.command_lines,
    list(h.doc_id order by h.time desc nulls last, h.doc_id)[1:10] as doc_ids
from hits h left join cmd_top c on c.host = h.host and c.file_name = h.file_name and c.path = h.path and c.source = h.source
group by h.host, h.file_name, h.path, h.source, c.distinct_command_lines, c.command_lines
order by h.host, h.file_name, h.path, h.source

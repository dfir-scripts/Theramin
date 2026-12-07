"""The AppX deployment log on the Software page: each package operation (add, register, stage, update, remove, ...)
from Microsoft-Windows-AppXDeploymentServer/Operational, one row per operation (read._read_appx_events).

An operation's events share the correlation ActivityID: 603 "Started deployment %1 operation on a package with main
parameter %2" (Path: the last part of that parameter -- a package or family name, AppxManifest.xml, an .msix file name,
or a 40-hex content hash for a download), 607 "Deployment %1 operation on package %2 has been de-queued and is running
for user SID %3", then 400 "Deployment %1 operation with target volume %4 on Package %2 from: %3 finished successfully"
or 401 "... failed with error %4", and 404 "AppX Deployment operation failed for package %2 with error %3. The specific
error text for this failure is: %1". Checked on TESTRD-04 (239 of 242 finished operations have their 603 and 607) and
TESTPC03 (268 of 268 have a 607).

DeploymentOperation's names are Windows' own: the provider manifest's DeploymentOperationEnumMap, read from TESTPC03's
AppXDeploymentServer.dll (WEVT_TEMPLATE, VMAP) and its en-US .mui message table -- as are the messages above.
"""
from __future__ import annotations

import re
from typing import Optional

from ._common import rec

DEPLOYMENT_OPERATION = {
    0: "Invalid", 1: "Add", 2: "Remove", 3: "Update", 4: "Stage", 5: "DeStage", 6: "Register",
    7: "Get list of registered packages", 8: "Fix staged packages", 9: "Delete all files of the package",
    10: "RegisterByPackageFullName", 11: "StageUserData", 12: "PreRegisterPackage", 13: "MovePackageOperation",
    14: "AddVolumeOperation", 15: "DeleteVolumeOperation", 16: "SetVolumeOfflineOperation",
    17: "SetVolumeOnlineOperation", 18: "GetDefaultVolumeOperation", 19: "SetDefaultVolumeOperation",
    20: "RegisterByPackageFamilyName", 22: "GeneratePreviewTilesOperation", 23: "ResetApplicationDataOperation",
    24: "ResetAllApplicationDataForUserOperation", 25: "ResumeOperation", 26: "ResetSingleApplicationDataOperation",
    27: "OnDemandRegisterOperation", 28: "AddByPackageFamilyNameOperation", 29: "ProvisionPackageOperation",
    30: "AddFromAppInstallerOperation", 31: "UpdateUsingAppInstallerOperation", 32: "RegisterPackageOnLogonForUserOperation",
    33: "DeprovisionPackageOperation", 34: "SetMutablePackagesOnlineOperation", 35: "StageByAppInstallerOperation",
    36: "RepairPackageOperation", 37: "ResetPackageOperation", 38: "RemediateMutableMsixvcPackagesOperation",
}
# Operations that put a package on the machine or a user's account, and ones that take it off
INSTALL_OPERATIONS = {"Add", "Update", "Stage", "Register", "RegisterByPackageFullName", "RegisterByPackageFamilyName",
                      "OnDemandRegisterOperation", "AddByPackageFamilyNameOperation", "ProvisionPackageOperation",
                      "AddFromAppInstallerOperation", "UpdateUsingAppInstallerOperation",
                      "RegisterPackageOnLogonForUserOperation", "StageByAppInstallerOperation"}
REMOVE_OPERATIONS = {"Remove", "DeprovisionPackageOperation"}
APP_INSTALLER_OPERATIONS = {"AddFromAppInstallerOperation", "UpdateUsingAppInstallerOperation", "StageByAppInstallerOperation"}
# Windows tidying its own packages and volumes: hidden by default on the page
ROUTINE_OPERATIONS = {"Invalid", "DeStage", "Get list of registered packages", "Fix staged packages",
                      "Delete all files of the package", "StageUserData", "PreRegisterPackage", "AddVolumeOperation",
                      "DeleteVolumeOperation", "SetVolumeOfflineOperation", "SetVolumeOnlineOperation",
                      "GetDefaultVolumeOperation", "SetDefaultVolumeOperation", "GeneratePreviewTilesOperation",
                      "ResumeOperation", "SetMutablePackagesOnlineOperation", "RemediateMutableMsixvcPackagesOperation"}
# Callers that are a script host: a package added from a script is how sideloaded MSIX packages usually arrive
SCRIPT_CALLERS = {"powershell.exe", "pwsh.exe", "powershell_ise.exe", "cmd.exe", "wscript.exe", "cscript.exe",
                  "mshta.exe", "rundll32.exe", "regsvr32.exe", "wmic.exe"}
INSTALLER_CALLERS = {"appinstaller.exe", "windowspackagemanagerserver.exe", "winget.exe"}
ROW_LIMIT = 3000   # per host, the newest
WELL_KNOWN = {"S-1-5-18": "SYSTEM", "S-1-5-19": "LOCAL SERVICE", "S-1-5-20": "NETWORK SERVICE"}


def operation_name(value) -> Optional[str]:
    try:
        return DEPLOYMENT_OPERATION.get(int(str(value).strip()), str(value))
    except (TypeError, ValueError):
        return str(value) if value not in (None, "") else None


def caller_kind(caller: Optional[str]) -> Optional[str]:
    """service / user / script / installer / other, from CallingProcess ("svchost.exe,wuauserv", "powershell.exe")."""
    if not caller:
        return None
    exe = caller.split(",")[0].strip().lower()
    if exe in ("svchost.exe", "mighost.exe", "sihost.exe", "services.exe", "dllhost.exe", "taskhostw.exe"):
        return "service"
    if exe == "explorer.exe":
        return "shell"   # registers a user's packages at logon (TESTPC03: Teams, Client.CBS)
    if exe in ("systemsettings.exe", "startmenuexperiencehost.exe", "winstore.app.exe"):
        return "user"   # Settings, the Start menu, the Store app: someone at the screen
    if exe in SCRIPT_CALLERS:
        return "script"
    if exe in INSTALLER_CALLERS:
        return "installer"
    return "other"


def via(caller: Optional[str], source: Optional[str], install: bool = True) -> Optional[str]:
    """What asked for it, in words, where the caller says so. The source (PackageSourceUri) is where the package came
    from, logged on its removal too: it only says how an install arrived."""
    c, s = (caller or "").lower(), (source or "").lower() if install else ""
    if c.startswith("systemsettings.exe"):
        return "Settings app (a user)"
    if c.startswith("startmenuexperiencehost.exe"):
        return "Start menu (a user)"
    if c.startswith("explorer.exe"):
        return "Explorer (the shell, often at logon)"
    if c.startswith("winstore.app.exe"):
        return "Microsoft Store app (a user)"
    if s.startswith("x-windowsupdate:") or ",wuauserv" in c:
        return "Windows Update / Store"
    if ",installservice" in c:
        return "Store (InstallService)"
    if ",appreadiness" in c:
        return "AppReadiness (setting up a user)"
    if c.startswith("mighost.exe"):
        return "Windows upgrade (mighost)"
    if s.startswith(("http:", "https:")):
        return "Web download"
    return None


def family(full_name: Optional[str]) -> Optional[str]:
    """Name_Version_Architecture_ResourceId_PublisherId -> Name_PublisherId."""
    parts = (full_name or "").split("_")
    return f"{parts[0]}_{parts[-1]}" if len(parts) >= 5 else None


def _sid_names(recs: dict) -> dict:
    names = dict(WELL_KNOWN)
    for r in recs.get("appx:package", []):
        for u in r["data"].get("users") or []:
            if u.get("sid") and u.get("user"):
                names.setdefault(u["sid"], u["user"])
    for r in recs.get("appx:user_registered", []):
        if r["data"].get("sid") and r.get("user"):
            names.setdefault(r["data"]["sid"], r["user"])
    for r in recs.get("security:user_profile", []):
        d = r["data"]
        sid, path = d.get("sid"), d.get("profile_image_path")
        if sid and path:
            names.setdefault(sid, re.split(r"[\\/]", str(path).rstrip("\\/"))[-1])
    return names


def appx_events_section(recs: dict) -> dict:
    events = recs.get("_appx_events") or []
    names = _sid_names(recs)
    installed = {r["data"].get("family") for r in recs.get("appx:package", []) if r["data"].get("family")}
    have_db = bool(installed)   # the StateRepository database was read: what is installed now is known
    groups: dict = {}
    order = []
    for i, e in enumerate(events):
        key = e.get("activity") or f"_{i}"   # no ActivityID: an event of its own
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(e)
    rows = []
    for key in order:
        evs = groups[key]
        by = {}
        for e in evs:
            by.setdefault(e["event_id"], []).append(e)
        end = (by.get(400) or by.get(401) or [None])[-1]
        start = (by.get(603) or [None])[0]
        if not end and not start:
            continue   # a 404 or 607 alone: shown with its operation when there is one
        first = end or start
        d_end, d_start = (end or {}).get("data") or {}, (start or {}).get("data") or {}
        dq = [e["data"] for e in by.get(607, [])]
        op = operation_name(d_end.get("DeploymentOperation", d_start.get("DeploymentOperation",
                                                                            (dq[0] if dq else {}).get("DeploymentOperation"))))
        package = d_end.get("PackageFullName") or (dq[0].get("PackageFullName") if dq else None)
        sids = []
        for d in dq:
            if d.get("UserSid") and d["UserSid"] not in sids:
                sids.append(d["UserSid"])
        caller = d_end.get("CallingProcess") or d_start.get("CallingProcess") or next(
            (d.get("CallingProcess") for d in dq if d.get("CallingProcess")), None)
        source = d_end.get("PackageSourceUri") or None
        failed = bool(by.get(401))
        error_text = None
        for e in by.get(404, []):
            vals = list((e.get("data") or {}).values())
            error_text = str(vals[0]).strip() if vals else None
        result = "failed" if failed else ("ok" if end else "no result logged")
        docs = [e["doc_id"] for e in evs if e.get("doc_id")]
        row = {
            **rec(*[{"doc_id": x} for x in docs]),
            "time": first["time"], "started": start["time"] if start else None, "operation": op,
            "package": package, "parameter": (d_start.get("Path") or "").strip() or None,
            "users": [{"sid": s, "user": names.get(s)} for s in sids],
            "caller": caller, "caller_kind": caller_kind(caller), "via": via(caller, source, op not in REMOVE_OPERATIONS),
            "source": source,
            "result": result, "error": d_end.get("ErrorCode") if failed else None, "error_text": error_text,
            "volume": d_end.get("MountPoint"), "routine": op in ROUTINE_OPERATIONS,
            "kind": "install" if op in INSTALL_OPERATIONS else "remove" if op in REMOVE_OPERATIONS else
                    "routine" if op in ROUTINE_OPERATIONS else "other",
            "app_installer": op in APP_INSTALLER_OPERATIONS,
            # no package of this family is installed now (any version): removed, or gone without a logged removal
            "not_installed": bool(have_db and package and family(package) and family(package) not in installed),
        }
        rows.append(row)
    rows.sort(key=lambda r: r["time"] or "", reverse=True)
    shown = rows[:ROW_LIMIT]
    meaningful = [r for r in rows if not r["routine"]]
    removed_fams = {family(r["package"]) for r in meaningful if r["kind"] == "remove" and r["result"] == "ok"}
    label = lambda r: r["package"] or r["parameter"] or "?"
    summary = {
        "operations": len(rows), "shown": len(shown), "failed": sum(r["result"] == "failed" for r in meaningful),
        # removed and not installed again (every removal when the database wasn't read)
        "removed": sorted({family(r["package"]) for r in meaningful if r["kind"] == "remove" and r["result"] == "ok" and
                           r["package"] and (not have_db or r["not_installed"])}),
        # installed once, not installed now, no removal of it logged (the log rolled over, or removed another way)
        "gone": sorted({family(r["package"]) for r in meaningful if r["kind"] == "install" and r["result"] == "ok" and
                        r["not_installed"] and family(r["package"]) not in removed_fams}),
        "by_script": sorted({f'{label(r)} ({r["caller"]})' for r in meaningful
                             if r["caller_kind"] == "script" and r["kind"] == "install"}),
        "by_app_installer": sorted({f'{label(r)} ({r["operation"]}{", " + r["caller"] if r["caller"] else ""})' for r in meaningful
                                    if r["kind"] == "install" and (r["app_installer"] or r["caller_kind"] == "installer")}),
        "database": have_db,
        "first": rows[-1]["time"] if rows else None, "last": rows[0]["time"] if rows else None,
    }
    return {"rows": shown, "summary": summary}


__all__ = ["appx_events_section", "operation_name", "caller_kind", "via", "family", "DEPLOYMENT_OPERATION",
           "ROUTINE_OPERATIONS", "INSTALL_OPERATIONS", "REMOVE_OPERATIONS"]

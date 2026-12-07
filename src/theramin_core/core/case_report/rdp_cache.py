"""The RDP bitmap cache on the Remote Desktop page: each user's cache files (th_rdp_bitmap_cache_parser.py) and the
images written for them, as paths relative to the case folder (the page links them beside itself, or through the
case server's /image when served).

The image folder named in a record is where the parser wrote it; the host folder is found from the database's place
(as source_files_section does), so a case folder moved since still links.
"""
from __future__ import annotations

from pathlib import Path

from ._common import rec

IMAGE_SUBDIR = "Network_Info/RDP_Bitmap_Cache"


def _host_dir(db: Path, image_folder: str) -> tuple[Path, str]:
    """(the host folder on disk, its name) for an image folder <...>/<HOST>/Network_Info/RDP_Bitmap_Cache/<user>."""
    parts = Path(image_folder).parts
    folder = parts[-4] if len(parts) >= 4 else ""
    return (db.parent if db.parent.name == folder else db.parent / folder), folder


def rdp_cache_section(db: Path, recs: dict) -> dict:
    files = []
    for r in recs.get("rdp_bitmap_cache:file", []):
        d = r["data"]
        row = {"user": d.get("user") or r.get("user"), "file": d.get("file"), "format": d.get("format"),
               "bpp": d.get("bpp"), "size": d.get("size"), "modified": r.get("timestamp"), "tiles": d.get("tiles") or 0,
               "solid_tiles": d.get("solid_tiles") or 0, "compressed_tiles": d.get("compressed_tiles") or 0,
               "old_data_tiles": d.get("old_data_tiles") or 0, "problems": d.get("problems") or [],
               "path": d.get("path"), "collages": [], "tiles_zip": None, **rec(r)}
        if d.get("image_folder"):
            host_dir, folder = _host_dir(db, d["image_folder"])
            user_dir = Path(d["image_folder"]).name
            base = f"{folder}/{IMAGE_SUBDIR}/{user_dir}"
            on_disk = host_dir / IMAGE_SUBDIR / user_dir
            row["collages"] = [f"{base}/{c}" for c in d.get("collages") or [] if (on_disk / c).is_file()]
            if d.get("tiles_zip") and (on_disk / d["tiles_zip"]).is_file():
                row["tiles_zip"] = f"{base}/{d['tiles_zip']}"
            row["images_missing"] = bool(d.get("collages")) and not row["collages"]
        files.append(row)
    files.sort(key=lambda f: ((f["user"] or "").lower(), (f["file"] or "").lower()))
    with_tiles = [f for f in files if f["tiles"]]
    return {"files": files, "summary": {"files": len(files), "tiles": sum(f["tiles"] for f in files),
                                        "users": sorted({f["user"] for f in with_tiles if f["user"]}),
                                        "last_modified": max((f["modified"] for f in with_tiles if f["modified"]), default=None)}}


__all__ = ["IMAGE_SUBDIR", "rdp_cache_section"]

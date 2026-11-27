#!/usr/bin/env python3
"""Expand the firmware benchmark: download -> extract -> stage target binary.

For each candidate firmware it downloads the vendor archive, unpacks it with
binwalk, locates the network-facing CGI/httpd ELF target, and stages that binary
so campaign_runner can produce an IDA export and run the pipeline.  A staging
manifest entry is written per firmware; already-staged firmware are skipped so
the step is resumable.

Only real, HEAD-verified vendor URLs are used (see expansion_candidates_*.json);
nothing here fabricates firmware.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

PAPER = Path("/root/usenix-firmfuzz-paper")
OUT_ROOT = PAPER / "experiment_SP"
DL_DIR = PAPER / "dataset" / "firmware" / "expansion"
WORK = OUT_ROOT / "expansion_work"
STAGED = OUT_ROOT / "expansion_staged"
MANIFEST = OUT_ROOT / "expansion_manifest.json"

# Target-binary preference: network-facing CGI first, then the web server.
TARGET_NAMES = ["cgibin", "cstecgi.cgi", "httpd", "lighttpd", "uhttpd", "goahead"]
TARGET_DIR_HINTS = ["cgi-bin", "htdocs", "sbin", "bin", "www", "usr/bin", "usr/sbin"]


def _slug(text: str) -> str:
    return "".join(c if c.isalnum() or c in "-_" else "_" for c in text).strip("_").lower()


def _is_elf(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            return fh.read(4) == b"\x7fELF"
    except OSError:
        return False


def download(cand: Dict[str, Any]) -> Optional[Path]:
    DL_DIR.mkdir(parents=True, exist_ok=True)
    dest = DL_DIR / cand["filename"]
    if dest.is_file() and dest.stat().st_size > 500_000:
        return dest
    print(f"  downloading {cand['filename']} ({cand['size']//1024}KB)")
    r = subprocess.run(["curl", "-sk", "-m", "600", "-o", str(dest), cand["url"]],
                       capture_output=True)
    if r.returncode != 0 or not dest.is_file() or dest.stat().st_size < 500_000:
        print(f"  download FAILED: {cand['filename']}")
        return None
    return dest


def extract(archive: Path, label: str) -> Optional[Path]:
    """binwalk-extract the archive; return the extraction root."""
    workdir = WORK / label
    workdir.mkdir(parents=True, exist_ok=True)
    # The vendor zip usually wraps a .bin; unzip then binwalk the .bin.
    if archive.suffix.lower() == ".zip":
        subprocess.run(["unzip", "-o", "-q", str(archive), "-d", str(workdir)],
                       capture_output=True)
        bins = [p for p in workdir.rglob("*") if p.is_file()
                and p.suffix.lower() in (".bin", ".img", ".chk", ".web", ".trx")]
        inner = max(bins, key=lambda p: p.stat().st_size) if bins else archive
    else:
        inner = archive
    # D-Link SHRS = AES-encrypted/signed image binwalk cannot unpack; skip fast.
    try:
        with inner.open("rb") as fh:
            magic = fh.read(4)
        if magic == b"SHRS":
            print(f"  {label}: encrypted SHRS image, skipping")
            return None
    except OSError:
        pass
    subprocess.run(["binwalk", "-e", "-M", "--run-as=root", "-q",
                    "-C", str(workdir), str(inner)],
                   capture_output=True, cwd=str(workdir))
    return workdir


def find_target(root: Path) -> Optional[Path]:
    """Pick the best network-facing CGI/httpd ELF from an extracted rootfs."""
    candidates: List[Path] = []
    for p in root.rglob("*"):
        if not p.is_file() or not _is_elf(p):
            continue
        name = p.name.lower()
        if name in TARGET_NAMES or "cgi" in name or name in ("httpd", "lighttpd"):
            candidates.append(p)
    if not candidates:
        return None

    def score(p: Path) -> tuple:
        name = p.name.lower()
        pref = TARGET_NAMES.index(name) if name in TARGET_NAMES else len(TARGET_NAMES)
        cgi = 0 if "cgi" in name else 1
        return (pref, cgi, -p.stat().st_size)

    return sorted(candidates, key=score)[0]


def load_manifest() -> Dict[str, Any]:
    if MANIFEST.is_file():
        return json.loads(MANIFEST.read_text())
    return {}


def save_manifest(m: Dict[str, Any]) -> None:
    OUT_ROOT.mkdir(parents=True, exist_ok=True)
    MANIFEST.write_text(json.dumps(m, indent=2))


def stage_one(cand: Dict[str, Any], manifest: Dict[str, Any]) -> None:
    label = _slug(f"{cand['model']}_{cand['rev']}")
    if manifest.get(label, {}).get("staged"):
        print(f"  {label}: already staged")
        return
    print(f"[{label}] {cand['model']} {cand['rev']}")
    archive = download(cand)
    if not archive:
        manifest[label] = {"staged": False, "error": "download", **cand}
        save_manifest(manifest)
        return
    root = extract(archive, label)
    target = find_target(root) if root else None
    if not target:
        print(f"  {label}: no CGI/httpd ELF target found")
        manifest[label] = {"staged": False, "error": "no_target", **cand}
        save_manifest(manifest)
        return
    stage_dir = STAGED / label
    stage_dir.mkdir(parents=True, exist_ok=True)
    dest = stage_dir / "target_binary"
    dest.write_bytes(target.read_bytes())
    dest.chmod(0o755)
    arch = subprocess.run(["file", str(dest)], capture_output=True, text=True).stdout.strip()
    print(f"  {label}: staged {target.name} ({dest.stat().st_size} B)  {arch.split(':',1)[-1].strip()[:40]}")
    manifest[label] = {
        "staged": True, "label": label,
        "vendor": cand["vendor"], "model": cand["model"], "rev": cand["rev"],
        "target_binary": str(dest), "target_name": target.name,
        "source_url": cand["url"], "arch": arch.split(":", 1)[-1].strip()[:60],
        "pool": "additional",
    }
    save_manifest(manifest)


def main() -> None:
    cand_files = list(OUT_ROOT.glob("expansion_candidates_*.json"))
    cands: List[Dict[str, Any]] = []
    for f in cand_files:
        cands.extend(json.loads(f.read_text()))
    if len(sys.argv) > 1 and sys.argv[1] == "--limit":
        cands = cands[: int(sys.argv[2])]
    print(f"expanding: {len(cands)} candidate firmware")
    manifest = load_manifest()
    for cand in cands:
        try:
            stage_one(cand, manifest)
        except Exception as exc:  # never let one firmware abort the batch
            label = _slug(f"{cand.get('model')}_{cand.get('rev')}")
            print(f"  {label}: ERROR {type(exc).__name__}: {exc}")
            manifest[label] = {"staged": False, "error": f"{type(exc).__name__}", **cand}
            save_manifest(manifest)
    staged = sum(1 for v in manifest.values() if v.get("staged"))
    print(f"\nstaged {staged}/{len(manifest)} firmware -> {STAGED}")
    print(f"manifest -> {MANIFEST}")


if __name__ == "__main__":
    main()

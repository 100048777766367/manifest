"""Bodhi Manifest Engine v2.0 — Real 10-File Bodhi BOM Verifier & CycloneDX-lite SBOM Generator."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

OWNER = os.environ.get("REPO_OWNER", "100048777766367")
TARGET_REPO = os.environ.get("TARGET_REPO", "retina").strip() or "retina"
LOCAL_TARGET_DIR = os.environ.get("LOCAL_TARGET_DIR", "").strip()
WORK_DIR = Path(os.environ.get("BODHI_WORK_DIR", "/tmp/bodhi_manifest"))

MANDATORY_BOM: tuple[str, ...] = (
    ".github/workflows/*.yml",
    "Dockerfile",
    "contract.json",
    "engine_or_kernel.py",
    "synapse_forward.json",
    "synapses/state.json",
    ".gitignore",
    "README.md",
)

STDLIB_NAMES: frozenset[str] = getattr(sys, "stdlib_module_names", frozenset())


def acquire_target(target_repo: str) -> tuple[Path, str]:
    if LOCAL_TARGET_DIR and Path(LOCAL_TARGET_DIR).is_dir():
        return Path(LOCAL_TARGET_DIR), "local_dir"
    WORK_DIR.mkdir(parents=True, exist_ok=True)
    dest = WORK_DIR / target_repo
    if not dest.exists():
        url = f"https://github.com/{OWNER}/{target_repo}.git"
        res = subprocess.run(["git", "clone", "--depth", "1", url, str(dest)], capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"Unable to clone {url}: {res.stderr.strip()}")
    commit_res = subprocess.run(["git", "-C", str(dest), "rev-parse", "--short", "HEAD"], capture_output=True, text=True)
    return dest, (commit_res.stdout.strip() if commit_res.returncode == 0 else "unknown")


def verify_bom_integrity(file_list: list[str]) -> tuple[bool, list[str], float]:
    normalized = {f.replace("\\", "/") for f in file_list}
    missing: list[str] = []
    for req in MANDATORY_BOM:
        if req == ".github/workflows/*.yml":
            ok = any(f.startswith(".github/workflows/") and f.endswith((".yml", ".yaml")) for f in normalized)
        elif req == "engine_or_kernel.py":
            ok = any(f.endswith(("kernel.py", "engine.py")) and "/" not in f for f in normalized)
        else:
            ok = req in normalized
        if not ok:
            missing.append(req)
    score = round(((len(MANDATORY_BOM) - len(missing)) / len(MANDATORY_BOM)) * 100.0, 1)
    return len(missing) == 0, missing, score


def generate_sbom(scan_root: Path) -> dict[str, Any]:
    rel_files: list[str] = []
    python_imports: set[str] = set()
    local_modules: set[str] = set()
    docker_bases: list[str] = []
    github_actions: set[str] = set()
    declared_reqs: list[str] = []

    for root, dirnames, filenames in os.walk(scan_root):
        dirnames[:] = [d for d in dirnames if d not in {".git", "__pycache__", ".venv", "node_modules"}]
        for d in dirnames:
            local_modules.add(d)
        for fn in filenames:
            fp = Path(root) / fn
            rel = os.path.relpath(fp, scan_root).replace("\\", "/")
            rel_files.append(rel)
            if fn.endswith(".py"):
                local_modules.add(fp.stem)

    for rel in rel_files:
        fp = scan_root / rel
        if rel.endswith(".py"):
            try:
                tree = ast.parse(fp.read_text(encoding="utf-8", errors="ignore"))
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            python_imports.add(alias.name.split(".")[0])
                    elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                        python_imports.add(node.module.split(".")[0])
            except SyntaxError:
                pass
        elif rel.lower().endswith("dockerfile"):
            for line in fp.read_text(encoding="utf-8", errors="ignore").splitlines():
                m = re.match(r"^\s*FROM\s+(\S+)", line, re.IGNORECASE)
                if m:
                    docker_bases.append(m.group(1))
        elif rel.startswith(".github/workflows/") and rel.endswith((".yml", ".yaml")):
            for line in fp.read_text(encoding="utf-8", errors="ignore").splitlines():
                m = re.search(r"uses:\s*([A-Za-z0-9_.\-/]+@[A-Za-z0-9_.\-]+)", line)
                if m:
                    github_actions.add(m.group(1))
        elif rel == "requirements.txt":
            for line in fp.read_text(encoding="utf-8", errors="ignore").splitlines():
                cleaned = line.strip()
                if cleaned and not cleaned.startswith("#"):
                    declared_reqs.append(cleaned)

    stdlib_used = sorted(m for m in python_imports if m in STDLIB_NAMES)
    third_party_used = sorted(m for m in python_imports if m not in STDLIB_NAMES and m not in local_modules)
    bom_ok, bom_missing, bom_score = verify_bom_integrity(rel_files)

    return {
        "bomFormat": "CycloneDX-lite-Bodhi",
        "specVersion": "1.5-lite",
        "bom_complete": bom_ok,
        "bom_score_pct": bom_score,
        "bom_missing": bom_missing,
        "total_files": len(rel_files),
        "components": {
            "docker_base_images": docker_bases,
            "github_actions": sorted(github_actions),
            "python_third_party_imports": third_party_used,
            "python_stdlib_imports": stdlib_used,
            "declared_requirements": declared_reqs,
        },
        "zero_external_python_deps": len(third_party_used) == 0,
    }


def main() -> dict[str, Any]:
    scan_root, commit_sha = acquire_target(TARGET_REPO)
    sbom = generate_sbom(scan_root)

    Path("synapses").mkdir(parents=True, exist_ok=True)
    state_file = Path("synapses/state.json")
    prev_epoch = 0
    if state_file.is_file():
        try:
            prev_epoch = int(json.loads(state_file.read_text(encoding="utf-8")).get("generation_epoch", 0))
        except Exception:
            pass
    epoch = prev_epoch + 1
    ts = int(time.time())
    utc_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    cid = hashlib.shake_256(f"manifest_v2_{epoch}_{TARGET_REPO}_{sbom['bom_score_pct']}".encode("utf-8")).hexdigest(64)

    sbom.update({"target_repo": TARGET_REPO, "commit_sha": commit_sha, "epoch": epoch, "updated_utc": utc_str, "quantum_cid": cid})
    Path("synapses/sbom_manifest.json").write_text(json.dumps(sbom, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    state_file.write_text(
        json.dumps({"generation_epoch": epoch, "last_timestamp": ts, "updated_utc": utc_str, "target_repo": TARGET_REPO, "bom_score_pct": sbom["bom_score_pct"], "quantum_cid": cid}, indent=4, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    Path("synapse_forward.json").write_text(
        json.dumps({"contract": "bodhi.manifest.v2", "identity": f"{OWNER}/manifest", "epoch": epoch, "timestamp": ts, "target_repo": TARGET_REPO, "bom_score_pct": sbom["bom_score_pct"], "zero_ext_deps": sbom["zero_external_python_deps"], "cid": cid}, indent=4, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    comp = sbom["components"]
    readme = f"""# 📋 BODHI MANIFEST v2.0 — ĐỊNH MỨC BOM & BẢNG PHỤ THUỘC SBOM THỰC

> **Hợp đồng:** `bodhi.manifest.v2` | **Kỷ nguyên:** `#{epoch}` | **Cập nhật:** `{utc_str}`
> **Repo kiểm định:** [`{OWNER}/{TARGET_REPO}`](https://github.com/{OWNER}/{TARGET_REPO}) (`@{commit_sha}`)

| Hạng Mục SBOM / BOM | Kết Quả Thực |
| :--- | :--- |
| **Điểm đủ tệp BOM chuẩn Bodhi** | **`{sbom['bom_score_pct']}%`** (Thiếu: `{sbom['bom_missing'] or 'Không'}`) |
| **Docker Base Images** | `{comp['docker_base_images'] or ['Không có']}` |
| **GitHub Actions sử dụng** | `{comp['github_actions'] or ['Không có']}` |
| **Thư viện Python ngoài (Third-Party)** | `{comp['python_third_party_imports'] or ['0 (Thuần stdlib)']}` |
| **Thư viện chuẩn Python (Stdlib)** | `{len(comp['python_stdlib_imports'])}` modules |
"""
    Path("README.md").write_text(readme, encoding="utf-8", newline="\n")
    print(f"📋 [MANIFEST v2.0] {TARGET_REPO}@{commit_sha}: BOM {sbom['bom_score_pct']}% | Third-party deps: {len(comp['python_third_party_imports'])} | Actions: {len(comp['github_actions'])}.")
    return sbom


if __name__ == "__main__":
    main()

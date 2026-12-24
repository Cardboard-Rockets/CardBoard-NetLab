"""Collect bundled dependency licenses and font notices from Cargo metadata."""
import json
from pathlib import Path
import re
import shutil
import sys

metadata = json.load(sys.stdin)
destination = Path(sys.argv[1])
destination.mkdir(parents=True, exist_ok=True)
summary = ["Registry dependency notices (Windows x86_64 Cargo graph).", ""]
for package in sorted(metadata["packages"], key=lambda p: (p["name"], p["version"])):
    if package["source"] is None:
        continue
    name = f'{package["name"]}-{package["version"]}'
    summary.append(f'{name}: {package["license"]} — {package.get("repository") or package["source"]}')
    source = Path(package["manifest_path"]).parent
    target = destination / name
    for file in source.rglob("*"):
        if file.is_file() and re.search(r"license|licence|notice|copyright|copying|^ofl\b|^ufl\b", file.name, re.I):
            relative = file.relative_to(source)
            # Keep license paths under their package directory.
            output = target / relative
            output.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(file, output)
(destination / "INDEX.txt").write_text("\n".join(summary) + "\n", encoding="utf-8")

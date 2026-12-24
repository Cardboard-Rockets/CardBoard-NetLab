"""Reject unknown license expressions or sources in Cargo's platform graph."""
import json
import sys

allowed = {
    "CC0-1.0 OR MIT-0 OR Apache-2.0",
    "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT",
    "(MIT OR Apache-2.0) AND OFL-1.1 AND Ubuntu-font-1.0",
    "(MIT OR Apache-2.0) AND Unicode-3.0",
    "0BSD OR MIT OR Apache-2.0", "Apache-2.0", "Apache-2.0 AND MIT",
    "Apache-2.0 OR MIT", "Apache-2.0/MIT", "BSD-2-Clause OR Apache-2.0 OR MIT",
    "BSD-3-Clause OR Apache-2.0", "BSL-1.0", "CC0-1.0", "ISC", "MIT",
    "MIT OR Apache-2.0", "MIT OR Apache-2.0 OR Zlib", "MIT OR Zlib OR Apache-2.0",
    "MIT/Apache-2.0", "Unicode-3.0", "Unlicense OR MIT", "Zlib",
    "Zlib OR Apache-2.0 OR MIT",
}
metadata = json.load(sys.stdin)
unknown = []
for pkg in metadata["packages"]:
    if pkg["source"] not in (None, "registry+https://github.com/rust-lang/crates.io-index"):
        unknown.append(f'{pkg["name"]}: unexpected source {pkg["source"]}')
    if pkg["license"] not in allowed:
        unknown.append(f'{pkg["name"]}: unreviewed license {pkg["license"]}')
if unknown:
    raise SystemExit("\n".join(unknown))
print(f'Reviewed license expressions and package sources: {len(metadata["packages"])}')

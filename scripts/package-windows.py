"""Create a verified NSIS x64 setup from previously linked release PE files.

Use a clean checkout and Cargo's locked target-specific dependency graph.
The native MSVC and MinGW GNU targets share exactly the same package layout.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
TARGETS = ("x86_64-pc-windows-msvc", "x86_64-pc-windows-gnu")


def run(*args, **kwargs):
    return subprocess.run([str(a) for a in args], cwd=ROOT, check=True, **kwargs)


def output(*args) -> str:
    return run(*args, stdout=subprocess.PIPE, text=True).stdout.strip()


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def pe(path: Path) -> tuple[int, int, list[str]]:
    """Read executable architecture/subsystem and bounded PE import directory."""
    data = path.read_bytes()
    if data[:2] != b"MZ" or len(data) < 64:
        raise ValueError(f"{path}: missing DOS header")
    offset = struct.unpack_from("<I", data, 60)[0]
    if data[offset:offset+4] != b"PE\0\0":
        raise ValueError(f"{path}: missing PE signature")
    machine, count, _, _, _, opt_size, characteristics = struct.unpack_from(
        "<HHIIIHH", data, offset + 4
    )
    if not characteristics & 2:
        raise ValueError(f"{path}: not an executable")
    optional = offset + 24
    magic = struct.unpack_from("<H", data, optional)[0]
    if magic not in (0x10B, 0x20B):
        raise ValueError(f"{path}: invalid PE optional header")
    subsystem = struct.unpack_from("<H", data, optional + 68)[0]
    sections = [
        struct.unpack_from("<8sIIIIIIHHI", data, optional + opt_size + 40 * i)
        for i in range(count)
    ]

    def rva_to_file(rva: int) -> int:
        for _, virtual_size, virtual_address, raw_size, raw_at, *_ in sections:
            if virtual_address <= rva < virtual_address + max(virtual_size, raw_size):
                relative = rva - virtual_address
                if relative < raw_size and raw_at + relative < len(data):
                    return raw_at + relative
        raise ValueError("invalid PE import RVA")

    imports = []
    directory = optional + (112 if magic == 0x20B else 96)
    if directory + 16 <= optional + opt_size:
        imports_rva, imports_size = struct.unpack_from("<II", data, directory + 8)
        if imports_rva:
            table = rva_to_file(imports_rva)
            for i in range(min(imports_size // 20 + 1, 1024)):
                fields = struct.unpack_from("<IIIII", data, table + i * 20)
                if not any(fields):
                    break
                name_at = rva_to_file(fields[3])
                end = data.index(b"\0", name_at, min(len(data), name_at + 256))
                imports.append(data[name_at:end].decode("ascii"))
    return machine, subsystem, sorted(imports)


def discover(command: str, *known: Path) -> Path:
    found = shutil.which(command)
    if found:
        return Path(found).resolve()
    for path in known:
        if path.is_file():
            return path.resolve()
    raise SystemExit(f"Required trusted packaging tool not found: {command}")


def checksum(path: Path):
    result = path.with_name(path.name + ".sha256")
    with result.open("x", encoding="ascii", newline="\n") as f:
        f.write(f"{sha256(path)}  {path.name}\n")


def toolchain_notices(payload: Path, nsis: Path, target: str) -> None:
    notices = payload / "Third-party-notices" / "Toolchains"
    notices.mkdir()
    rust_docs = Path(output("rustc", "--print", "sysroot")) / "share" / "doc" / "rust"
    found = False
    for name in ("COPYRIGHT.html", "COPYRIGHT-library.html", "LICENSE-APACHE", "LICENSE-MIT"):
        file = rust_docs / name
        if file.is_file():
            (notices / "Rust").mkdir(exist_ok=True)
            shutil.copyfile(file, notices / "Rust" / name)
            found = True
    if not found:
        raise SystemExit("Cannot find installed Rust standard-library copyright notices")

    candidates = [
        nsis.parent / "COPYING",
        nsis.parent / "COPYING.txt",
        nsis.parent.parent / "COPYING",
        nsis.parent.parent / "share" / "nsis" / "COPYING",
        nsis.parent / "share" / "nsis" / "COPYING",
    ]
    nsis_license = next((p for p in candidates if p.is_file()), None)
    if nsis_license is None:
        raise SystemExit("Cannot find installed NSIS COPYRIGHT/COPYING")
    (notices / "NSIS").mkdir()
    shutil.copyfile(nsis_license, notices / "NSIS" / "COPYING")
    if target.endswith("-gnu"):
        # Obtain these original licenses from the cross-toolchain installation
        # and official versioned GCC sources; never redistribute its SDK.
        directory = os.environ.get("NETLAB_GNU_NOTICES")
        if not directory or not Path(directory).is_dir():
            raise SystemExit("NETLAB_GNU_NOTICES must point to the GCC/MinGW runtime license directory")
        expected = ("MINGW-COPYING", "GCC-COPYING3", "GCC-COPYING.RUNTIME")
        (notices / "MinGW-GCC").mkdir()
        for name in expected:
            file = Path(directory) / name
            if not file.is_file():
                raise SystemExit(f"Missing cross-toolchain notice: {file}")
            shutil.copyfile(file, notices / "MinGW-GCC" / name)


def make_uninstall_list(payload: Path, destination: Path) -> None:
    """Only remove installed files, never unrelated user files or projects."""
    files = sorted(p for p in payload.rglob("*") if p.is_file())
    directories = sorted(
        (p for p in payload.rglob("*") if p.is_dir()),
        key=lambda p: (-len(p.parts), str(p)),
    )

    def quote(path: Path) -> str:
        relative = "\\".join(path.relative_to(payload).parts)
        if any(c in relative for c in ('"', "\r", "\n", ":")):
            raise SystemExit(f"Invalid Windows package path: {relative}")
        return relative.replace("$", "$$")

    destination.write_text(
        "".join(f'Delete "$INSTDIR\\{quote(p)}"\n' for p in files)
        + "".join(f'RMDir "$INSTDIR\\{quote(p)}"\n' for p in directories),
        encoding="utf-8",
    )


def verify_extraction(extractor: Path, setup: Path, payload: Path, destination: Path) -> None:
    """Independent 7-Zip NSIS extraction; compare every distributed file byte."""
    run(extractor, "x", "-y", f"-o{destination}", setup, stdout=subprocess.PIPE)
    expected = {
        file.relative_to(payload).as_posix(): sha256(file)
        for file in payload.rglob("*") if file.is_file()
    }
    actual = {}
    extras = []
    for file in destination.rglob("*"):
        if not file.is_file():
            continue
        rel = file.relative_to(destination).as_posix()
        if rel.startswith("$INSTDIR/"):
            rel = rel[len("$INSTDIR/"):]
        if rel in expected:
            actual[rel] = sha256(file)
        else:
            extras.append(rel)
    if actual != expected:
        raise SystemExit(
            f"Setup extraction mismatch: missing={sorted(expected.keys() - actual.keys())}, "
            f"mismatched={[k for k in actual if actual[k] != expected[k]]}"
        )
    # NSIS bootstrap and uninstaller/standard MUI plug-ins are not app payload.
    allowed_plugins = {"system.dll", "nsdialogs.dll", "langdll.dll", "startmenu.dll", "userinfoplugin.dll", "modern-wizard.bmp"}
    for extra in extras:
        path = Path(extra)
        internal = (
            extra.casefold() in {"uninstall.exe", "[nsis].nsi"}
            or extra.startswith("$PLUGINSDIR/") and path.name.casefold() in allowed_plugins
        )
        if not internal:
            raise SystemExit(f"Unexpected installer member: {extra}")
    print(f"Verified independently extracted NSIS payload: {len(expected)} files; NSIS internals: {extras}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=TARGETS, required=True)
    parser.add_argument("--target-dir", type=Path)
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--makensis", type=Path)
    parser.add_argument("--extractor", type=Path)
    parser.add_argument("--portable-zip", action="store_true")
    args = parser.parse_args()
    if output("git", "status", "--porcelain", "--untracked-files=normal"):
        raise SystemExit("Commit source and packaging changes before release packaging")
    revision = output("git", "rev-parse", "HEAD")
    graph = run(
        "cargo", "metadata", "--locked", "--offline", "--format-version", "1",
        "--filter-platform", args.target, stdout=subprocess.PIPE,
    ).stdout
    metadata = json.loads(graph)
    versions = {
        p["version"] for p in metadata["packages"]
        if p["name"] in ("netlab-desktop", "netlab") and p["source"] is None
    }
    if len(versions) != 1:
        raise SystemExit(f"Desktop/CLI version mismatch: {versions}")
    version = versions.pop()
    if len(version.split(".")) != 3 or not all(p.isdigit() for p in version.split(".")):
        raise SystemExit(f"Expected stable three-part release version, got {version}")
    target_dir = (args.target_dir or Path(metadata["target_directory"])).resolve()
    release = target_dir / args.target / "release"
    out = (args.output_dir or target_dir / "packages").resolve()
    out.mkdir(parents=True, exist_ok=True)
    prefix = f"CardBoard-NetLab-{version}-windows-x86_64"
    final_setup = out / (prefix + "-Setup.exe")
    final_zip = out / (prefix + ".zip")
    for path in [final_setup, final_setup.with_name(final_setup.name + ".sha256")] + (
        [final_zip, final_zip.with_name(final_zip.name + ".sha256")] if args.portable_zip else []
    ):
        if path.exists():
            raise SystemExit(f"Refusing to overwrite a release artifact: {path}")

    program_files = Path(os.environ.get("ProgramFiles", "C:/Program Files"))
    nsis_home = Path(os.environ.get("ProgramFiles(x86)", "C:/Program Files (x86)"))
    nsis = args.makensis or discover("makensis", nsis_home / "NSIS" / "makensis.exe")
    if args.extractor:
        extractor = args.extractor
    elif os.name == "nt":
        extractor = discover("7z", program_files / "7-Zip" / "7z.exe")
    else:
        extractor = discover("7zz") if shutil.which("7zz") else discover("7z")

    with tempfile.TemporaryDirectory(prefix="netlab-win-pack-", dir=target_dir) as work:
        staging = Path(work)
        payload = staging / "payload"
        payload.mkdir()
        imports = []
        for source, name, subsystem in (
            ("netlab-desktop.exe", "CardBoard NetLab.exe", 2),
            ("netlab.exe", "netlab.exe", 3),
        ):
            original = release / source
            machine, actual_subsystem, libraries = pe(original)
            if (machine, actual_subsystem) != (0x8664, subsystem):
                raise SystemExit(f"Unexpected architecture/subsystem for {original}: {machine:#x}/{actual_subsystem}")
            if args.target.endswith("-gnu") and any(
                n.lower().startswith(("libgcc", "libstdc++", "libwinpthread")) for n in libraries
            ):
                raise SystemExit(f"Unexpected dynamically linked GNU runtime in {source}: {libraries}")
            shutil.copyfile(original, payload / name)
            imports.append(f"{name}: {', '.join(libraries)}")
        for path in ("README.md", "LICENSE", "NOTICE", "apps/desktop/assets/netlab.ico"):
            source = ROOT / path
            shutil.copyfile(source, payload / source.name)

        run(sys.executable, ROOT / "scripts/check-dependency-licenses.py", input=graph)
        run(
            sys.executable, ROOT / "scripts/collect-release-notices.py",
            payload / "Third-party-notices", args.target, input=graph,
        )
        toolchain_notices(payload, nsis, args.target)
        info = (
            f"version={version}\nsource_commit={revision}\ntarget={args.target}\n"
            f"signature=unsigned\nnative_verification=see_release_notes\n"
            f"packager={output(nsis, ('/V' if os.name == 'nt' else '-V') + 'ERSION')}\n"
            + "\n".join(imports) + "\n"
        )
        (payload / "build-info.txt").write_text(info, encoding="utf-8")
        manifest = payload / "payload.sha256"
        manifest.write_text(
            "".join(
                f"{sha256(p)}  {p.relative_to(payload).as_posix()}\n"
                for p in sorted(payload.rglob("*")) if p.is_file()
            ),
            encoding="utf-8",
        )
        uninstall = staging / "uninstall-files.nsh"
        make_uninstall_list(payload, uninstall)
        setup = staging / final_setup.name
        flag = "/" if os.name == "nt" else "-"
        define = flag + "D"
        run(
            nsis, flag + "V2", f"{define}NETLAB_VERSION={version}", f"{define}NETLAB_VERSION4={version}.0",
            f"{define}NETLAB_PAYLOAD={payload}", f"{define}NETLAB_OUTPUT={setup}",
            f"{define}NETLAB_UNINSTALL_FILES={uninstall}", ROOT / "scripts/windows/netlab.nsi",
        )
        stub_machine, stub_subsystem, _ = pe(setup)
        if stub_machine not in (0x14C, 0x8664) or stub_subsystem != 2:
            raise SystemExit("NSIS output is not a GUI Windows PE installer")
        verify_extraction(extractor, setup, payload, staging / "extracted")
        if output("git", "rev-parse", "HEAD") != revision or output("git", "status", "--porcelain"):
            raise SystemExit("Source changed during packaging")
        with setup.open("rb") as source, final_setup.open("xb") as destination:
            shutil.copyfileobj(source, destination)
        if sha256(setup) != sha256(final_setup):
            raise SystemExit("Published installer copy mismatch")
        checksum(final_setup)
        print(f"Verified setup: {final_setup} ({final_setup.stat().st_size} bytes)")
        if args.portable_zip:
            with zipfile.ZipFile(final_zip, "x", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
                for file in sorted(payload.rglob("*")):
                    if file.is_file():
                        archive.write(file, file.relative_to(payload).as_posix())
            checksum(final_zip)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

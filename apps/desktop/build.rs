// Build an ordinary Windows icon resource without a separate resource compiler.
// MSVC accepts the standard Win32 .res file format as a linker input.
use std::{env, fs, path::PathBuf};

fn u16_bytes(bytes: &mut Vec<u8>, value: u16) {
    bytes.extend(value.to_le_bytes());
}
fn u32_bytes(bytes: &mut Vec<u8>, value: u32) {
    bytes.extend(value.to_le_bytes());
}
fn resource(bytes: &mut Vec<u8>, kind: u16, id: u16, data: &[u8]) {
    u32_bytes(
        bytes,
        data.len().try_into().expect("embedded icon resource"),
    );
    u32_bytes(bytes, 32);
    u16_bytes(bytes, 0xffff);
    u16_bytes(bytes, kind);
    u16_bytes(bytes, 0xffff);
    u16_bytes(bytes, id);
    u32_bytes(bytes, 0); // DataVersion
    u16_bytes(bytes, if kind == 0 { 0 } else { 0x1030 }); // memory flags
    u16_bytes(bytes, if kind == 0 { 0 } else { 0x0409 }); // language
    u32_bytes(bytes, 0); // version
    u32_bytes(bytes, 0); // characteristics
    bytes.extend(data);
    while !bytes.len().is_multiple_of(4) {
        bytes.push(0);
    }
}
fn icon_resource(ico: &[u8]) -> Vec<u8> {
    assert_eq!(&ico[..4], &[0, 0, 1, 0], "embedded icon header");
    let count = u16::from_le_bytes(ico[4..6].try_into().unwrap());
    assert!(count > 0);
    let mut group = ico[..6].to_vec();
    let mut result = Vec::new();
    resource(&mut result, 0, 0, &[]); // null resource required in .res header
    for id in 1..=count {
        let start = 6 + (usize::from(id) - 1) * 16;
        let row = &ico[start..start + 16];
        let len = u32::from_le_bytes(row[8..12].try_into().unwrap()) as usize;
        let offset = u32::from_le_bytes(row[12..16].try_into().unwrap()) as usize;
        resource(&mut result, 3, id, &ico[offset..offset + len]); // RT_ICON
        group.extend(&row[..12]);
        u16_bytes(&mut group, id);
    }
    resource(&mut result, 14, 1, &group); // RT_GROUP_ICON
    result
}
fn main() {
    println!("cargo:rerun-if-changed=assets/netlab.ico");
    println!("cargo:rerun-if-env-changed=NETLAB_WINDRES");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo output"));
    let path = out.join("netlab.res");
    fs::write(&path, icon_resource(include_bytes!("assets/netlab.ico")))
        .expect("write local Windows icon resource");
    let link_input = match env::var("CARGO_CFG_TARGET_ENV").as_deref() {
        Ok("msvc") => path,
        Ok("gnu") => {
            // GNU PE linkers accept a COFF resource object, not MSVC's .res
            // input. Use the same toolchain's windres, no external artwork.
            let output = out.join("netlab-icon.o");
            let windres = env::var_os("NETLAB_WINDRES")
                .unwrap_or_else(|| "x86_64-w64-mingw32-windres".into());
            let status = std::process::Command::new(windres)
                .args(["-J", "res", "-O", "coff", "-i"])
                .arg(&path)
                .arg("-o")
                .arg(&output)
                .status()
                .expect("execute MinGW-w64 windres");
            assert!(status.success(), "convert Windows icon to COFF");
            output
        }
        other => panic!("unsupported Windows target environment: {other:?}"),
    };
    println!(
        "cargo:rustc-link-arg-bin=netlab-desktop={}",
        link_input.display()
    );
}

use std::{env, fs::OpenOptions, io::Write, path::PathBuf};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = env::args_os().skip(1).collect::<Vec<_>>();
    if args.len() != 2 {
        return Err("Usage: export_packet_tracer INPUT.cnl OUTPUT.js".into());
    }
    let project = netlab_project_format::open(&PathBuf::from(&args[0]))
        .map_err(|e| format!("{e:?}"))?
        .project;
    let script = netlab_project_format::packet_tracer::script(&project)?;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&args[1])?;
    writeln!(f, "function netlabImport() {{ return {script}; }}")?;
    Ok(())
}

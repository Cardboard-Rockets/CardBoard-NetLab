use std::{env, path::PathBuf};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = env::args_os().skip(1).collect::<Vec<_>>();
    if args.len() != 2 {
        return Err("Usage: export_native_pkt INPUT.cnl OUTPUT.pkt".into());
    }
    let p = netlab_project_format::open(&PathBuf::from(&args[0]))
        .map_err(|e| format!("{e:?}"))?
        .project;
    let result = netlab_project_format::native_pkt::preview(&p)?;
    for w in &result.warnings {
        eprintln!("{w}");
    }
    result.save(&PathBuf::from(&args[1]))?;
    println!("{} bytes", result.size());
    Ok(())
}

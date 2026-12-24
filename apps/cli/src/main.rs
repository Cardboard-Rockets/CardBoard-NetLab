mod device;
mod dhcp_demo;

use netlab_simulation_core::{Applied, Command, Engine, Limits, RunStop, Tick};
use std::{
    ffi::OsString,
    io::{self, Write},
    num::NonZeroUsize,
    process::ExitCode,
};

const USAGE: &str = "Usage: netlab demo [seed: u64] | netlab lab-echo [--port-disabled] | netlab lab-dhcp [--server-off] | netlab device-cli <router|switch> | netlab config-preview <router|switch>";

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if args.len() == 1 && args[0] == "--help" {
        return match writeln!(io::stdout().lock(), "{USAGE}") {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        };
    }
    match args.as_slice() {
        [cmd, value] if cmd == "device-cli" || cmd == "config-preview" => {
            return device::run(value, cmd == "config-preview");
        }
        [cmd] if cmd == "lab-dhcp" => return dhcp_demo::run(false),
        [cmd, value] if cmd == "lab-dhcp" && value == "--server-off" => {
            return dhcp_demo::run(true);
        }
        [cmd] if cmd == "lab-echo" => return lab_echo(false),
        [cmd, value] if cmd == "lab-echo" && value == "--port-disabled" => return lab_echo(true),
        _ => {}
    }
    let seed = match args.as_slice() {
        [cmd] if cmd == "demo" => Some(1),
        [cmd, value] if cmd == "demo" => value.to_str().and_then(|s| s.parse().ok()),
        _ => None,
    };
    let Some(seed) = seed else {
        let _ = writeln!(io::stderr().lock(), "{USAGE}");
        return ExitCode::from(2);
    };
    match demo(seed).and_then(|output| {
        io::stdout()
            .lock()
            .write_all(output.as_bytes())
            .map_err(|e| e.to_string())
    }) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _ = writeln!(io::stderr().lock(), "demo failed: {error}");
            ExitCode::FAILURE
        }
    }
}

fn demo(seed: u64) -> Result<String, String> {
    use std::fmt::Write as _;
    let limit = NonZeroUsize::new(8).ok_or("invalid demo limit")?;
    let mut engine = Engine::new(Limits {
        queue: limit,
        per_tick: limit,
    });
    let mut add = || match engine.apply(Command::AddDevice) {
        Ok(Applied::Device(id)) => Ok(id),
        result => Err(format!("{result:?}")),
    };
    let a = add()?;
    let b = add()?;
    let offset = seed % 100;
    for (target, delay, tag) in [(a, offset + 2, 1), (b, offset + 1, 2), (a, offset + 1, 3)] {
        engine
            .apply(Command::Schedule {
                target,
                delay: Tick(delay),
                tag,
            })
            .map_err(|e| format!("{e:?}"))?;
    }
    let mut trace = Vec::new();
    if engine.run(limit, |clock, timer| trace.push((clock, timer))) != RunStop::Idle {
        return Err("event queue did not drain".into());
    }
    let mut output = String::new();
    for (clock, timer) in trace {
        writeln!(
            output,
            "timer tick={} device={} tag={}",
            clock.0,
            timer.target.get(),
            timer.tag
        )
        .map_err(|e| e.to_string())?;
    }
    let final_state = engine.snapshot();
    writeln!(
        output,
        "state tick={} devices={} pending={} delivered={} cancelled={}",
        final_state.now.0,
        final_state.devices,
        final_state.pending,
        final_state.delivered,
        final_state.cancelled
    )
    .map_err(|e| e.to_string())?;
    Ok(output)
}

fn lab_echo(port_disabled: bool) -> ExitCode {
    let Ok(report) = netlab_packet_core::training_echo(port_disabled) else {
        return ExitCode::FAILURE;
    };
    let mut out = io::stdout().lock();
    for entry in report.trace {
        if writeln!(out, "tick={} {:?}", entry.time.0, entry.action).is_err() {
            return ExitCode::FAILURE;
        }
    }
    let result = if let Some(tick) = report.rtt {
        writeln!(out, "echo reply: rtt={} virtual ticks", tick.0)
    } else {
        writeln!(out, "echo failed; inspect the preceding virtual events")
    };
    if result.is_err() {
        ExitCode::FAILURE
    } else if report.rtt.is_some() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

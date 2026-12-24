use netlab_device_cli::{Session, preflight_config};
use netlab_topology::{Applied, Command, Position, Profile, Project};
use std::{
    ffi::OsStr,
    fmt::Write as _,
    io::{self, Read, Write},
    process::ExitCode,
};

const INPUT_LIMIT: u64 = 32 * 1024;
const MAX_COMMANDS: usize = 256;

pub fn run(kind: &OsStr, preview: bool) -> ExitCode {
    let kind = match kind.to_str() {
        Some("router") => Profile::Router,
        Some("switch") => Profile::Switch,
        _ => {
            let _ = writeln!(
                io::stderr().lock(),
                "Expected virtual profile: router or switch"
            );
            return ExitCode::from(2);
        }
    };
    let result = read(io::stdin().lock()).and_then(|input| execute(kind, &input, preview));
    match result {
        Ok(output) if io::stdout().lock().write_all(output.as_bytes()).is_ok() => ExitCode::SUCCESS,
        Ok(_) => ExitCode::FAILURE,
        Err(error) => {
            let _ = writeln!(io::stderr().lock(), "{error}");
            ExitCode::FAILURE
        }
    }
}

fn read(input: impl Read) -> Result<String, String> {
    let mut bytes = Vec::new();
    input
        .take(INPUT_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() as u64 > INPUT_LIMIT {
        return Err("Virtual command input exceeds 32 KiB".into());
    }
    String::from_utf8(bytes).map_err(|_| "Virtual command input is not UTF-8".into())
}

fn execute(kind: Profile, input: &str, preview: bool) -> Result<String, String> {
    let mut project = Project::default();
    let Applied::NodeAdded(id) = project
        .apply(Command::Add {
            profile: kind,
            name: match kind {
                Profile::Router => "Router",
                _ => "Switch",
            }
            .into(),
            position: Position { x: 0, y: 0 },
        })
        .map_err(|err| format!("{err:?}"))?
    else {
        return Err("Cannot initialize virtual device".into());
    };
    if preview {
        let plan = preflight_config(&project, id, input).map_err(|err| format!("{err:?}"))?;
        return Ok(format!(
            "--- current running configuration\n{}--- proposed running configuration\n{}",
            plan.before(),
            plan.after()
        ));
    }
    if input.lines().count() > MAX_COMMANDS {
        return Err("Virtual command input exceeds 256 lines".into());
    }
    let mut session = Session::default();
    let mut output = String::new();
    for (offset, line) in input.lines().enumerate() {
        if let Some(prefix) = line.strip_suffix('?') {
            for hint in session.suggestions(&project, id, prefix) {
                let _ = writeln!(output, "{hint}");
            }
            continue;
        }
        let reply = session.execute(&mut project, id, line).map_err(|error| {
            format!(
                "Line {}, column {}: {:?}",
                offset + 1,
                error.column,
                error.kind
            )
        })?;
        output.push_str(&reply.output);
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headless_shares_modes_config_export_and_preflight() {
        let output = execute(
            Profile::Router,
            "en\nconf t\nhostname R1\nint g0/0\nshutdown\nend\nshow run\n",
            false,
        )
        .unwrap();
        assert!(output.starts_with("hostname R1\n"));
        assert!(output.contains("interface GigabitEthernet0/0\n shutdown\n"));
        let preview = execute(Profile::Router, &output, true).unwrap();
        assert_eq!(
            preview
                .split_once("--- proposed running configuration\n")
                .unwrap()
                .1,
            output
        );
    }

    #[test]
    fn headless_rejects_bad_mode_bad_command_and_unbounded_input() {
        assert_eq!(
            execute(Profile::Switch, "conf t", false).unwrap_err(),
            "Line 1, column 1: UnknownCommand"
        );
        assert_eq!(
            execute(Profile::Switch, "enable\nshow xyz", false).unwrap_err(),
            "Line 2, column 6: UnknownCommand"
        );
        assert!(read(&[0xff][..]).is_err());
        assert!(read(&vec![b'a'; INPUT_LIMIT as usize + 1][..]).is_err());
    }
}

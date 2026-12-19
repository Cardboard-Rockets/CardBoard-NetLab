use std::process::Command;

#[test]
fn same_seed_produces_identical_trace_and_state_across_processes() {
    fn run(seed: &str) -> Vec<u8> {
        let result = Command::new(env!("CARGO_BIN_EXE_netlab"))
            .args(["demo", seed])
            .output()
            .unwrap();
        assert!(result.status.success());
        assert!(result.stderr.is_empty());
        result.stdout
    }
    let a = run("42");
    assert_eq!(a, run("42"));
    assert_ne!(a, run("43"));
    assert_eq!(a, b"timer tick=43 device=2 tag=2\ntimer tick=43 device=1 tag=3\ntimer tick=44 device=1 tag=1\nstate tick=44 devices=2 pending=0 delivered=3 cancelled=0\n");
}

#[test]
fn bad_cli_requests_do_not_run_the_demo() {
    for args in [
        vec![],
        vec!["unknown"],
        vec!["demo", "-1"],
        vec!["demo", "1", "extra"],
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_netlab"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
        assert!(result.stderr.starts_with(b"Usage:"));
    }
}

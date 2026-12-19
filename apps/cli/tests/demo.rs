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

#[test]
fn echo_reports_success_and_disabled_port_as_distinct_exit_codes() {
    fn run(args: &[&str]) -> (Option<i32>, String) {
        let output = Command::new(env!("CARGO_BIN_EXE_netlab"))
            .args(args)
            .output()
            .unwrap();
        assert!(output.stderr.is_empty());
        (
            output.status.code(),
            String::from_utf8(output.stdout).unwrap(),
        )
    }
    let (status, trace) = run(&["lab-echo"]);
    assert_eq!(status, Some(0));
    assert!(trace.contains("ArpRequest"));
    assert!(trace.contains("EchoReply"));
    assert!(trace.contains("rtt=4 virtual ticks"));
    let (status, trace) = run(&["lab-echo", "--port-disabled"]);
    assert_eq!(status, Some(1));
    assert!(trace.contains("DisabledPort"));
    assert!(!trace.contains("EchoReply"));
}

#[test]
fn dhcp_lab_assigns_two_addresses_and_refuses_when_server_is_off() {
    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_netlab"))
            .args(args)
            .output()
            .unwrap();
        assert!(output.stderr.is_empty());
        (
            output.status.code(),
            String::from_utf8(output.stdout).unwrap(),
        )
    };
    let (status, trace) = run(&["lab-dhcp"]);
    assert_eq!(status, Some(0));
    assert_eq!(trace.matches("DHCP Ack").count(), 2);
    assert!(trace.contains("PC 1 lease 192.168.10.10/24"));
    assert!(trace.contains("PC 2 lease 192.168.10.11/24"));
    assert!(trace.contains("PC-to-PC reply: 4 ticks; PC-to-server reply: 4 ticks"));
    assert_eq!(run(&["lab-dhcp"]), (status, trace));
    let (status, trace) = run(&["lab-dhcp", "--server-off"]);
    assert_eq!(status, Some(1));
    assert!(trace.contains("DeviceUnpowered"));
    assert!(!trace.contains("DHCP Ack"));
    assert!(!trace.contains("lease "));
}

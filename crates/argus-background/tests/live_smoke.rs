//! Live smoke test for real Windows inventory scan and `PortTray.v1` named pipe API.
//! Marked `#[ignore]` so offline/CI unit test runs remain deterministic.

use std::time::{Duration, Instant};

#[test]
#[ignore]
fn live_inventory_and_named_pipe_roundtrip() {
    let t0 = Instant::now();
    let inv = argus_background::read_local();
    let elapsed = t0.elapsed();

    let count = |g: argus_background::Group| {
        inv.rows.iter().filter(|r| r.group == g.as_str()).count()
    };
    println!(
        "read_local() took {:?}: registered={}, apps={}, ports={}, starts={}, billion={}, warnings={:?}",
        elapsed,
        count(argus_background::Group::Registered),
        count(argus_background::Group::Apps),
        count(argus_background::Group::Ports),
        count(argus_background::Group::Starts),
        count(argus_background::Group::Billion),
        inv.warnings
    );
    let mut pw = Vec::new();
    let ps = argus_background::processes::read_all(&mut pw);
    let dev_count = ps.iter().filter(|p| p.dev).count();
    let cmd_count = ps.iter().filter(|p| !p.args.is_empty()).count();
    println!("processes: total={}, with_args={}, dev={}, warnings={:?}", ps.len(), cmd_count, dev_count, pw);
    for p in ps.iter().take(15) {
        println!("  proc: pid={} name={} file={}", p.id, p.name, p.file);
    }
    assert!(
        count(argus_background::Group::Ports) > 0,
        "expected listening/bound sockets on Windows"
    );
    assert!(
        count(argus_background::Group::Starts) > 0,
        "expected startup origins on Windows"
    );

    // Start the named pipe server and verify `ping` + `list` via `api.ps1` if PortTray is not holding it.
    let _server = argus_background::LocalApiServer::start();
    std::thread::sleep(Duration::from_millis(200));

    let api_ps1 = std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .map(|d| d.join("PortTray").join("api.ps1"));

    if let Some(script) = api_ps1.filter(|p| p.is_file()) {
        let out = std::process::Command::new("pwsh")
            .args([
                "-NoProfile",
                "-File",
                script.to_str().unwrap(),
                r#"{"op":"ping"}"#,
            ])
            .output()
            .expect("invoke api.ps1 ping");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        println!("api.ps1 ping exit={} stdout={} stderr={}", out.status, stdout.trim(), stderr.trim());
        assert!(out.status.success(), "api.ps1 ping failed: {stderr}");
        assert!(
            stdout.contains(r#""ok":true"#) && stdout.contains(r#""version":1"#),
            "unexpected ping response: {stdout}"
        );

        let list_out = std::process::Command::new("pwsh")
            .args([
                "-NoProfile",
                "-File",
                script.to_str().unwrap(),
                r#"{"op":"list"}"#,
            ])
            .output()
            .expect("invoke api.ps1 list");
        let list_stdout = String::from_utf8_lossy(&list_out.stdout);
        println!("api.ps1 list exit={} len={}", list_out.status, list_stdout.len());
        assert!(list_out.status.success());
        assert!(list_stdout.contains(r#""ok":true"#) && list_stdout.contains(r#""Rows""#));
    }
}

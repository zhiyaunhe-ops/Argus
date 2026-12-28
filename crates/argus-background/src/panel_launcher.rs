//! On-demand Web UI panel launcher matching Port Tray's `PanelLauncher`
//! safety and readiness guarantees (verifies registration, pins process,
//! verifies TCP port ownership, and waits for HTTP 2xx or 401 readiness).

use std::path::Path;
use std::sync::atomic::AtomicBool;

use crate::launch;
use crate::model::Record;
use crate::web_panels;

/// Returns true if `r` is eligible for single-click on-demand startup.
pub fn supported(r: &Record) -> bool {
    if r.kind != "按需"
        || r.task_path.as_deref().is_some_and(|s| !s.is_empty())
        || r.service_name.as_deref().is_some_and(|s| !s.is_empty())
    {
        return false;
    }
    let Some(raw_url) = r.web_ui_url.as_deref() else {
        return false;
    };
    let Ok(url) = web_panels::parse_url(raw_url) else {
        return false;
    };
    if !web_panels::is_loopback_url(&url) {
        return false;
    }
    let Some(start_with) = r.start_with.as_deref() else {
        return false;
    };
    for p in [start_with, r.entry.as_str(), r.workspace.as_str()] {
        if p.trim().is_empty() || !launch::is_drive_abs_path(p) {
            return false;
        }
    }
    let runtime = launch::leaf(start_with).to_ascii_lowercase();
    let ext = Path::new(&r.entry)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{}", e.to_ascii_lowercase()))
        .unwrap_or_default();
    ((runtime == "python.exe" || runtime == "pythonw.exe") && (ext == ".py" || ext == ".pyw"))
        || (runtime == "pwsh.exe" && ext == ".ps1")
        || (runtime == "node.exe" && matches!(ext.as_str(), ".js" | ".cjs" | ".mjs"))
}

/// Ensures the on-demand panel process is running, owns the listening loopback
/// port, and responds with HTTP 2xx or 401 + `WWW-Authenticate` within 20s.
pub fn ready(selected: &Record, cancel: &AtomicBool) -> Result<String, String> {
    #[cfg(windows)]
    {
        native::ready(selected, cancel)
    }
    #[cfg(not(windows))]
    {
        let _ = (selected, cancel);
        Err("仅支持 Windows 平台。".to_owned())
    }
}

#[cfg(windows)]
mod native {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::os::windows::process::CommandExt;
    use std::path::Path;
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use url::Url;
    use windows::Win32::Foundation::STILL_ACTIVE;
    use windows::Win32::System::Threading::{
        CREATE_NO_WINDOW, GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_SYNCHRONIZE,
    };

    use crate::launch;
    use crate::model::Record;
    use crate::processes::{self, OwnedHandle};
    use crate::registrations;
    use crate::sockets;
    use crate::web_panels;

    enum TrackedProcess {
        Spawned(Child),
        Existing { pid: u32, handle: OwnedHandle },
    }

    impl TrackedProcess {
        fn pid(&self) -> u32 {
            match self {
                Self::Spawned(c) => c.id(),
                Self::Existing { pid, .. } => *pid,
            }
        }

        fn exit_code(&mut self) -> Option<i32> {
            match self {
                Self::Spawned(c) => c
                    .try_wait()
                    .ok()
                    .flatten()
                    .map(|s| s.code().unwrap_or(-1)),
                Self::Existing { handle, .. } => {
                    let mut code = 0u32;
                    if unsafe { GetExitCodeProcess(handle.0, &mut code) }.is_ok()
                        && code != STILL_ACTIVE.0 as u32
                    {
                        Some(code as i32)
                    } else {
                        None
                    }
                }
            }
        }
    }

    fn find_existing(r: &Record) -> Result<Option<TrackedProcess>, String> {
        let mut dummy = Vec::new();
        let all = processes::read_all(&mut dummy);
        let mut ids = Vec::new();
        for p in &all {
            let lower = p.name.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "pwsh.exe" | "node.exe" | "python.exe" | "pythonw.exe"
            ) {
                let joined = reconstruct_cmdline(&p.args);
                if launch::owns_script(&p.name, &joined, &r.entry) {
                    ids.push(p.id);
                }
            }
        }
        if ids.len() > 1 {
            return Err("同一脚本已有多个实例，请先确认要打开的面板。".to_owned());
        }
        let Some(&pid) = ids.first() else {
            return Ok(None);
        };
        let handle = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                false,
                pid,
            )
        }
        .map(OwnedHandle)
        .map_err(|_| "进程已变化，请刷新后再点名称。".to_owned())?;

        // Re-verify command line after pinning handle.
        let cmdline = processes::query_command_line(handle.0).unwrap_or_default();
        let img = processes::query_image_path(handle.0).unwrap_or_default();
        if !launch::owns_script(launch::leaf(&img), &cmdline, &r.entry) {
            return Err("进程已变化，请刷新后再点名称。".to_owned());
        }
        Ok(Some(TrackedProcess::Existing { pid, handle }))
    }

    fn reconstruct_cmdline(args: &[String]) -> String {
        args.iter()
            .map(|a| {
                if a.contains(' ') || a.contains('\t') || a.is_empty() {
                    format!("\"{}\"", a.replace('"', "\\\""))
                } else {
                    a.clone()
                }
            })
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn listening(url: &Url, pid: Option<u32>) -> Result<bool, String> {
        let mut warnings = Vec::new();
        let endpoints = sockets::read_all(&mut warnings);
        if warnings.iter().any(|w| w.starts_with("TCP")) {
            return Err("未能核对 TCP 端口归属。".to_owned());
        }
        let listeners: Vec<_> = endpoints
            .into_iter()
            .filter(|e| web_panels::matches_socket(e, url))
            .collect();
        if listeners.iter().any(|e| pid != Some(e.pid)) {
            return Err(format!(
                "端口 {} 已由其他进程监听，未打开网页。",
                web_panels::url_port(url)
            ));
        }
        Ok(!listeners.is_empty())
    }

    fn page_ready(url: &Url) -> bool {
        let port = web_panels::url_port(url);
        let host = url.host_str().unwrap_or("127.0.0.1");
        let addrs: Vec<SocketAddr> = if host.eq_ignore_ascii_case("localhost") {
            vec![
                SocketAddr::from(([127, 0, 0, 1], port)),
                SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], port)),
            ]
        } else {
            let clean = host.trim_start_matches('[').trim_end_matches(']');
            match clean.parse() {
                Ok(ip) => vec![SocketAddr::new(ip, port)],
                Err(_) => return false,
            }
        };

        let mut stream = None;
        for addr in addrs {
            if let Ok(s) = TcpStream::connect_timeout(&addr, Duration::from_millis(1200)) {
                stream = Some(s);
                break;
            }
        }
        let Some(mut s) = stream else {
            return false;
        };
        if url.scheme() == "https" {
            // For loopback HTTPS, TCP acceptance on verified owning PID is treated as ready.
            return true;
        }
        let _ = s.set_read_timeout(Some(Duration::from_millis(1200)));
        let _ = s.set_write_timeout(Some(Duration::from_millis(1200)));
        let mut path_and_query = url.path().to_owned();
        if path_and_query.is_empty() {
            path_and_query.push('/');
        }
        if let Some(q) = url.query() {
            path_and_query.push('?');
            path_and_query.push_str(q);
        }
        let host_hdr = match url.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.to_owned(),
        };
        let req = format!(
            "GET {path_and_query} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n"
        );
        if s.write_all(req.as_bytes()).is_err() {
            return false;
        }
        let mut buf = [0u8; 2048];
        let Ok(n) = s.read(&mut buf) else {
            return false;
        };
        if n == 0 {
            return false;
        }
        let head = String::from_utf8_lossy(&buf[..n]);
        let mut lines = head.lines();
        let Some(status_line) = lines.next() else {
            return false;
        };
        let code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        if (200..300).contains(&code) {
            return true;
        }
        if code == 401 {
            return lines.any(|l| {
                l.to_ascii_lowercase().starts_with("www-authenticate:")
                    && l.split_once(':')
                        .is_some_and(|(_, v)| !v.trim().is_empty())
            });
        }
        false
    }

    pub fn ready(selected: &Record, cancel: &AtomicBool) -> Result<String, String> {
        let mut problems = Vec::new();
        let all = registrations::read_all(&mut problems);
        let Some(r) = all.iter().find(|x| x.id == selected.id) else {
            return Err("启动配置已变化，请刷新后重新选择。".to_owned());
        };
        if !super::supported(r)
            || !launch::same_path_opt(r.start_with.as_deref(), selected.start_with.as_deref())
            || !launch::same_path(&r.entry, &selected.entry)
            || !launch::same_path(&r.workspace, &selected.workspace)
            || r.web_ui_url != selected.web_ui_url
        {
            return Err("启动配置已变化，请刷新后重新选择。".to_owned());
        }
        if all
            .iter()
            .filter(|x| launch::same_path(&x.entry, &r.entry))
            .count()
            != 1
        {
            return Err("多个任务共用这一入口，无法确定启动目标。".to_owned());
        }
        let url = web_panels::parse_url(r.web_ui_url.as_deref().unwrap_or(""))?;
        let start_with = r.start_with.as_deref().unwrap_or("");

        let mut proc = find_existing(r)?;
        if cancel.load(Ordering::Acquire) {
            return Err("已取消启动。".to_owned());
        }
        if proc.is_none() {
            listening(&url, None)?;
            if !Path::new(start_with).is_file()
                || !Path::new(&r.entry).is_file()
                || !Path::new(&r.workspace).is_dir()
            {
                return Err("找不到登记的解释器、脚本或工作区，请更新登记。".to_owned());
            }
            let mut cmd = Command::new(start_with);
            if Path::new(&r.entry)
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("ps1"))
            {
                cmd.args(["-NoProfile", "-NonInteractive", "-File"]);
            }
            cmd.arg(&r.entry)
                .current_dir(&r.workspace)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW.0);
            let child = cmd
                .spawn()
                .map_err(|e| format!("无法启动面板进程：{e}"))?;
            proc = Some(TrackedProcess::Spawned(child));
        }

        let Some(mut tracked) = proc else {
            return Err("未能取得面板进程。".to_owned());
        };
        let pid = tracked.pid();
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(20) {
            if cancel.load(Ordering::Acquire) {
                return Err("已取消启动。".to_owned());
            }
            if let Some(code) = tracked.exit_code() {
                return Err(format!("面板进程已退出（退出码 {code}），未打开网页。"));
            }
            if listening(&url, Some(pid))?
                && page_ready(&url)
                && tracked.exit_code().is_none()
                && listening(&url, Some(pid))?
            {
                return Ok(url.to_string());
            }
            std::thread::sleep(Duration::from_millis(300));
        }
        Err("网页在 20 秒内未就绪。进程未被停止；可检查日志后再次点击。".to_owned())
    }
}

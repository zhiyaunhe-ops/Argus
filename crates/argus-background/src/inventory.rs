//! Orchestrates full local inventory collection, Billion Context discovery,
//! registration joins, Web UI attachment, and UI-level filtering/sorting.

use std::collections::{HashMap, HashSet};
use std::cmp::Ordering;

use time::OffsetDateTime;

use crate::launch;
use crate::model::{Entry, Group, Inventory, Proc, SocketRow};
use crate::origins;
use crate::processes;
use crate::registrations;
use crate::sockets;
use crate::web_panels;

fn now_timestamps() -> (String, String) {
    let now = OffsetDateTime::now_local().unwrap_or_else(|_| OffsetDateTime::now_utc());
    let iso = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
    );
    let hms = format!("{:02}:{:02}:{:02}", now.hour(), now.minute(), now.second());
    (iso, hms)
}

/// Performs a fresh on-demand scan of processes, TCP/UDP endpoints, startup
/// origins, Billion Context instances, and `%LOCALAPPDATA%\PortTray\entries`.
pub fn read_local() -> Inventory {
    let (time, time_hms) = now_timestamps();
    let mut inv = Inventory {
        rows: Vec::new(),
        warnings: Vec::new(),
        time,
        time_hms,
    };

    let ps_list = processes::read_all(&mut inv.warnings);
    let ps_map: HashMap<u32, &Proc> = ps_list.iter().map(|p| (p.id, p)).collect();
    let sock_list = sockets::read_all(&mut inv.warnings);
    let sources = origins::read_all(&mut inv.warnings);

    let mut by_key: HashMap<&str, Vec<&str>> = HashMap::new();
    let mut by_pid: HashMap<u32, Vec<&str>> = HashMap::new();
    for src in &sources {
        if let Some(k) = src.key.as_deref() {
            by_key.entry(k).or_default().push(src.name.as_str());
        }
        if src.service_pid > 0 {
            by_pid
                .entry(src.service_pid)
                .or_default()
                .push(src.name.as_str());
        }
        let mut detail = src.detail.clone();
        if src.service_pid > 0 {
            detail.push_str(&format!("\n服务 PID：{}", src.service_pid));
        }
        inv.rows.push(Entry {
            group: Group::Starts.as_str().to_owned(),
            name: src.name.clone(),
            status: src.status.clone(),
            value: src.kind.clone(),
            source: src.hint.clone(),
            detail,
            pid: src.service_pid,
            secondary: src.secondary,
            ..Default::default()
        });
    }

    let mut ports_by_pid: HashMap<u32, Vec<&SocketRow>> = HashMap::new();
    for s in &sock_list {
        ports_by_pid.entry(s.pid).or_default().push(s);
    }

    let mut online_dashboard: HashSet<u16> = HashSet::new();

    for p in &ps_list {
        // Build parent process chain (guarding against PID reuse via creation time).
        let mut chain: Vec<&Proc> = vec![p];
        let mut cur = p;
        while let Some(&up) = ps_map.get(&cur.parent) {
            if chain.iter().any(|q| q.id == up.id) {
                break;
            }
            if cur.born == 0 || up.born == 0 || up.born > cur.born {
                break;
            }
            chain.push(up);
            cur = up;
        }

        let mut matched_origins: Vec<&str> = Vec::new();
        for q in &chain {
            if let Some(id_key) = q.identity.as_deref()
                && let Some(names) = by_key.get(id_key)
            {
                for name in names {
                    if !matched_origins.contains(name) {
                        matched_origins.push(*name);
                    }
                }
            }
        }

        let trace = chain
            .iter()
            .map(|q| format!("{} ({})", q.display(), q.id))
            .collect::<Vec<_>>()
            .join("  ←  ");
        let src_str = matched_origins.join("、");
        let svc_str = by_pid
            .get(&p.id)
            .map(|v| v.join("、"))
            .unwrap_or_default();

        let empty_socks: Vec<&SocketRow> = Vec::new();
        let pid_socks = ports_by_pid.get(&p.id).unwrap_or(&empty_socks);
        let mut bound: Vec<&SocketRow> = pid_socks
            .iter()
            .copied()
            .filter(|x| !x.is_connection())
            .collect();
        bound.sort_by_key(|x| x.port);

        let mut seen_port_labels = HashSet::new();
        let short_ports = bound
            .iter()
            .map(|x| format!("{} {}", x.protocol, x.port))
            .filter(|s| seen_port_labels.insert(s.clone()))
            .collect::<Vec<_>>()
            .join("  ");

        let mut detail = format!(
            "PID：{}    程序：{}",
            p.id,
            if p.file.is_empty() { &p.name } else { &p.file }
        );
        if !p.scripts.is_empty() {
            detail.push_str(&format!("\n脚本 / 模块：{}", p.scripts.join("  →  ")));
        }
        detail.push_str(&format!("\n进程链：{trace}"));
        if !src_str.is_empty() {
            detail.push_str(&format!("\n启动操作匹配：{src_str}"));
        }
        if !svc_str.is_empty() {
            detail.push_str(&format!("\n同 PID 服务：{svc_str}"));
        }

        let origin = if !src_str.is_empty() {
            src_str
        } else if !svc_str.is_empty() {
            svc_str
        } else if chain.len() > 1 {
            chain[1].display()
        } else {
            "—".to_owned()
        };

        let display_name = p.display();
        if p.dev {
            inv.rows.push(Entry {
                group: Group::Apps.as_str().to_owned(),
                name: display_name.clone(),
                status: if bound.is_empty() {
                    "无监听".to_owned()
                } else {
                    "有端口".to_owned()
                },
                value: if short_ports.is_empty() {
                    "—".to_owned()
                } else {
                    short_ports.clone()
                },
                source: origin.clone(),
                detail: detail.clone(),
                pid: p.id,
                ..Default::default()
            });
        }

        for ep in pid_socks {
            add_port_row(&mut inv.rows, ep, &display_name, &origin, &detail);
        }

        if p.bili {
            let dash = p
                .scripts
                .iter()
                .any(|s| launch::leaf(s).eq_ignore_ascii_case("bili_dashboard.py"));
            let proxy = p.args.iter().any(|a| a == "start")
                && p.args.iter().any(|a| a == "--port")
                && p.scripts.iter().any(|s| launch::is_bili_path(s));
            let proxy_port_arg = p
                .args
                .iter()
                .position(|a| a == "--port")
                .and_then(|i| p.args.get(i + 1))
                .map(String::as_str);

            let loop_ep = bound.iter().copied().find(|e| {
                e.protocol == "TCP"
                    && e.local == "127.0.0.1"
                    && if dash {
                        e.port == 8769
                    } else {
                        proxy && proxy_port_arg == Some(e.port.to_string().as_str())
                    }
            });
            if dash && let Some(ep) = loop_ep {
                online_dashboard.insert(ep.port);
            }
            let dsh = p
                .scripts
                .iter()
                .any(|s| s.replace('/', "\\").to_ascii_lowercase().contains("\\.dsh\\"));
            let yoncode = p
                .scripts
                .iter()
                .any(|s| s.to_ascii_lowercase().contains("yoncode"));
            let label = if dash {
                "DSH + YonCode 总览".to_owned()
            } else if proxy {
                if dsh {
                    "DSH 压缩代理".to_owned()
                } else if yoncode {
                    "YonCode 压缩代理".to_owned()
                } else {
                    "Billion Context 代理".to_owned()
                }
            } else {
                display_name.clone()
            };
            let url = loop_ep.map(|ep| {
                format!(
                    "http://127.0.0.1:{}{}",
                    ep.port,
                    if dash { "/" } else { "/__bili/" }
                )
            });
            inv.rows.push(Entry {
                group: Group::Billion.as_str().to_owned(),
                name: label,
                status: "运行中".to_owned(),
                value: if short_ports.is_empty() {
                    "—".to_owned()
                } else {
                    short_ports
                },
                source: display_name,
                detail,
                pid: p.id,
                port: loop_ep.map_or(0, |ep| ep.port),
                url,
                ..Default::default()
            });
        }
    }

    // Add orphan sockets whose owning process exited or is inaccessible.
    for ep in &sock_list {
        if !ps_map.contains_key(&ep.pid) {
            let name = if ep.pid == 0 {
                "系统 / 无所属进程"
            } else {
                "进程已结束或不可见"
            };
            add_port_row(&mut inv.rows, ep, name, "—", "快照未取得对应进程。");
        }
    }

    let records = registrations::read_all(&mut inv.warnings);
    registrations::join(&records, &mut inv.rows, &ps_list, &sock_list, &sources);

    // Offline Billion Context dashboard placeholder if registered but not listening.
    if online_dashboard.is_empty()
        && let Some(dashboard) = records
            .iter()
            .find(|x| launch::leaf(&x.entry).eq_ignore_ascii_case("bili_dashboard.py"))
    {
        let busy = sock_list.iter().any(|x| {
            x.protocol == "TCP"
                && !x.is_connection()
                && x.port == 8769
                && matches!(x.local.as_str(), "127.0.0.1" | "0.0.0.0" | "::")
        });
        inv.rows.push(Entry {
            group: Group::Billion.as_str().to_owned(),
            name: "DSH + YonCode 总览".to_owned(),
            status: if busy {
                "端口已占用".to_owned()
            } else {
                "未监听".to_owned()
            },
            value: "预设 TCP 8769".to_owned(),
            source: "本机已安装".to_owned(),
            port: 8769,
            related_ids: Some(vec![dashboard.id.clone()]),
            detail: format!(
                "总览脚本：{}\n手动启动：python \"{}\"\n打开地址：http://127.0.0.1:8769/",
                dashboard.entry, dashboard.entry
            ),
            ..Default::default()
        });
    }

    web_panels::attach(&mut inv.rows);
    inv
}

fn add_port_row(rows: &mut Vec<Entry>, e: &SocketRow, name: &str, src: &str, detail: &str) {
    let value = format!("{}  {}", e.protocol, SocketRow::address(&e.local, e.port));
    let remote = if e.is_connection() {
        format!(
            "    对端：{}",
            SocketRow::address(e.remote.as_deref().unwrap_or(""), e.remote_port)
        )
    } else {
        String::new()
    };
    rows.push(Entry {
        group: Group::Ports.as_str().to_owned(),
        name: name.to_owned(),
        status: e.state.clone(),
        value: value.clone(),
        source: src.to_owned(),
        secondary: e.is_connection(),
        port: e.port,
        pid: e.pid,
        endpoints: Some(vec![e.clone()]),
        detail: format!("本地：{value}{remote}\n{detail}"),
        ..Default::default()
    });
}

fn contains_whole_number(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let nlen = needle.len();
    if nlen == 0 || bytes.len() < nlen {
        return false;
    }
    let mut start = 0usize;
    while let Some(pos) = haystack[start..].find(needle) {
        let idx = start + pos;
        let left_ok = idx == 0 || !bytes[idx - 1].is_ascii_digit();
        let right_ok = idx + nlen >= bytes.len() || !bytes[idx + nlen].is_ascii_digit();
        if left_ok && right_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

/// Filters and sorts inventory rows for a specific sub-tab, matching Port Tray's `Window.Apply`.
pub fn filter_rows<'a>(
    rows: &'a [Entry],
    group: Group,
    query: &str,
    show_secondary: bool,
) -> Vec<&'a Entry> {
    let group_str = group.as_str();
    let term = query.trim();
    let parsed_num = term.parse::<u32>().ok();
    let term_lower = term.to_lowercase();

    let mut filtered: Vec<&'a Entry> = rows
        .iter()
        .filter(|r| r.group == group_str)
        .filter(|r| {
            if matches!(group, Group::Ports | Group::Starts) && !show_secondary {
                !r.secondary
            } else {
                true
            }
        })
        .filter(|r| {
            if let Some(num) = parsed_num {
                u32::from(r.port) == num
                    || r.pid == num
                    || contains_whole_number(&r.value, term)
            } else if !term.is_empty() {
                r.matches_text(&term_lower)
            } else {
                true
            }
        })
        .collect();

    filtered.sort_by(|a, b| match group {
        Group::Ports => a.port.cmp(&b.port).then_with(|| a.value.cmp(&b.value)),
        Group::Apps => (b.status == "有端口")
            .cmp(&(a.status == "有端口"))
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.pid.cmp(&b.pid)),
        Group::Starts => {
            let rank = |v: &str| match v {
                "计划任务" => 0u8,
                "登录启动" => 1u8,
                _ => 2u8,
            };
            rank(&a.value)
                .cmp(&rank(&b.value))
                .then_with(|| a.name.cmp(&b.name))
        }
        Group::Registered | Group::Billion => {
            let rank = |name: &str| if name.starts_with("DSH +") { 0u8 } else { 1u8 };
            rank(&a.name)
                .cmp(&rank(&b.name))
                .then_with(|| a.name.cmp(&b.name))
                .then_with(|| Ordering::Equal)
        }
    });

    filtered
}

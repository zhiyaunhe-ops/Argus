//! Reads `%LOCALAPPDATA%\PortTray\entries\*.json` and joins registrations
//! against live processes, listening sockets, and startup origins.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::launch;
use crate::model::{Entry, Group, Origin, Proc, Record, SocketRow};
use crate::panel_launcher;
use crate::web_panels;

/// Returns `%LOCALAPPDATA%\PortTray\entries`.
pub fn entries_dir() -> Option<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")?;
    Some(PathBuf::from(base).join("PortTray").join("entries"))
}

/// Reads and validates all registration JSON files from `%LOCALAPPDATA%\PortTray\entries`.
pub fn read_all(warnings: &mut Vec<String>) -> Vec<Record> {
    let Some(folder) = entries_dir() else {
        return Vec::new();
    };
    read_from_dir(&folder, warnings)
}

pub fn read_from_dir(folder: &Path, warnings: &mut Vec<String>) -> Vec<Record> {
    let mut result = Vec::new();
    let Ok(read_dir) = fs::read_dir(folder) else {
        return result;
    };
    let mut paths: Vec<PathBuf> = read_dir
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        })
        .collect();
    paths.sort();

    for path in paths {
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown.json")
            .to_owned();
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_owned();
        let raw = match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(err) => {
                warnings.push(format!("登记 {file_name}：{err}"));
                continue;
            }
        };
        let raw_trimmed = raw.trim_start_matches('\u{feff}');
        let mut r: Record = match serde_json::from_str(raw_trimmed) {
            Ok(rec) => rec,
            Err(err) => {
                warnings.push(format!("登记 {file_name}：{err}"));
                continue;
            }
        };
        if r.id != stem
            || [
                r.name.as_str(),
                r.purpose.as_str(),
                r.harness.as_str(),
                r.workspace.as_str(),
                r.entry.as_str(),
                r.kind.as_str(),
            ]
            .iter()
            .any(|s| s.trim().is_empty())
        {
            warnings.push(format!("登记 {file_name}：缺少有效的登记字段"));
            continue;
        }
        if let Some(raw_url) = r.web_ui_url.clone() {
            match web_panels::parse_url(&raw_url) {
                Ok(parsed) => r.web_ui_url = Some(parsed.to_string()),
                Err(msg) => {
                    warnings.push(format!("登记 {}：{msg}", r.id));
                    r.web_ui_url = None;
                }
            }
        }
        if r.start_with.is_some() && !panel_launcher::supported(&r) {
            warnings.push(format!("登记 {}：按需启动配置无效，只保留查看。", r.id));
            r.start_with = None;
        }
        result.push(r);
    }
    result
}

/// Joins registered tasks with live processes, sockets, and startup origins,
/// appending `Registered` entries to `rows` and annotating matching existing rows.
pub fn join(
    records: &[Record],
    rows: &mut Vec<Entry>,
    ps: &[Proc],
    sockets: &[SocketRow],
    sources: &[Origin],
) {
    let mut children_by_parent: HashMap<u32, Vec<&Proc>> = HashMap::new();
    for p in ps {
        children_by_parent.entry(p.parent).or_default().push(p);
    }

    for r in records {
        let source = sources.iter().find(|o| {
            (o.kind == "计划任务"
                && launch::same_path_opt(o.system_id.as_deref(), r.task_path.as_deref()))
                || (o.kind == "服务"
                    && launch::same_path_opt(o.system_id.as_deref(), r.service_name.as_deref()))
        });

        let unique = records
            .iter()
            .filter(|o| launch::same_path(&o.entry, &r.entry))
            .count()
            == 1;

        let owners: Vec<&Proc> = ps
            .iter()
            .filter(|p| {
                let by_entry = unique
                    && (p
                        .scripts
                        .first()
                        .is_some_and(|s| launch::same_path(s, &r.entry))
                        || (!launch::is_runtime(&p.name) && launch::same_path(&p.file, &r.entry)));
                let by_source = source.is_some_and(|src| {
                    (src.service_pid > 0 && src.service_pid == p.id)
                        || (src.key.is_some() && src.key == p.identity)
                });
                by_entry || by_source
            })
            .collect();

        let pids: BTreeSet<u32> = owners.iter().map(|p| p.id).collect();
        let mut tree: HashMap<u32, &Proc> = owners.iter().map(|p| (p.id, *p)).collect();

        // Shared service hosts do not establish ownership of their child processes.
        if source.is_none_or(|s| s.kind != "服务") {
            let mut frontier = owners;
            while !frontier.is_empty() {
                let mut next = Vec::new();
                for parent in frontier {
                    if let Some(kids) = children_by_parent.get(&parent.id) {
                        for child in kids {
                            if tree.contains_key(&child.id)
                                || parent.born == 0
                                || child.born == 0
                                || parent.born > child.born
                            {
                                continue;
                            }
                            tree.insert(child.id, *child);
                            next.push(*child);
                        }
                    }
                }
                frontier = next;
            }
        }

        let mut live: Vec<SocketRow> = sockets
            .iter()
            .filter(|e| !e.is_connection() && tree.contains_key(&e.pid))
            .cloned()
            .collect();
        live.sort_by_key(|e| (e.port, e.protocol.clone(), e.local.clone()));

        let mut seen_actual = HashSet::new();
        let actual_parts: Vec<String> = live
            .iter()
            .map(|e| format!("{} {}", e.protocol, e.port))
            .filter(|label| seen_actual.insert(label.clone()))
            .collect();
        let actual = actual_parts.join("  ");

        let mut summary = format!(
            "用途：{}\n登记方：{}    类型：{}\n工作区：{}\n登记入口：{}",
            r.purpose, r.harness, r.kind, r.workspace, r.entry
        );
        if let Some(schedule) = r.schedule.as_deref().filter(|s| !s.is_empty()) {
            summary.push_str(&format!("\n调度说明：{schedule}"));
        }
        if let Some(task_path) = r.task_path.as_deref().filter(|s| !s.is_empty()) {
            summary.push_str(&format!("\n登记任务：{task_path}"));
        }
        if let Some(service_name) = r.service_name.as_deref().filter(|s| !s.is_empty()) {
            summary.push_str(&format!("\n登记服务：{service_name}"));
        }
        if let Some(web_ui_url) = r.web_ui_url.as_deref().filter(|s| !s.is_empty()) {
            summary.push_str(&format!("\nWeb UI：{web_ui_url}"));
        }
        if let Some(log) = r.log.as_deref().filter(|s| !s.is_empty()) {
            summary.push_str(&format!("\n日志：{log}"));
        }
        if let Some(ports) = r.ports.as_ref().filter(|p| !p.is_empty()) {
            let list: Vec<String> = ports.iter().map(|p| p.to_string()).collect();
            summary.push_str(&format!("\n预设本地端口：{}", list.join(", ")));
        }
        if let Some(stop_hint) = r.stop_hint.as_deref().filter(|s| !s.is_empty()) {
            summary.push_str(&format!("\n如何停止：{stop_hint}"));
        }
        if let Some(updated) = r.updated.as_deref().filter(|s| !s.is_empty()) {
            summary.push_str(&format!("\n登记更新：{updated}"));
        }

        let state = if !pids.is_empty() {
            "运行中".to_owned()
        } else if let Some(src) = source {
            src.status.clone()
        } else {
            "未匹配".to_owned()
        };

        let mut evidence = if !pids.is_empty() {
            let pid_strs: Vec<String> = pids.iter().map(|n| n.to_string()).collect();
            format!("入口匹配 PID：{}", pid_strs.join(", "))
        } else {
            "未匹配到当前进程".to_owned()
        };
        if !live.is_empty() {
            let ep_strs: Vec<String> = live
                .iter()
                .map(|e| {
                    format!(
                        "{} {} (PID {})",
                        e.protocol,
                        SocketRow::address(&e.local, e.port),
                        e.pid
                    )
                })
                .collect();
            evidence.push_str(&format!("\n实际端点：{}", ep_strs.join("；")));
        }
        if let Some(src) = source {
            evidence.push_str(&format!("\n系统来源：{}\n{}", src.status, src.detail));
        }

        // Cross-link onto matching non-Registered rows (Apps, Ports, Starts, Billion).
        for item in rows.iter_mut() {
            if item.group == Group::Registered.as_str() {
                continue;
            }
            let by_pid = item.pid > 0 && tree.contains_key(&item.pid);
            let by_start = source.is_some_and(|src| {
                item.group == Group::Starts.as_str()
                    && item.name == src.name
                    && item.detail.starts_with(&src.detail)
            });
            if by_pid || by_start {
                item.detail
                    .push_str(&format!("\n\n登记：{}\n{summary}", r.name));
                item.related_ids
                    .get_or_insert_with(Vec::new)
                    .push(r.id.clone());
            }
        }

        let matched_pids: Vec<u32> = pids.iter().copied().collect();
        let single_pid = if matched_pids.len() == 1 {
            matched_pids[0]
        } else {
            0
        };
        rows.push(Entry {
            group: Group::Registered.as_str().to_owned(),
            name: r.name.clone(),
            id: Some(r.id.clone()),
            stop_mode: r.stop_mode.clone(),
            status: state,
            value: if !actual.is_empty() {
                actual
            } else {
                r.kind.clone()
            },
            source: r.purpose.clone(),
            pid: single_pid,
            port: 0,
            url: None,
            secondary: false,
            registration: Some(r.clone()),
            matched_pids: Some(matched_pids),
            endpoints: Some(live),
            related_ids: None,
            start_panel_id: None,
            detail: format!("{summary}\n\n{evidence}"),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn joins_registered_record_with_process_and_child_socket() {
        let record = Record {
            id: "demo-panel".into(),
            name: "Demo Panel".into(),
            purpose: "Local dashboard".into(),
            harness: "Antigravity".into(),
            workspace: r"D:\Work\demo".into(),
            entry: r"D:\Work\demo\panel.py".into(),
            kind: "常驻".into(),
            web_ui_url: Some("http://127.0.0.1:8080/".into()),
            ..Default::default()
        };
        let ps = vec![
            Proc {
                id: 100,
                parent: 1,
                name: "python.exe".into(),
                file: r"C:\Python\python.exe".into(),
                born: 1000,
                scripts: vec![r"D:\Work\demo\panel.py".into()],
                dev: true,
                ..Default::default()
            },
            Proc {
                id: 101,
                parent: 100,
                name: "child.exe".into(),
                file: r"D:\Work\demo\child.exe".into(),
                born: 2000,
                ..Default::default()
            },
        ];
        let sockets = vec![SocketRow {
            protocol: "TCP".into(),
            local: "127.0.0.1".into(),
            state: "监听".into(),
            port: 8080,
            pid: 101,
            ..Default::default()
        }];
        let mut rows = Vec::new();
        join(&[record], &mut rows, &ps, &sockets, &[]);
        web_panels::attach(&mut rows);

        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].status, "运行中");
        assert_eq!(rows[0].value, "TCP 8080");
        assert_eq!(rows[0].url.as_deref(), Some("http://127.0.0.1:8080/"));
    }
}

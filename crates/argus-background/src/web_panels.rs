//! Web UI URL parsing, loopback/socket matching, and attaching panel URLs
//! and on-demand start identifiers to inventory entries.

use std::collections::HashMap;
use std::net::IpAddr;

use url::Url;

use crate::launch;
use crate::model::{Entry, Group, SocketRow};

/// Validates that `value` is a well-formed HTTP(S) absolute URL with a host and no userinfo.
pub fn parse_url(value: &str) -> Result<Url, String> {
    let url = Url::parse(value)
        .map_err(|_| "Web UI 必须是没有用户凭据的 HTTP(S) 地址。".to_owned())?;
    let scheme_ok = matches!(url.scheme(), "http" | "https");
    let has_host = url.host_str().is_some_and(|h| !h.is_empty());
    let has_userinfo = !url.username().is_empty() || url.password().is_some();
    if !scheme_ok || !has_host || has_userinfo {
        return Err("Web UI 必须是没有用户凭据的 HTTP(S) 地址。".to_owned());
    }
    Ok(url)
}

/// Returns true if `url` points to a loopback address (`localhost`, `127.x.x.x`, `::1`).
pub fn is_loopback_url(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let clean = host.trim_start_matches('[').trim_end_matches(']');
    clean.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Returns the effective port of an HTTP(S) URL.
pub fn url_port(url: &Url) -> u16 {
    url.port_or_known_default().unwrap_or(0)
}

/// Returns true if a listening TCP socket `e` can serve `url`.
pub fn matches_socket(e: &SocketRow, url: &Url) -> bool {
    if e.protocol != "TCP" || e.state != "监听" || e.port != url_port(url) {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let clean_local = e.local.split('%').next().unwrap_or(&e.local);
    let Ok(local) = clean_local.parse::<IpAddr>() else {
        return false;
    };
    let is_any = local.is_unspecified();
    if host.eq_ignore_ascii_case("localhost") {
        return is_any || local.is_loopback();
    }
    let clean_host = host.trim_start_matches('[').trim_end_matches(']');
    let Ok(target) = clean_host.parse::<IpAddr>() else {
        return false;
    };
    local == target || (is_any && local.is_ipv4() == target.is_ipv4())
}

fn unique_url<'a>(urls: impl Iterator<Item = &'a str>) -> Option<String> {
    let mut found: Option<&'a str> = None;
    for u in urls {
        match found {
            None => found = Some(u),
            Some(prev) if prev == u => {}
            Some(_) => return None,
        }
    }
    found.map(str::to_owned)
}

fn serves_panel(e: &SocketRow, record: &Entry, url: &Url) -> bool {
    if matches_socket(e, url) {
        return true;
    }
    // A published UI (e.g. Tailscale HTTPS) may reverse-proxy one of the task's declared local ports.
    let Some(reg) = record.registration.as_ref() else {
        return false;
    };
    !is_loopback_url(url)
        && reg.web_ui_url.is_some()
        && e.state == "监听"
        && e.protocol == "TCP"
        && reg
            .ports
            .as_ref()
            .is_some_and(|ports| ports.contains(&e.port))
        && record.endpoints.as_ref().is_some_and(|eps| {
            eps.iter().any(|ep| {
                ep.pid == e.pid
                    && ep.port == e.port
                    && ep.local == e.local
                    && ep.protocol == "TCP"
            })
        })
}

/// Attaches clickable `url` and on-demand `start_panel_id` fields across all inventory rows.
pub fn attach(rows: &mut [Entry]) {
    let built_in: Vec<(u32, String)> = rows
        .iter()
        .filter(|r| r.group == Group::Billion.as_str() && r.url.is_some())
        .filter_map(|r| Some((r.pid, r.url.clone()?)))
        .collect();

    // First pass: resolve URLs and StartPanelId on Registered entries.
    for r in rows.iter_mut().filter(|r| r.group == Group::Registered.as_str()) {
        let Some(reg) = r.registration.as_ref() else {
            continue;
        };
        if reg.start_with.is_some() {
            r.start_panel_id = r.id.clone();
        }
        if let Some(raw_url) = reg.web_ui_url.as_deref().filter(|s| !s.is_empty()) {
            if let Ok(url) = parse_url(raw_url) {
                let live_match = r
                    .endpoints
                    .as_ref()
                    .is_some_and(|eps| eps.iter().any(|e| matches_socket(e, &url)));
                if !is_loopback_url(&url) || live_match {
                    r.url = Some(url.to_string());
                }
            }
        } else {
            let pids = r.matched_pids.as_deref().unwrap_or(&[]);
            let eps = r.endpoints.as_deref().unwrap_or(&[]);
            let is_bili = launch::is_bili_path(&reg.entry);
            r.url = unique_url(built_in.iter().filter_map(|(b_pid, b_url)| {
                let direct = pids.contains(b_pid);
                let by_ep = is_bili
                    && parse_url(b_url).ok().is_some_and(|u| {
                        eps.iter()
                            .any(|e| e.pid == *b_pid && matches_socket(e, &u))
                    });
                (direct || by_ep).then_some(b_url.as_str())
            }));
        }
    }

    // Build lookup by registered ID.
    let by_id: HashMap<String, Entry> = rows
        .iter()
        .filter(|r| r.group == Group::Registered.as_str())
        .filter_map(|r| Some((r.id.clone()?, r.clone())))
        .collect();

    // Propagate StartPanelId to Billion Context alias entries (such as offline dashboard).
    for alias in rows.iter_mut().filter(|r| r.group == Group::Billion.as_str()) {
        if let Some(rel) = alias.related_ids.as_ref()
            && rel.len() == 1
            && let Some(owner) = by_id.get(&rel[0])
            && owner.start_panel_id.is_some()
            && (alias.pid == 0
                || alias.url.as_deref()
                    == owner
                        .registration
                        .as_ref()
                        .and_then(|reg| reg.web_ui_url.as_deref()))
        {
            alias.start_panel_id = owner.id.clone();
        }
    }

    // Propagate URLs onto Apps, Ports, Starts, and Billion entries without URLs.
    for row in rows.iter_mut() {
        let is_apps = row.group == Group::Apps.as_str();
        let is_ports = row.group == Group::Ports.as_str();
        let is_starts = row.group == Group::Starts.as_str();
        let is_bili = row.group == Group::Billion.as_str() && row.pid > 0 && row.url.is_none();
        if !(is_apps || is_ports || is_starts || is_bili) {
            continue;
        }
        let process_row = is_apps || is_bili;
        let mut links: Vec<String> = Vec::new();
        for (b_pid, b_url) in &built_in {
            if *b_pid != row.pid {
                continue;
            }
            if process_row
                || (is_ports
                    && row.endpoints.as_ref().and_then(|v| v.first()).is_some_and(
                        |ep| parse_url(b_url).ok().is_some_and(|u| matches_socket(ep, &u)),
                    ))
            {
                links.push(b_url.clone());
            }
        }
        if let Some(rel_ids) = row.related_ids.as_ref() {
            for id in rel_ids {
                let Some(owner) = by_id.get(id) else {
                    continue;
                };
                let Some(owner_url_str) = owner.url.as_deref() else {
                    continue;
                };
                let Ok(owner_url) = parse_url(owner_url_str) else {
                    continue;
                };
                let matched = is_starts
                    || (process_row
                        && (owner
                            .matched_pids
                            .as_deref()
                            .is_some_and(|pids| pids.contains(&row.pid))
                            || owner.endpoints.as_deref().is_some_and(|eps| {
                                eps.iter()
                                    .any(|e| e.pid == row.pid && serves_panel(e, owner, &owner_url))
                            })))
                    || (is_ports
                        && row
                            .endpoints
                            .as_ref()
                            .and_then(|v| v.first())
                            .is_some_and(|ep| serves_panel(ep, owner, &owner_url)));
                if matched {
                    links.push(owner_url_str.to_owned());
                }
            }
        }
        row.url = unique_url(links.iter().map(String::as_str));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_or_credential_urls() {
        assert!(parse_url("http://127.0.0.1:8769/").is_ok());
        assert!(parse_url("https://example.ts.net/hud").is_ok());
        assert!(parse_url("http://user:pass@127.0.0.1:8769/").is_err());
        assert!(parse_url("ftp://127.0.0.1:21/").is_err());
    }

    #[test]
    fn matches_loopback_and_wildcard_listeners() {
        let url = parse_url("http://127.0.0.1:8769/").unwrap();
        let sock_any = SocketRow {
            protocol: "TCP".into(),
            local: "0.0.0.0".into(),
            state: "监听".into(),
            port: 8769,
            pid: 42,
            ..Default::default()
        };
        assert!(matches_socket(&sock_any, &url));

        let sock_conn = SocketRow {
            state: "已连接".into(),
            ..sock_any.clone()
        };
        assert!(!matches_socket(&sock_conn, &url));
    }
}

//! Core domain models shared between the Argus Background page and the
//! PortTray-compatible local named pipe API.

use serde::{Deserialize, Serialize};

/// The five views of the Background page, matching Port Tray's sections.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Group {
    #[default]
    Registered,
    Apps,
    Ports,
    Starts,
    Billion,
}

impl Group {
    pub const ALL: [Group; 5] = [
        Group::Registered,
        Group::Apps,
        Group::Ports,
        Group::Starts,
        Group::Billion,
    ];

    /// The canonical group string used in `Entry::group` and PortTray API JSON.
    pub const fn as_str(self) -> &'static str {
        match self {
            Group::Registered => "已登记",
            Group::Apps => "后台程序",
            Group::Ports => "端口占用",
            Group::Starts => "启动来源",
            Group::Billion => "Billion Context",
        }
    }

    pub const fn key(self) -> &'static str {
        match self {
            Group::Registered => "registered",
            Group::Apps => "apps",
            Group::Ports => "ports",
            Group::Starts => "starts",
            Group::Billion => "billion",
        }
    }
}

/// A local background job registration stored in `%LOCALAPPDATA%\PortTray\entries\<id>.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Record {
    pub id: String,
    pub name: String,
    pub purpose: String,
    pub harness: String,
    pub workspace: String,
    pub entry: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_ui_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_with: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ports: Option<Vec<u16>>,
}

/// One TCP or UDP local socket/endpoint row.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocketRow {
    #[serde(rename = "Protocol")]
    pub protocol: String,
    #[serde(rename = "Local")]
    pub local: String,
    #[serde(rename = "Remote")]
    pub remote: Option<String>,
    #[serde(rename = "State")]
    pub state: String,
    #[serde(rename = "Port")]
    pub port: u16,
    #[serde(rename = "RemotePort")]
    pub remote_port: u16,
    #[serde(rename = "Pid")]
    pub pid: u32,
}

impl SocketRow {
    pub fn is_connection(&self) -> bool {
        self.protocol == "TCP" && self.state != "监听"
    }

    pub fn address(ip: &str, port: u16) -> String {
        if ip.contains(':') {
            format!("[{ip}]:{port}")
        } else {
            format!("{ip}:{port}")
        }
    }
}

/// One row displayed in any of the five Background sub-tabs and returned by the Local API.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    #[serde(rename = "Group")]
    pub group: String,
    #[serde(rename = "Name")]
    pub name: String,
    #[serde(rename = "Status")]
    pub status: String,
    #[serde(rename = "Value")]
    pub value: String,
    #[serde(rename = "Source")]
    pub source: String,
    #[serde(rename = "Detail")]
    pub detail: String,
    #[serde(rename = "Url")]
    pub url: Option<String>,
    #[serde(rename = "Id")]
    pub id: Option<String>,
    #[serde(rename = "StopMode")]
    pub stop_mode: Option<String>,
    #[serde(rename = "Secondary")]
    pub secondary: bool,
    #[serde(rename = "Pid")]
    pub pid: u32,
    #[serde(rename = "Port")]
    pub port: u16,
    #[serde(rename = "Registration", skip_serializing_if = "Option::is_none")]
    pub registration: Option<Record>,
    #[serde(rename = "MatchedPids", skip_serializing_if = "Option::is_none")]
    pub matched_pids: Option<Vec<u32>>,
    #[serde(rename = "Endpoints", skip_serializing_if = "Option::is_none")]
    pub endpoints: Option<Vec<SocketRow>>,
    #[serde(rename = "RelatedIds", skip_serializing_if = "Option::is_none")]
    pub related_ids: Option<Vec<String>>,
    #[serde(rename = "StartPanelId", skip_serializing_if = "Option::is_none")]
    pub start_panel_id: Option<String>,
}

/// Semantic status category used by the UI to color status badges.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusKind {
    Active,
    Warning,
    Inactive,
}

impl Entry {
    pub fn has_panel(&self) -> bool {
        self.url.is_some() || self.start_panel_id.is_some()
    }

    pub fn can_stop(&self) -> bool {
        self.id.is_some()
            && matches!(self.stop_mode.as_deref(), Some("process") | Some("task"))
    }

    pub fn is_running(&self) -> bool {
        self.status == "运行中"
    }

    pub fn status_kind(&self) -> StatusKind {
        if matches!(
            self.status.as_str(),
            "运行中" | "监听" | "有端口" | "已绑定" | "就绪"
        ) {
            StatusKind::Active
        } else if matches!(self.status.as_str(), "端口已占用" | "已禁用") {
            StatusKind::Warning
        } else {
            StatusKind::Inactive
        }
    }

    /// Stable identity key used to preserve table selection across refreshes.
    pub fn row_key(&self) -> String {
        if let Some(id) = &self.id {
            return format!("{}|id:{id}", self.group);
        }
        format!("{}|{}|{}|{}", self.group, self.name, self.pid, self.value)
    }

    pub fn matches_text(&self, term_lower: &str) -> bool {
        self.name.to_lowercase().contains(term_lower)
            || self.status.to_lowercase().contains(term_lower)
            || self.value.to_lowercase().contains(term_lower)
            || self.source.to_lowercase().contains(term_lower)
            || self.detail.to_lowercase().contains(term_lower)
    }
}

/// Complete local snapshot of registered jobs, dev apps, ports, origins, and Billion Context.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Inventory {
    #[serde(rename = "Rows")]
    pub rows: Vec<Entry>,
    #[serde(rename = "Warnings")]
    pub warnings: Vec<String>,
    #[serde(rename = "Time")]
    pub time: String,
    /// Formatted local `HH:mm:ss` for UI status display.
    #[serde(skip)]
    pub time_hms: String,
}

/// Two-step managed shutdown plan preview / receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StopPlan {
    pub id: String,
    pub target: String,
    pub description: String,
}

/// Internal process snapshot row collected during inventory refresh.
#[derive(Clone, Debug, Default)]
pub struct Proc {
    pub id: u32,
    pub parent: u32,
    pub name: String,
    pub file: String,
    /// Monotonic Windows FILETIME creation ticks (100ns since 1601-01-01 UTC), 0 if unavailable.
    pub born: u64,
    pub args: Vec<String>,
    pub scripts: Vec<String>,
    pub identity: Option<String>,
    pub dev: bool,
    pub bili: bool,
}

impl Proc {
    pub fn display(&self) -> String {
        if let Some(first) = self.scripts.first() {
            crate::launch::leaf(first).to_owned()
        } else {
            self.name.clone()
        }
    }
}

/// Internal startup origin (scheduled task, login startup entry, or Windows service).
#[derive(Clone, Debug, Default)]
pub struct Origin {
    pub name: String,
    pub kind: String,
    pub status: String,
    pub detail: String,
    pub key: Option<String>,
    pub hint: String,
    pub system_id: Option<String>,
    pub service_pid: u32,
    pub secondary: bool,
}

//! Compatible `PortTray.v1.<UserSID>.<SessionId>` local named pipe server so
//! existing `api.ps1` clients and agent skills keep working seamlessly while
//! Argus is running (no separate Port Tray process needed).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;

use serde::Deserialize;

use crate::inventory;
use crate::model::Group;
use crate::shutdown;

#[derive(Deserialize)]
struct Request {
    op: Option<String>,
    id: Option<String>,
    target: Option<String>,
    port: Option<i64>,
}

/// Dispatches one JSON line request and returns the serialized `{"ok":...}` response line.
pub fn handle_line(line: &str) -> String {
    match dispatch(line) {
        Ok(data_json) => format!("{{\"ok\":true,\"data\":{data_json}}}"),
        Err(msg) => {
            let err_json = serde_json::to_string(&msg).unwrap_or_else(|_| "\"错误\"".to_owned());
            format!("{{\"ok\":false,\"error\":{err_json}}}")
        }
    }
}

fn dispatch(line: &str) -> Result<String, String> {
    let req: Request = serde_json::from_str(line.trim())
        .map_err(|e| format!("请求格式无效：{e}"))?;
    let op = req.op.as_deref().unwrap_or("");
    if op == "ping" {
        return Ok("{\"version\":1}".to_owned());
    }
    if op == "prepareShutdown" || op == "shutdown" {
        let id = req
            .id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| "缺少 id".to_owned())?;
        let target = if op == "shutdown" {
            let t = req
                .target
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| "需要 prepareShutdown 返回的 target".to_owned())?;
            Some(t)
        } else {
            None
        };
        let plan = shutdown::run(id, target)?;
        return serde_json::to_string(&plan).map_err(|e| e.to_string());
    }
    if !matches!(op, "list" | "get" | "ports" | "snapshot") {
        return Err("未知 op".to_owned());
    }
    let mut data = inventory::read_local();
    if op == "snapshot" {
        return serde_json::to_string(&data).map_err(|e| e.to_string());
    }
    if op == "get" {
        let id = req.id.as_deref().unwrap_or("");
        let item = data
            .rows
            .into_iter()
            .find(|o| o.group == Group::Registered.as_str() && o.id.as_deref() == Some(id))
            .ok_or_else(|| "没有这项登记".to_owned())?;
        return serde_json::to_string(&item).map_err(|e| e.to_string());
    }
    let port = req.port.unwrap_or(0);
    if !(0..=65535).contains(&port) {
        return Err("port 必须在 1–65535 之间".to_owned());
    }
    if op == "list" {
        data.rows.retain(|x| x.group == Group::Registered.as_str());
    } else {
        let filter_port = port as u16;
        data.rows.retain(|x| {
            x.group == Group::Ports.as_str() && (filter_port == 0 || x.port == filter_port)
        });
    }
    serde_json::to_string(&data).map_err(|e| e.to_string())
}

/// Handle to the running PortTray-compatible local named pipe server thread.
pub struct LocalApiServer {
    stop: Arc<AtomicBool>,
    pipe_path: Option<String>,
    thread: Option<JoinHandle<()>>,
}

impl LocalApiServer {
    /// Starts the named pipe server on a background thread.
    pub fn start() -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        #[cfg(windows)]
        {
            let pipe_path = native::pipe_path();
            let stop_bg = Arc::clone(&stop);
            let path_bg = pipe_path.clone();
            let thread = path_bg.and_then(|path| {
                std::thread::Builder::new()
                    .name("argus-porttray-api".into())
                    .spawn(move || native::serve(&path, &stop_bg))
                    .ok()
            });
            Self {
                stop,
                pipe_path,
                thread,
            }
        }
        #[cfg(not(windows))]
        {
            Self {
                stop,
                pipe_path: None,
                thread: None,
            }
        }
    }
}

impl Drop for LocalApiServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        #[cfg(windows)]
        if let Some(path) = &self.pipe_path {
            native::wake_listener(path);
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(windows)]
mod native {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use windows::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_PIPE_CONNECTED, ERROR_PIPE_LOCAL,
        GENERIC_READ, GENERIC_WRITE, HANDLE, HLOCAL, INVALID_HANDLE_VALUE, LocalFree,
    };
    use windows::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        ConvertStringSidToSidW, SDDL_REVISION_1, SE_KERNEL_OBJECT, SetSecurityInfo,
    };
    use windows::Win32::Security::{
        GetTokenInformation, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FlushFileBuffers, OPEN_EXISTING,
        PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
    };
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientComputerNameW,
        PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentProcessId, OpenProcessToken,
    };
    use windows::core::{PCWSTR, PWSTR};

    use crate::processes::OwnedHandle;

    fn current_user_sid() -> Option<String> {
        let mut token = HANDLE::default();
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.ok()?;
        let token = OwnedHandle(token);
        let mut len = 0u32;
        let _ = unsafe { GetTokenInformation(token.0, TokenUser, None, 0, &mut len) };
        if len == 0 {
            return None;
        }
        let mut buf = vec![0u8; len as usize];
        unsafe {
            GetTokenInformation(
                token.0,
                TokenUser,
                Some(buf.as_mut_ptr() as *mut core::ffi::c_void),
                len,
                &mut len,
            )
        }
        .ok()?;
        let user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
        let mut sid_ptr = PWSTR::null();
        unsafe { ConvertSidToStringSidW(user.User.Sid, &mut sid_ptr) }.ok()?;
        let sid = unsafe { sid_ptr.to_string().ok() };
        let _ = unsafe { LocalFree(Some(HLOCAL(sid_ptr.0 as *mut core::ffi::c_void))) };
        sid
    }

    pub fn pipe_path() -> Option<String> {
        let sid = current_user_sid()?;
        let mut session = 0u32;
        unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) }.ok()?;
        Some(format!(r"\\.\pipe\PortTray.v1.{sid}.{session}"))
    }

    pub fn wake_listener(path: &str) {
        let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        if let Ok(h) = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                GENERIC_READ.0 | GENERIC_WRITE.0,
                Default::default(),
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(0),
                None,
            )
        } {
            let _ = unsafe { CloseHandle(h) };
        }
    }

    fn read_request_line(pipe: HANDLE) -> Result<String, String> {
        let mut buf = Vec::with_capacity(512);
        let mut part = [0u8; 512];
        let deadline = Instant::now() + Duration::from_secs(5);
        while buf.len() <= 8192 {
            if Instant::now() >= deadline {
                return Err("请求超时".to_owned());
            }
            let mut n = 0u32;
            let ok = unsafe { ReadFile(pipe, Some(&mut part), Some(&mut n), None) };
            if ok.is_err() || n == 0 {
                return Err("请求不完整".to_owned());
            }
            let chunk = &part[..n as usize];
            if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
                buf.extend_from_slice(&chunk[..pos]);
                if buf.len() > 8192 {
                    break;
                }
                return String::from_utf8(buf).map_err(|_| "请求不是有效的 UTF-8".to_owned());
            }
            buf.extend_from_slice(chunk);
        }
        Err("请求超过 8 KiB".to_owned())
    }

    fn verify_local_client(pipe: HANDLE) -> Result<(), String> {
        let mut computer = [0u16; 256];
        let res = unsafe {
            GetNamedPipeClientComputerNameW(
                pipe,
                PWSTR(computer.as_mut_ptr()),
                (computer.len() * 2) as u32,
            )
        };
        if res.as_bool() {
            return Err("仅允许本机客户端".to_owned());
        }
        let err = windows::core::Error::from_thread();
        if err.code() != ERROR_PIPE_LOCAL.to_hresult() {
            return Err("仅允许本机客户端".to_owned());
        }
        Ok(())
    }

    pub fn serve(path: &str, stop: &AtomicBool) {
        let Some(sid) = current_user_sid() else {
            return;
        };
        let wide_path: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        let wide_sid: Vec<u16> = sid.encode_utf16().chain(std::iter::once(0)).collect();
        // Restrict pipe access to the current user (plus SYSTEM) and Medium integrity so
        // standard-privilege clients (api.ps1) can connect to an elevated Argus instance.
        let sddl = format!("D:(A;;GA;;;{sid})(A;;GA;;;SY)S:(ML;;NW;;;ME)");
        let wide_sddl: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        // WRITE_OWNER (0x00080000) lets us set the kernel object owner to the user SID
        // below (CreateNamedPipeW ignores Owner in SECURITY_ATTRIBUTES and defaults to
        // BUILTIN\Administrators under an elevated token, which .NET CurrentUserOnly rejects).
        const WRITE_OWNER_FLAG: u32 = 0x0008_0000;

        while !stop.load(Ordering::Acquire) {
            let mut sd = PSECURITY_DESCRIPTOR::default();
            let sd_ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    PCWSTR(wide_sddl.as_ptr()),
                    SDDL_REVISION_1,
                    &mut sd,
                    None,
                )
            }
            .is_ok();

            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd.0,
                bInheritHandle: false.into(),
            };

            let pipe = unsafe {
                CreateNamedPipeW(
                    PCWSTR(wide_path.as_ptr()),
                    FILE_FLAGS_AND_ATTRIBUTES(PIPE_ACCESS_DUPLEX.0 | WRITE_OWNER_FLAG),
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    1,
                    65536,
                    8192,
                    0,
                    sd_ok.then_some(&sa as *const SECURITY_ATTRIBUTES),
                )
            };
            if sd_ok && !sd.0.is_null() {
                let _ = unsafe { LocalFree(Some(HLOCAL(sd.0))) };
            }

            if pipe == INVALID_HANDLE_VALUE || pipe.is_invalid() {
                let err = windows::core::Error::from_thread();
                if err.code() == ERROR_ACCESS_DENIED.to_hresult() {
                    // Another instance (e.g. standalone PortTray) holds the pipe; retry gently.
                    std::thread::sleep(Duration::from_secs(3));
                } else {
                    std::thread::sleep(Duration::from_millis(500));
                }
                continue;
            }
            let pipe = OwnedHandle(pipe);

            // Explicitly assign Owner = current user SID so .NET PipeOptions.CurrentUserOnly accepts it.
            let mut user_sid = PSID::default();
            if unsafe { ConvertStringSidToSidW(PCWSTR(wide_sid.as_ptr()), &mut user_sid) }.is_ok()
                && !user_sid.0.is_null()
            {
                let _ = unsafe {
                    SetSecurityInfo(
                        pipe.0,
                        SE_KERNEL_OBJECT,
                        OWNER_SECURITY_INFORMATION,
                        Some(user_sid),
                        None,
                        None,
                        None,
                    )
                };
                let _ = unsafe { LocalFree(Some(HLOCAL(user_sid.0))) };
            }

            let connected = unsafe { ConnectNamedPipe(pipe.0, None) };
            let is_connected = connected.is_ok()
                || connected
                    .err()
                    .is_some_and(|e| e.code() == ERROR_PIPE_CONNECTED.to_hresult());
            if stop.load(Ordering::Acquire) {
                break;
            }
            if is_connected {
                let response = match verify_local_client(pipe.0)
                    .and_then(|()| read_request_line(pipe.0))
                {
                    Ok(line) => super::handle_line(&line),
                    Err(msg) => {
                        let e = serde_json::to_string(&msg).unwrap_or_else(|_| "\"错误\"".into());
                        format!("{{\"ok\":false,\"error\":{e}}}")
                    }
                };
                let mut payload = response.into_bytes();
                payload.push(b'\n');
                let mut written = 0u32;
                let _ = unsafe { WriteFile(pipe.0, Some(&payload), Some(&mut written), None) };
                let _ = unsafe { FlushFileBuffers(pipe.0) };
                let _ = unsafe { DisconnectNamedPipe(pipe.0) };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_ping_and_validation_errors() {
        let pong = handle_line(r#"{"op":"ping"}"#);
        assert_eq!(pong, r#"{"ok":true,"data":{"version":1}}"#);

        let unknown = handle_line(r#"{"op":"bogus"}"#);
        assert!(unknown.contains(r#""ok":false"#));

        let missing_id = handle_line(r#"{"op":"prepareShutdown"}"#);
        assert!(missing_id.contains(r#""ok":false"#));
    }
}

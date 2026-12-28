//! Native startup origins collection: Scheduled Tasks (Task Scheduler 2.0 COM),
//! Login Startup entries (Registry Run/RunOnce), and Windows Services (SCM).

use crate::model::Origin;

pub fn read_all(warnings: &mut Vec<String>) -> Vec<Origin> {
    #[cfg(windows)]
    {
        native::read_all(warnings)
    }
    #[cfg(not(windows))]
    {
        let _ = warnings;
        Vec::new()
    }
}

#[cfg(windows)]
mod native {
    use std::collections::HashSet;
    use std::path::Path;

    use windows::Win32::Foundation::ERROR_MORE_DATA;
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize,
    };
    use windows::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, REG_EXPAND_SZ, REG_SZ,
        RegCloseKey, RegEnumValueW, RegOpenKeyExW,
    };
    use windows::Win32::System::Services::{
        CloseServiceHandle, ENUM_SERVICE_STATUS_PROCESSW, EnumServicesStatusExW, OpenSCManagerW,
        OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfigW, SC_ENUM_PROCESS_INFO, SC_HANDLE,
        SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_AUTO_START, SERVICE_BOOT_START,
        SERVICE_DEMAND_START, SERVICE_DISABLED, SERVICE_QUERY_CONFIG, SERVICE_RUNNING,
        SERVICE_STATE_ALL, SERVICE_STOPPED, SERVICE_SYSTEM_START, SERVICE_WIN32,
    };
    use windows::Win32::System::TaskScheduler::{
        IExecAction, ITaskFolder, ITaskService, TASK_ACTION_EXEC, TASK_ACTION_TYPE,
        TASK_ENUM_HIDDEN, TASK_STATE, TASK_TRIGGER_BOOT, TASK_TRIGGER_DAILY, TASK_TRIGGER_EVENT,
        TASK_TRIGGER_IDLE, TASK_TRIGGER_LOGON, TASK_TRIGGER_MONTHLY, TASK_TRIGGER_MONTHLYDOW,
        TASK_TRIGGER_SESSION_STATE_CHANGE, TASK_TRIGGER_TIME, TASK_TRIGGER_TYPE2,
        TASK_TRIGGER_WEEKLY, TaskScheduler,
    };
    use windows::Win32::System::Variant::VARIANT;
    use windows::core::{BSTR, Interface, PCWSTR, PWSTR};

    use crate::launch;
    use crate::model::Origin;

    struct ComGuard(bool);
    impl ComGuard {
        fn new() -> Self {
            let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
            Self(hr.is_ok())
        }
    }
    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.0 {
                unsafe { CoUninitialize() };
            }
        }
    }

    struct ScGuard(SC_HANDLE);
    impl Drop for ScGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                let _ = unsafe { CloseServiceHandle(self.0) };
            }
        }
    }

    pub fn read_all(warnings: &mut Vec<String>) -> Vec<Origin> {
        let mut out = Vec::new();
        read_scheduled_tasks(&mut out, warnings);
        read_startup_registry(&mut out, warnings);
        read_services(&mut out, warnings);
        out
    }

    fn task_state_label(state: TASK_STATE) -> &'static str {
        match state.0 {
            1 => "已禁用",
            2 => "排队中",
            3 => "就绪",
            4 => "运行中",
            _ => "未知",
        }
    }

    fn trigger_label(kind: TASK_TRIGGER_TYPE2) -> &'static str {
        match kind {
            TASK_TRIGGER_TIME => "定时",
            TASK_TRIGGER_DAILY | TASK_TRIGGER_WEEKLY | TASK_TRIGGER_MONTHLY
            | TASK_TRIGGER_MONTHLYDOW => "日历",
            TASK_TRIGGER_BOOT => "开机",
            TASK_TRIGGER_LOGON => "登录",
            TASK_TRIGGER_EVENT => "事件",
            TASK_TRIGGER_IDLE => "空闲",
            TASK_TRIGGER_SESSION_STATE_CHANGE => "会话切换",
            _ => "其他",
        }
    }

    /// Converts COM OLE Automation Date (`f64` days since 1899-12-30) to `YYYY-MM-DD HH:MM:SS`.
    fn format_ole_date(d: f64) -> String {
        // Year 2000 in OLE date is 36526.0.
        if !d.is_finite() || d < 36526.0 {
            return "—".to_owned();
        }
        let whole_days = d.floor() as i64;
        let frac = d - (whole_days as f64);
        let secs_in_day = (frac * 86400.0).round() as i64;
        let (extra_days, sod) = if secs_in_day >= 86400 {
            (1, secs_in_day - 86400)
        } else {
            (0, secs_in_day.max(0))
        };
        // Days from 1899-12-30 to 1970-01-01 is 25569.
        let unix_days = whole_days + extra_days - 25569;
        let unix_secs = unix_days * 86400 + sod;
        let Ok(dt) = time::OffsetDateTime::from_unix_timestamp(unix_secs) else {
            return "—".to_owned();
        };
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            dt.year(),
            u8::from(dt.month()),
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second()
        )
    }

    fn expand_env(input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        let mut chars = input.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '%' {
                let mut name = String::new();
                let mut closed = false;
                for c in chars.by_ref() {
                    if c == '%' {
                        closed = true;
                        break;
                    }
                    name.push(c);
                }
                if closed && !name.is_empty() {
                    if let Ok(val) = std::env::var(&name) {
                        out.push_str(&val);
                    } else {
                        out.push('%');
                        out.push_str(&name);
                        out.push('%');
                    }
                } else {
                    out.push('%');
                    out.push_str(&name);
                }
            } else {
                out.push(ch);
            }
        }
        out
    }

    fn read_scheduled_tasks(out: &mut Vec<Origin>, warnings: &mut Vec<String>) {
        let _com = ComGuard::new();
        let service: ITaskService =
            match unsafe { CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER) } {
                Ok(s) => s,
                Err(err) => {
                    warnings.push(format!("任务计划程序：{err}"));
                    return;
                }
            };
        let empty = VARIANT::default();
        if let Err(err) = unsafe { service.Connect(&empty, &empty, &empty, &empty) } {
            warnings.push(format!("任务计划程序：{err}"));
            return;
        }
        let root = match unsafe { service.GetFolder(&BSTR::from("\\")) } {
            Ok(f) => f,
            Err(err) => {
                warnings.push(format!("计划任务 \\：{err}"));
                return;
            }
        };

        let mut visited: HashSet<String> = HashSet::new();
        let mut stack: Vec<(ITaskFolder, usize)> = vec![(root, 0)];
        while let Some((folder, depth)) = stack.pop() {
            if visited.len() >= 512 {
                break;
            }
            let folder_path = unsafe { folder.Path() }
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| "\\".into());
            if !visited.insert(folder_path.to_ascii_lowercase()) {
                continue;
            }
            let secondary = folder_path
                .to_ascii_lowercase()
                .starts_with("\\microsoft\\windows");

            match unsafe { folder.GetTasks(TASK_ENUM_HIDDEN.0) } {
                Ok(tasks) => {
                    let count = unsafe { tasks.Count() }.unwrap_or(0);
                    for i in 1..=count {
                        let Ok(task) = (unsafe { tasks.get_Item(&VARIANT::from(i)) }) else {
                            continue;
                        };
                        let name = unsafe { task.Name() }
                            .map(|s| s.display().to_string())
                            .unwrap_or_default();
                        let path = unsafe { task.Path() }
                            .map(|s| s.display().to_string())
                            .unwrap_or_default();
                        let state = unsafe { task.State() }
                            .map(task_state_label)
                            .unwrap_or("未知");
                        let last_run = unsafe { task.LastRunTime() }
                            .map(format_ole_date)
                            .unwrap_or_else(|_| "—".into());
                        let next_run = unsafe { task.NextRunTime() }
                            .map(format_ole_date)
                            .unwrap_or_else(|_| "—".into());

                        let Ok(def) = (unsafe { task.Definition() }) else {
                            continue;
                        };

                        let mut triggers = Vec::new();
                        if let Ok(tcol) = unsafe { def.Triggers() } {
                            let mut tc = 0i32;
                            if unsafe { tcol.Count(&mut tc) }.is_ok() {
                                for ti in 1..=tc {
                                    if let Ok(tr) = unsafe { tcol.get_Item(ti) } {
                                        let mut kind = TASK_TRIGGER_TYPE2::default();
                                        let label = if unsafe { tr.Type(&mut kind) }.is_ok() {
                                            trigger_label(kind)
                                        } else {
                                            "其他"
                                        };
                                        let mut text = label.to_owned();
                                        if let Ok(rep) = unsafe { tr.Repetition() } {
                                            let mut interval = BSTR::default();
                                            if unsafe { rep.Interval(&mut interval) }.is_ok() {
                                                let iv = interval.display().to_string();
                                                if !iv.is_empty() {
                                                    text.push_str(" · 每 ");
                                                    text.push_str(&iv);
                                                }
                                            }
                                        }
                                        triggers.push(text);
                                    }
                                }
                            }
                        }

                        let times = format!(
                            "触发：{}\n上次运行：{}    下次计划：{}",
                            triggers.join("；"),
                            last_run,
                            next_run
                        );

                        if let Ok(acol) = unsafe { def.Actions() } {
                            let mut ac = 0i32;
                            if unsafe { acol.Count(&mut ac) }.is_ok() {
                                for ai in 1..=ac {
                                    let Ok(action) = (unsafe { acol.get_Item(ai) }) else {
                                        continue;
                                    };
                                    let mut atype = TASK_ACTION_TYPE::default();
                                    if unsafe { action.Type(&mut atype) }.is_err()
                                        || atype != TASK_ACTION_EXEC
                                    {
                                        continue;
                                    }
                                    let Ok(exec) = action.cast::<IExecAction>() else {
                                        continue;
                                    };
                                    let mut cmd_bstr = BSTR::default();
                                    let cmd_raw = if unsafe { exec.Path(&mut cmd_bstr) }.is_ok() {
                                        cmd_bstr.display().to_string()
                                    } else {
                                        String::new()
                                    };
                                    let mut args_bstr = BSTR::default();
                                    let args_raw =
                                        if unsafe { exec.Arguments(&mut args_bstr) }.is_ok() {
                                            args_bstr.display().to_string()
                                        } else {
                                            String::new()
                                        };
                                    let mut wd_bstr = BSTR::default();
                                    let wd_raw =
                                        if unsafe { exec.WorkingDirectory(&mut wd_bstr) }.is_ok() {
                                            wd_bstr.display().to_string()
                                        } else {
                                            String::new()
                                        };

                                let file = expand_env(cmd_raw.trim_matches('"'));
                                let split_args = launch::split(&format!("app {args_raw}"));
                                let scripts = launch::scripts(&split_args);
                                let desc = launch::describe(&file, &scripts);
                                let hint = if scripts.is_empty() {
                                    launch::leaf(&file).to_owned()
                                } else {
                                    scripts
                                        .iter()
                                        .map(|s| launch::leaf(s))
                                        .collect::<Vec<_>>()
                                        .join(" → ")
                                };
                                let mut detail = format!("任务：{path}\n操作：{desc}");
                                if !wd_raw.is_empty() {
                                    detail.push_str(&format!("\n工作目录：{wd_raw}"));
                                }
                                detail.push('\n');
                                detail.push_str(&times);

                                    out.push(Origin {
                                        kind: "计划任务".into(),
                                        name: name.clone(),
                                        system_id: Some(path.clone()),
                                        status: state.into(),
                                        key: (!file.is_empty())
                                            .then(|| launch::key(&file, &split_args[1..])),
                                        hint,
                                        service_pid: 0,
                                        secondary,
                                        detail,
                                    });
                                }
                            }
                        }
                    }
                }
                Err(err) => warnings.push(format!("计划任务 {folder_path}：{err}")),
            }

            if depth < 16 {
                match unsafe { folder.GetFolders(0) } {
                    Ok(subs) => {
                        let sc = unsafe { subs.Count() }.unwrap_or(0);
                        for i in (1..=sc).rev() {
                            if let Ok(sub) = unsafe { subs.get_Item(&VARIANT::from(i)) } {
                                stack.push((sub, depth + 1));
                            }
                        }
                    }
                    Err(err) => warnings.push(format!("计划目录 {folder_path}：{err}")),
                }
            }
        }
    }

    fn read_startup_registry(out: &mut Vec<Origin>, _warnings: &mut Vec<String>) {
        let keys: [(HKEY, &str, &str); 4] = [
            (
                HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            ),
            (
                HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce",
            ),
            (
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            ),
            (
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
                r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            ),
        ];

        for (root, subkey, location) in keys {
            let wide: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
            let mut hkey = HKEY::default();
            if unsafe { RegOpenKeyExW(root, PCWSTR(wide.as_ptr()), Some(0), KEY_READ, &mut hkey) }
                .is_err()
            {
                continue;
            }
            let mut index = 0u32;
            let mut name_buf = vec![0u16; 512];
            let mut data_buf = vec![0u8; 4096];
            loop {
                let mut name_len = name_buf.len() as u32;
                let mut data_len = data_buf.len() as u32;
                let mut val_type = 0u32;
                let res = unsafe {
                    RegEnumValueW(
                        hkey,
                        index,
                        Some(PWSTR(name_buf.as_mut_ptr())),
                        &mut name_len,
                        None,
                        Some(&mut val_type),
                        Some(data_buf.as_mut_ptr()),
                        Some(&mut data_len),
                    )
                };
                if res.is_err() {
                    break;
                }
                index += 1;
                if val_type != REG_SZ.0 && val_type != REG_EXPAND_SZ.0 {
                    continue;
                }
                let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                let words = (data_len as usize) / 2;
                let wide_val: Vec<u16> = data_buf[..words * 2]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                let z = wide_val.iter().position(|&c| c == 0).unwrap_or(wide_val.len());
                let cmd = String::from_utf16_lossy(&wide_val[..z]);
                let args = launch::split(&cmd);
                let file = args
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "未取得".to_owned());
                let scripts = launch::scripts(&args);
                let hint = launch::leaf(scripts.first().map(String::as_str).unwrap_or(&file))
                    .to_owned();
                let key = if args.is_empty() {
                    None
                } else {
                    Some(launch::key(&file, &args[1..]))
                };
                let detail = format!("位置：{location}\n启动：{}", launch::describe(&file, &scripts));
                out.push(Origin {
                    kind: "登录启动".into(),
                    name,
                    status: "已登记".into(),
                    key,
                    hint,
                    detail,
                    system_id: None,
                    service_pid: 0,
                    secondary: false,
                });
            }
            let _ = unsafe { RegCloseKey(hkey) };
        }
    }

    fn read_wide_ptr(ptr: PWSTR) -> String {
        if ptr.0.is_null() {
            return String::new();
        }
        unsafe { ptr.to_string().unwrap_or_default() }
    }

    fn start_type_label(raw: u32) -> &'static str {
        if raw == SERVICE_BOOT_START.0 {
            "Boot"
        } else if raw == SERVICE_SYSTEM_START.0 {
            "System"
        } else if raw == SERVICE_AUTO_START.0 {
            "Auto"
        } else if raw == SERVICE_DEMAND_START.0 {
            "Manual"
        } else if raw == SERVICE_DISABLED.0 {
            "Disabled"
        } else {
            "Other"
        }
    }

    fn split_service_command(cmd: &str) -> (String, Vec<String>) {
        let mut args = launch::split(cmd);
        let mut file = args
            .first()
            .cloned()
            .unwrap_or_else(|| "未取得".to_owned());
        if !cmd.starts_with('"') {
            let lower = cmd.to_ascii_lowercase();
            if let Some(pos) = lower.find(".exe") {
                let end = pos + 4;
                if end == cmd.len() || cmd.as_bytes()[end].is_ascii_whitespace() {
                    file = cmd[..end].to_owned();
                    let rest = cmd[end..].trim_start();
                    args = launch::split(&format!("\"{file}\" {rest}"));
                }
            }
        }
        (file, args)
    }

    fn read_services(out: &mut Vec<Origin>, warnings: &mut Vec<String>) {
        let scm = match unsafe {
            OpenSCManagerW(
                PCWSTR::null(),
                PCWSTR::null(),
                SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE,
            )
        } {
            Ok(h) => ScGuard(h),
            Err(err) => {
                warnings.push(format!("Windows 服务：{err}"));
                return;
            }
        };

        let mut needed = 0u32;
        let mut count = 0u32;
        let mut resume = 0u32;
        let _ = unsafe {
            EnumServicesStatusExW(
                scm.0,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                None,
                &mut needed,
                &mut count,
                Some(&mut resume),
                PCWSTR::null(),
            )
        };
        if needed == 0 {
            return;
        }
        let mut buf = vec![0u8; needed as usize + 4096];
        resume = 0;
        let res = unsafe {
            EnumServicesStatusExW(
                scm.0,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                Some(&mut buf),
                &mut needed,
                &mut count,
                Some(&mut resume),
                PCWSTR::null(),
            )
        };
        if let Err(err) = res
            && err.code() != ERROR_MORE_DATA.to_hresult()
        {
            warnings.push(format!("Windows 服务：{err}"));
            return;
        }

        let win_dir = std::env::var("SystemRoot")
            .unwrap_or_else(|_| r"C:\Windows".to_owned())
            .to_ascii_lowercase()
            + "\\";

        let entries = unsafe {
            std::slice::from_raw_parts(
                buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW,
                count as usize,
            )
        };
        let mut cfg_buf = vec![0u8; 8192];

        for item in entries {
            let svc_name = read_wide_ptr(item.lpServiceName);
            let display_name = read_wide_ptr(item.lpDisplayName);
            let state = match item.ServiceStatusProcess.dwCurrentState {
                s if s == SERVICE_RUNNING => "运行中".to_owned(),
                s if s == SERVICE_STOPPED => "已停止".to_owned(),
                other => format!("状态({})", other.0),
            };
            let pid = item.ServiceStatusProcess.dwProcessId;

            let mut start_mode = "—";
            let mut bin_path = String::new();
            let wide_name: Vec<u16> = svc_name.encode_utf16().chain(std::iter::once(0)).collect();
            if let Ok(sh) =
                unsafe { OpenServiceW(scm.0, PCWSTR(wide_name.as_ptr()), SERVICE_QUERY_CONFIG) }
            {
                let sh = ScGuard(sh);
                let mut req = 0u32;
                let ok = unsafe {
                    QueryServiceConfigW(
                        sh.0,
                        Some(cfg_buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW),
                        cfg_buf.len() as u32,
                        &mut req,
                    )
                };
                if ok.is_ok() {
                    let cfg = unsafe { &*(cfg_buf.as_ptr() as *const QUERY_SERVICE_CONFIGW) };
                    start_mode = start_type_label(cfg.dwStartType.0);
                    bin_path = read_wide_ptr(cfg.lpBinaryPathName);
                }
            }

            let (file, args) = split_service_command(&bin_path);
            let scripts = launch::scripts(&args);
            let hint = launch::leaf(scripts.first().map(String::as_str).unwrap_or(&file)).to_owned();
            let file_lower = file.replace('/', "\\").to_ascii_lowercase();
            let secondary = file_lower.starts_with(&win_dir)
                || Path::new(&file)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n.eq_ignore_ascii_case("svchost.exe"));

            out.push(Origin {
                kind: "服务".into(),
                name: if display_name.is_empty() {
                    svc_name.clone()
                } else {
                    display_name
                },
                system_id: Some(svc_name.clone()),
                status: state,
                key: None,
                hint,
                service_pid: pid,
                secondary,
                detail: format!(
                    "服务名：{svc_name}\n启动方式：{start_mode}\n程序：{}",
                    launch::describe(&file, &scripts)
                ),
            });
        }
    }
}

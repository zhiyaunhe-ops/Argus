//! Two-step managed shutdown matching Port Tray's `Shutdown.Run` guarantees:
//! verifies unique process ownership + birth-time pin + no active child processes,
//! or unique running scheduled task instance GUID.

use crate::model::StopPlan;

/// Prepares a stop plan when `expected` is `None`, or executes it when `expected`
/// matches the verified current target.
pub fn run(id: &str, expected: Option<&str>) -> Result<StopPlan, String> {
    #[cfg(windows)]
    {
        native::run(id, expected)
    }
    #[cfg(not(windows))]
    {
        let _ = (id, expected);
        Err("仅支持 Windows 平台。".to_owned())
    }
}

#[cfg(windows)]
mod native {
    use std::time::{Duration, Instant};

    use windows::Win32::Foundation::WAIT_OBJECT_0;
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize,
    };
    use windows::Win32::System::TaskScheduler::{
        IRunningTask, ITaskService, TASK_ENUM_HIDDEN, TaskScheduler,
    };
    use windows::Win32::System::Threading::{
        GetCurrentProcessId, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
        PROCESS_TERMINATE, TerminateProcess, WaitForSingleObject,
    };
    use windows::Win32::System::Variant::VARIANT;

    use crate::launch;
    use crate::model::StopPlan;
    use crate::processes::{self, OwnedHandle};
    use crate::registrations;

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

    fn check_expected(expected: Option<&str>, actual: &str) -> Result<(), String> {
        if let Some(exp) = expected
            && exp != actual
        {
            return Err("目标已变化，请重新预览。".to_owned());
        }
        Ok(())
    }

    pub fn run(id: &str, expected: Option<&str>) -> Result<StopPlan, String> {
        let mut problems = Vec::new();
        let all = registrations::read_all(&mut problems);
        let Some(r) = all.iter().find(|x| x.id == id) else {
            return Err("找不到登记。".to_owned());
        };

        let stop_mode = r.stop_mode.as_deref().unwrap_or("none");
        if stop_mode == "task"
            && let Some(task_path) = r.task_path.as_deref().filter(|s| {
                s.starts_with('\\') && !s.to_ascii_lowercase().starts_with("\\microsoft\\")
            })
        {
            let _com = ComGuard::new();
            let svc: ITaskService =
                unsafe { CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER) }
                    .map_err(|e| format!("无法连接任务计划程序：{e}"))?;
            let empty = VARIANT::default();
            unsafe { svc.Connect(&empty, &empty, &empty, &empty) }
                .map_err(|e| format!("无法连接任务计划程序：{e}"))?;

            let running = unsafe { svc.GetRunningTasks(TASK_ENUM_HIDDEN.0) }
                .map_err(|e| format!("无法读取运行中的计划任务：{e}"))?;
            let count = unsafe { running.Count() }.unwrap_or(0);
            let mut instances: Vec<IRunningTask> = Vec::new();
            for i in 1..=count {
                if let Ok(t) = unsafe { running.get_Item(&VARIANT::from(i)) }
                    && let Ok(p) = unsafe { t.Path() }
                    && launch::same_path(&p.display().to_string(), task_path)
                {
                    instances.push(t);
                }
            }
            if instances.len() != 1 {
                return Err(format!(
                    "需要唯一一个正在执行的计划任务实例；实际：{}",
                    instances.len()
                ));
            }
            let task = &instances[0];
            let guid = unsafe { task.InstanceGuid() }
                .map(|g| g.display().to_string())
                .map_err(|e| format!("无法读取任务实例标识：{e}"))?;
            let key = format!("task:{guid}");
            check_expected(expected, &key)?;

            if expected.is_some() {
                unsafe { task.Stop() }.map_err(|e| format!("停止计划任务失败：{e}"))?;
                let started = Instant::now();
                loop {
                    let mut still_found = false;
                    if let Ok(now_running) = unsafe { svc.GetRunningTasks(TASK_ENUM_HIDDEN.0) } {
                        let rc = unsafe { now_running.Count() }.unwrap_or(0);
                        for i in 1..=rc {
                            if let Ok(item) = unsafe { now_running.get_Item(&VARIANT::from(i)) }
                                && let Ok(ig) = unsafe { item.InstanceGuid() }
                                && ig.display().to_string().eq_ignore_ascii_case(&guid)
                            {
                                still_found = true;
                                break;
                            }
                        }
                    }
                    if !still_found {
                        break;
                    }
                    if started.elapsed() >= Duration::from_secs(3) {
                        return Err("已请求停止，任务计划程序尚未确认退出。".to_owned());
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }

            return Ok(StopPlan {
                id: id.to_owned(),
                target: key,
                description: format!(
                    "结束 {task_path} 的本次执行。保留后续调度；独立派生的进程不在操作范围内。"
                ),
            });
        }

        if stop_mode != "process"
            || r.task_path.as_deref().is_some_and(|s| !s.is_empty())
            || r.service_name.as_deref().is_some_and(|s| !s.is_empty())
        {
            return Err("这项登记只供查看，未启用受管停止。".to_owned());
        }
        if all
            .iter()
            .filter(|o| launch::same_path(&o.entry, &r.entry))
            .count()
            != 1
        {
            return Err("入口由多项登记共用，不能唯一归属。".to_owned());
        }

        let mut dummy = Vec::new();
        let procs = processes::read_all(&mut dummy);
        let mut ids = Vec::new();
        for p in &procs {
            let cmd = p
                .args
                .iter()
                .map(|a| {
                    if a.contains(' ') || a.is_empty() {
                        format!("\"{}\"", a.replace('"', "\\\""))
                    } else {
                        a.clone()
                    }
                })
                .collect::<Vec<_>>()
                .join(" ");
            if launch::owns_script(&p.name, &cmd, &r.entry) {
                ids.push(p.id);
            }
        }
        if ids.len() != 1 {
            return Err(format!(
                "需要唯一一个以登记脚本为入口的进程；实际：{}",
                ids.len()
            ));
        }
        let pid = ids[0];
        if pid == unsafe { GetCurrentProcessId() } {
            return Err("不能在这里结束当前程序自身。".to_owned());
        }

        let access = PROCESS_QUERY_LIMITED_INFORMATION
            | PROCESS_SYNCHRONIZE
            | if expected.is_some() {
                PROCESS_TERMINATE
            } else {
                Default::default()
            };
        let handle = unsafe { OpenProcess(access, false, pid) }
            .map(OwnedHandle)
            .map_err(|e| format!("无法打开目标进程（PID {pid}）：{e}"))?;

        let born = processes::query_creation_time(handle.0)
            .ok_or_else(|| "无法读取进程创建时间。".to_owned())?;
        let key = format!("process:{pid}:{born}");
        check_expected(expected, &key)?;

        // Re-verify process entry after handle pin.
        let live_cmd = processes::query_command_line(handle.0).unwrap_or_default();
        let live_img = processes::query_image_path(handle.0).unwrap_or_default();
        if !launch::owns_script(launch::leaf(&live_img), &live_cmd, &r.entry) {
            return Err("进程入口已经变化。".to_owned());
        }

        // Refuse if active non-conhost child processes exist.
        let conhost = format!(
            "{}\\System32\\conhost.exe",
            std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned())
        );
        let fresh_procs = processes::read_all(&mut dummy);
        let has_children = fresh_procs.iter().any(|c| {
            c.parent == pid
                && !launch::same_path(&c.file, &conhost)
                && c.born >= born.saturating_sub(10_000)
        });
        if has_children {
            return Err("进程有活动子进程，请通过它自己的管理入口停止。".to_owned());
        }

        if expected.is_some() {
            unsafe { TerminateProcess(handle.0, 1) }
                .map_err(|e| format!("终止进程失败：{e}"))?;
            let wait = unsafe { WaitForSingleObject(handle.0, 3000) };
            if wait != WAIT_OBJECT_0 {
                return Err("已发出终止请求，尚未确认退出。".to_owned());
            }
        }

        Ok(StopPlan {
            id: id.to_owned(),
            target: key,
            description: format!(
                "终止 {}（PID {pid}）\n{}\n进程不能清理未保存的数据。",
                r.name, r.entry
            ),
        })
    }
}

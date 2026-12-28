//! Native Windows process enumeration via `NtQuerySystemInformation(SystemProcessInformation)`
//! with executable path and command line (`NtQueryInformationProcess(ProcessCommandLineInformation)`).

use crate::model::Proc;

pub fn read_all(warnings: &mut Vec<String>) -> Vec<Proc> {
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
pub(crate) use native::{OwnedHandle, query_command_line, query_creation_time, query_image_path};

#[cfg(windows)]
mod native {
    use windows::Wdk::System::SystemInformation::{
        NtQuerySystemInformation, SystemProcessInformation,
    };
    use windows::Wdk::System::Threading::{
        NtQueryInformationProcess, ProcessCommandLineInformation,
    };
    use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, UNICODE_STRING};
    use windows::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };
    use windows::core::PWSTR;

    use crate::launch;
    use crate::model::Proc;

    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;
    const STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023_u32 as i32;
    const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005_u32 as i32;

    #[repr(C)]
    struct NtSystemProcessInfo {
        next_entry_offset: u32,
        number_of_threads: u32,
        working_set_private_size: i64,
        hard_fault_count: u32,
        number_of_threads_high_watermark: u32,
        cycle_time: u64,
        create_time: i64,
        user_time: i64,
        kernel_time: i64,
        image_name: UNICODE_STRING,
        base_priority: i32,
        unique_process_id: HANDLE,
        inherited_from_unique_process_id: HANDLE,
    }

    pub(crate) struct OwnedHandle(pub HANDLE);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                let _ = unsafe { CloseHandle(self.0) };
            }
        }
    }

    fn filetime_to_u64(ft: FILETIME) -> u64 {
        ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
    }

    pub(crate) fn query_creation_time(handle: HANDLE) -> Option<u64> {
        let mut created = FILETIME::default();
        let mut exited = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        unsafe { GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user) }
            .ok()?;
        Some(filetime_to_u64(created))
    }

    pub(crate) fn query_image_path(handle: HANDLE) -> Option<String> {
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        if unsafe {
            QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len)
        }
        .is_ok()
        {
            return Some(String::from_utf16_lossy(&buf[..len as usize]));
        }
        buf.resize(32768, 0);
        len = buf.len() as u32;
        unsafe {
            QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len)
        }
        .ok()?;
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    }

    pub(crate) fn query_command_line(handle: HANDLE) -> Option<String> {
        let mut buf: Vec<u64> = vec![0u64; 128];
        for _ in 0..3 {
            let mut needed = 0u32;
            let status = unsafe {
                NtQueryInformationProcess(
                    handle,
                    ProcessCommandLineInformation,
                    buf.as_mut_ptr() as *mut core::ffi::c_void,
                    (buf.len() * 8) as u32,
                    &mut needed,
                )
            };
            match status.0 {
                STATUS_INFO_LENGTH_MISMATCH | STATUS_BUFFER_TOO_SMALL | STATUS_BUFFER_OVERFLOW => {
                    if needed > 128 * 1024 {
                        return None;
                    }
                    let words = ((needed as usize) + 32).div_ceil(8);
                    buf.resize(words, 0);
                }
                s if s < 0 => return None,
                _ => {
                    let us = unsafe { &*(buf.as_ptr() as *const UNICODE_STRING) };
                    if us.Length == 0 || us.Buffer.0.is_null() {
                        return Some(String::new());
                    }
                    let slice = unsafe {
                        std::slice::from_raw_parts(us.Buffer.0, (us.Length / 2) as usize)
                    };
                    return Some(String::from_utf16_lossy(slice));
                }
            }
        }
        None
    }

    pub fn read_all(warnings: &mut Vec<String>) -> Vec<Proc> {
        let mut buf: Vec<u64> = vec![0u64; 64 * 1024]; // 512 KiB initial
        let mut ok = false;
        for _ in 0..5 {
            let mut needed = 0u32;
            let status = unsafe {
                NtQuerySystemInformation(
                    SystemProcessInformation,
                    buf.as_mut_ptr() as *mut core::ffi::c_void,
                    (buf.len() * 8) as u32,
                    &mut needed,
                )
            };
            match status.0 {
                STATUS_INFO_LENGTH_MISMATCH | STATUS_BUFFER_TOO_SMALL => {
                    let next_bytes = (needed as usize)
                        .saturating_add((needed as usize) / 4)
                        .max(buf.len() * 16)
                        .min(64 * 1024 * 1024);
                    buf.resize(next_bytes.div_ceil(8), 0);
                }
                s if s < 0 => {
                    warnings.push(format!("进程：NTSTATUS 0x{:08X}", s as u32));
                    return Vec::new();
                }
                _ => {
                    ok = true;
                    break;
                }
            }
        }
        if !ok {
            warnings.push("进程：缓冲区重试超限".to_owned());
            return Vec::new();
        }

        let raw = buf.as_ptr() as *const u8;
        let max_len = buf.len() * 8;
        let mut offset = 0usize;
        let mut out = Vec::with_capacity(512);

        while offset + std::mem::size_of::<NtSystemProcessInfo>() <= max_len {
            let entry = unsafe { &*(raw.add(offset) as *const NtSystemProcessInfo) };
            let pid = entry.unique_process_id.0 as usize as u32;
            let ppid = entry.inherited_from_unique_process_id.0 as usize as u32;
            let name = if entry.image_name.Length > 0 && !entry.image_name.Buffer.0.is_null() {
                let slice = unsafe {
                    std::slice::from_raw_parts(
                        entry.image_name.Buffer.0,
                        (entry.image_name.Length / 2) as usize,
                    )
                };
                String::from_utf16_lossy(slice)
            } else if pid == 0 {
                "System Idle Process".to_owned()
            } else {
                String::new()
            };
            let mut born = entry.create_time.max(0) as u64;
            let mut file = String::new();
            let mut cmdline = String::new();

            if pid > 0
                && let Ok(h) = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
            {
                let h = OwnedHandle(h);
                if let Some(p) = query_image_path(h.0) {
                    file = p;
                }
                if born == 0
                    && let Some(b) = query_creation_time(h.0)
                {
                    born = b;
                }
                if let Some(c) = query_command_line(h.0) {
                    cmdline = c;
                }
            }
            let args = launch::split(&cmdline);
            let scripts = launch::scripts(&args);
            let identity = if args.is_empty() {
                None
            } else {
                Some(launch::key(&name, &args[1..]))
            };
            let dev = launch::is_runtime(&name) || !scripts.is_empty();
            let bili = scripts.iter().any(|s| launch::is_bili_path(s));
            out.push(Proc {
                id: pid,
                parent: ppid,
                name,
                file,
                born,
                args,
                scripts,
                identity,
                dev,
                bili,
            });

            if entry.next_entry_offset == 0 {
                break;
            }
            let next = offset.saturating_add(entry.next_entry_offset as usize);
            if next <= offset || next >= max_len {
                break;
            }
            offset = next;
        }
        out
    }
}

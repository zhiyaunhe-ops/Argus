//! Native TCP/UDP IPv4/IPv6 socket enumeration via `iphlpapi.dll`.

use crate::model::SocketRow;

pub fn read_all(warnings: &mut Vec<String>) -> Vec<SocketRow> {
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
    use std::net::{Ipv4Addr, Ipv6Addr};

    use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    use crate::model::SocketRow;

    const STATES: [&str; 13] = [
        "未知",
        "已关闭",
        "监听",
        "SYN-SENT",
        "SYN-RECEIVED",
        "已连接",
        "FIN-WAIT-1",
        "FIN-WAIT-2",
        "CLOSE-WAIT",
        "CLOSING",
        "LAST-ACK",
        "TIME-WAIT",
        "DELETE-TCB",
    ];

    fn port(raw: u32) -> u16 {
        u16::from_be(raw as u16)
    }

    fn tcp_state(state: u32) -> String {
        STATES
            .get(state as usize)
            .map(|s| (*s).to_owned())
            .unwrap_or_else(|| state.to_string())
    }

    fn read_table<T>(
        label: &str,
        warnings: &mut Vec<String>,
        fill: impl Fn(Option<*mut core::ffi::c_void>, &mut u32) -> u32,
        mut push_row: impl FnMut(&T),
    ) {
        let mut size = 0u32;
        let mut buf: Vec<u64> = Vec::new();
        for _ in 0..6 {
            let ptr = if buf.is_empty() {
                None
            } else {
                Some(buf.as_mut_ptr() as *mut core::ffi::c_void)
            };
            let err = fill(ptr, &mut size);
            if err == ERROR_INSUFFICIENT_BUFFER.0 {
                let words = ((size as usize) + 64).div_ceil(8);
                buf.resize(words, 0);
                size = (buf.len() * 8) as u32;
                continue;
            }
            if err != NO_ERROR.0 {
                warnings.push(format!("{label}：错误码 {err}"));
                return;
            }
            if buf.is_empty() {
                return;
            }
            let raw = buf.as_ptr() as *const u8;
            let byte_len = buf.len() * 8;
            let count = unsafe { *(raw as *const u32) } as usize;
            let offset = std::mem::align_of::<T>().max(4);
            let max = byte_len.saturating_sub(offset) / std::mem::size_of::<T>();
            let slice = unsafe {
                std::slice::from_raw_parts(raw.add(offset) as *const T, count.min(max))
            };
            for row in slice {
                push_row(row);
            }
            return;
        }
        warnings.push(format!("{label}：缓冲区重试超限"));
    }

    pub fn read_all(warnings: &mut Vec<String>) -> Vec<SocketRow> {
        let mut out = Vec::new();

        read_table::<MIB_TCPROW_OWNER_PID>(
            "TCP IPv4",
            warnings,
            |p, s| unsafe {
                GetExtendedTcpTable(p, s, false, AF_INET.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0)
            },
            |r| {
                let state = tcp_state(r.dwState);
                let conn = state != "监听";
                out.push(SocketRow {
                    protocol: "TCP".into(),
                    local: Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes()).to_string(),
                    remote: conn
                        .then(|| Ipv4Addr::from(r.dwRemoteAddr.to_ne_bytes()).to_string()),
                    state,
                    port: port(r.dwLocalPort),
                    remote_port: if conn { port(r.dwRemotePort) } else { 0 },
                    pid: r.dwOwningPid,
                });
            },
        );

        read_table::<MIB_TCP6ROW_OWNER_PID>(
            "TCP IPv6",
            warnings,
            |p, s| unsafe {
                GetExtendedTcpTable(p, s, false, AF_INET6.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0)
            },
            |r| {
                let state = tcp_state(r.dwState);
                let conn = state != "监听";
                out.push(SocketRow {
                    protocol: "TCP".into(),
                    local: Ipv6Addr::from(r.ucLocalAddr).to_string(),
                    remote: conn.then(|| Ipv6Addr::from(r.ucRemoteAddr).to_string()),
                    state,
                    port: port(r.dwLocalPort),
                    remote_port: if conn { port(r.dwRemotePort) } else { 0 },
                    pid: r.dwOwningPid,
                });
            },
        );

        read_table::<MIB_UDPROW_OWNER_PID>(
            "UDP IPv4",
            warnings,
            |p, s| unsafe {
                GetExtendedUdpTable(p, s, false, AF_INET.0 as u32, UDP_TABLE_OWNER_PID, 0)
            },
            |r| {
                out.push(SocketRow {
                    protocol: "UDP".into(),
                    local: Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes()).to_string(),
                    remote: None,
                    state: "已绑定".into(),
                    port: port(r.dwLocalPort),
                    remote_port: 0,
                    pid: r.dwOwningPid,
                });
            },
        );

        read_table::<MIB_UDP6ROW_OWNER_PID>(
            "UDP IPv6",
            warnings,
            |p, s| unsafe {
                GetExtendedUdpTable(p, s, false, AF_INET6.0 as u32, UDP_TABLE_OWNER_PID, 0)
            },
            |r| {
                out.push(SocketRow {
                    protocol: "UDP".into(),
                    local: Ipv6Addr::from(r.ucLocalAddr).to_string(),
                    remote: None,
                    state: "已绑定".into(),
                    port: port(r.dwLocalPort),
                    remote_port: 0,
                    pid: r.dwOwningPid,
                });
            },
        );

        out
    }
}

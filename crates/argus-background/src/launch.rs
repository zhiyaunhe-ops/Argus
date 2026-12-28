//! Command-line parsing, script extraction, runtime recognition, and
//! path normalization matching Port Tray's `Launch` semantics.

use std::path::Path;

const SCRIPT_EXTENSIONS: &[&str] = &[
    "py", "pyw", "ps1", "js", "mjs", "cjs", "ts", "vbs", "bat", "cmd", "sh", "rb", "jar", "pl",
    "fsx",
];

const INLINE_FLAGS: &[&str] = &[
    "-c",
    "-command",
    "-encodedcommand",
    "-enc",
    "-e",
    "--eval",
    "-encodedarguments",
    "/c",
    "/k",
];

const PYTHON_FLAGS: &[&str] = &["-u", "-B", "-I", "-E", "-s", "-S", "-O", "-OO", "-Xutf8"];

const PWSH_FLAGS: &[&str] = &["-noprofile", "-nologo", "-noninteractive"];

/// Returns the filename/leaf segment of a Windows or POSIX path.
pub fn leaf(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// Case-insensitive Windows path comparison normalizing `/` to `\`.
pub fn same_path(a: &str, b: &str) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    let na = a.replace('/', "\\");
    let nb = b.replace('/', "\\");
    na.eq_ignore_ascii_case(&nb)
}

pub fn same_path_opt(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (Some(x), Some(y)) => same_path(x, y),
        _ => false,
    }
}

/// Splits a Windows command line using `CommandLineToArgvW` on Windows,
/// or a faithful Windows-quoting parser on non-Windows/tests.
pub fn split(line: &str) -> Vec<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    #[cfg(windows)]
    {
        split_win32(trimmed)
    }
    #[cfg(not(windows))]
    {
        split_portable(trimmed)
    }
}

#[cfg(windows)]
fn split_win32(line: &str) -> Vec<String> {
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::UI::Shell::CommandLineToArgvW;
    use windows::core::PCWSTR;

    let wide: Vec<u16> = line.encode_utf16().chain(std::iter::once(0)).collect();
    let mut count = 0i32;
    let ptr = unsafe { CommandLineToArgvW(PCWSTR(wide.as_ptr()), &mut count) };
    if ptr.is_null() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(count.max(0) as usize);
    unsafe {
        let slice = std::slice::from_raw_parts(ptr, count.max(0) as usize);
        for item in slice {
            out.push(item.to_string().unwrap_or_default());
        }
        let _ = LocalFree(Some(HLOCAL(ptr as *mut core::ffi::c_void)));
    }
    out
}

#[cfg(any(not(windows), test))]
pub(crate) fn split_portable(line: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
            continue;
        }
        let mut arg = String::new();
        let mut in_quotes = false;
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                let mut slashes = 1usize;
                while chars.peek() == Some(&'\\') {
                    chars.next();
                    slashes += 1;
                }
                if chars.peek() == Some(&'"') {
                    for _ in 0..(slashes / 2) {
                        arg.push('\\');
                    }
                    if slashes % 2 == 1 {
                        chars.next();
                        arg.push('"');
                    }
                } else {
                    for _ in 0..slashes {
                        arg.push('\\');
                    }
                }
            } else if ch == '"' {
                if in_quotes && chars.peek() == Some(&'"') {
                    chars.next();
                    arg.push('"');
                } else {
                    in_quotes = !in_quotes;
                }
            } else if ch.is_whitespace() && !in_quotes {
                break;
            } else {
                arg.push(ch);
            }
        }
        args.push(arg);
    }
    args
}

/// Strips optional `.exe` suffix and returns lowercase base name.
fn runtime_stem(name: &str) -> String {
    let base = leaf(name).to_ascii_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_owned()
}

fn is_python_name(name: &str) -> bool {
    let stem = runtime_stem(name);
    if stem == "python" || stem == "pythonw" {
        return true;
    }
    if let Some(rest) = stem.strip_prefix("python") {
        return !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit() || c == '.');
    }
    false
}

/// Returns true if the executable name is a known scripting/developer runtime.
pub fn is_runtime(name: &str) -> bool {
    let stem = runtime_stem(name);
    if is_python_name(name) {
        return true;
    }
    matches!(
        stem.as_str(),
        "py" | "uv"
            | "uvx"
            | "node"
            | "deno"
            | "bun"
            | "pwsh"
            | "powershell"
            | "wscript"
            | "cscript"
            | "cmd"
            | "ssh"
            | "ssh-agent"
            | "autossh"
            | "java"
            | "javaw"
            | "ruby"
            | "perl"
            | "dotnet"
            | "bash"
            | "wsl"
            | "php"
    )
}

fn is_script_arg(s: &str) -> bool {
    if s.starts_with('-') || s.contains("://") {
        return false;
    }
    if s.chars()
        .any(|c| matches!(c, '|' | ';' | '&' | '\r' | '\n' | '"' | '<' | '>' | '?' | '='))
    {
        return false;
    }
    let Some(ext) = Path::new(s).extension().and_then(|e| e.to_str()) else {
        return false;
    };
    SCRIPT_EXTENSIONS
        .iter()
        .any(|known| ext.eq_ignore_ascii_case(known))
}

fn is_drive_exe(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() > 6
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
        && s.to_ascii_lowercase().ends_with(".exe")
}

fn is_module_name(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// Extracts script paths or `-m module` entries from argv, stopping before
/// inline shell/eval flags so inline code is never displayed.
pub fn scripts(args: &[String]) -> Vec<String> {
    let mut list: Vec<String> = Vec::new();
    let Some(arg0) = args.first() else {
        return list;
    };
    let arg0_python = is_python_name(arg0);

    let mut push_unique = |val: String| {
        if !list.iter().any(|x| x.eq_ignore_ascii_case(&val)) {
            list.push(val);
        }
    };

    for i in 1..args.len() {
        let s = &args[i];
        if i == 1 && arg0_python && is_drive_exe(s) {
            push_unique(s.clone());
        }
        if INLINE_FLAGS.iter().any(|f| s.eq_ignore_ascii_case(f)) {
            if (s.eq_ignore_ascii_case("/c") || s.eq_ignore_ascii_case("/k"))
                && i + 1 < args.len()
                && is_script_arg(&args[i + 1])
            {
                push_unique(args[i + 1].clone());
            }
            break;
        }
        if s == "-m" && i + 1 < args.len() && is_module_name(&args[i + 1]) {
            push_unique(format!("-m {}", args[i + 1]));
            break;
        }
        if is_script_arg(s) {
            push_unique(s.clone());
        }
    }
    list
}

/// Verifies that a process with `proc_name` and `command_line` directly runs `entry`
/// as its primary script (used by `PanelLauncher` and `Shutdown`).
pub fn owns_script(proc_name: &str, command_line: &str, entry: &str) -> bool {
    let args = split(command_line);
    if args.len() < 2 {
        return false;
    }
    let host = runtime_stem(proc_name);
    let ext = Path::new(entry)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{}", e.to_ascii_lowercase()))
        .unwrap_or_default();

    if (host == "python" || host == "pythonw") && (ext == ".py" || ext == ".pyw") {
        let mut i = 1usize;
        while i < args.len() && PYTHON_FLAGS.contains(&args[i].as_str()) {
            i += 1;
        }
        return i < args.len() && same_path(&args[i], entry);
    }
    if host == "node" && matches!(ext.as_str(), ".js" | ".mjs" | ".cjs") {
        return same_path(&args[1], entry);
    }
    if host == "pwsh" && ext == ".ps1" {
        let mut i = 1usize;
        while i < args.len()
            && PWSH_FLAGS
                .iter()
                .any(|f| args[i].eq_ignore_ascii_case(f))
        {
            i += 1;
        }
        return i + 1 < args.len()
            && args[i].eq_ignore_ascii_case("-File")
            && same_path(&args[i + 1], entry);
    }
    false
}

/// Identity key matching a startup origin's command line against a live process.
pub fn key(file: &str, args: &[String]) -> String {
    let mut out = leaf(file).to_ascii_lowercase();
    out.push('\0');
    for (idx, arg) in args.iter().enumerate() {
        if idx > 0 {
            out.push('\0');
        }
        out.push_str(arg);
    }
    out
}

/// Returns true if a script path belongs to Billion Context.
pub fn is_bili_path(s: &str) -> bool {
    let norm = s.replace('/', "\\").to_ascii_lowercase();
    norm.starts_with("billion-context\\") || norm.contains("\\billion-context\\")
}

/// Formats `executable  →  script1  →  script2`.
pub fn describe(file: &str, script_list: &[String]) -> String {
    let mut parts: Vec<&str> = Vec::new();
    if !file.trim().is_empty() {
        parts.push(file);
    }
    for s in script_list {
        if !s.trim().is_empty() {
            parts.push(s.as_str());
        }
    }
    parts.join("  →  ")
}

/// Checks whether a path is a local Windows drive absolute path (`C:\...` or `D:/...`).
pub fn is_drive_abs_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_inline_code_and_extracts_scripts() {
        let args = split_portable(r#"python.exe -u "D:\Work\sync.py" --verbose"#);
        assert_eq!(scripts(&args), vec![r"D:\Work\sync.py"]);

        let inline = split_portable(r#"pwsh.exe -NoProfile -Command "secret.ps1; echo hi""#);
        assert!(scripts(&inline).is_empty());

        let module = split_portable(r#"python.exe -m http.server 8000"#);
        assert_eq!(scripts(&module), vec!["-m http.server"]);
    }

    #[test]
    fn owns_script_matches_python_node_and_pwsh() {
        assert!(owns_script(
            "python.exe",
            r#"python.exe -u -Xutf8 "D:\Work\panel.py""#,
            r"d:/work/panel.py"
        ));
        assert!(owns_script(
            "node.exe",
            r#"node "D:\App\server.mjs""#,
            r"D:\App\server.mjs"
        ));
        assert!(owns_script(
            "pwsh.exe",
            r#"pwsh.exe -NoProfile -NonInteractive -File "D:\Quiz\dashboard.ps1""#,
            r"D:\Quiz\dashboard.ps1"
        ));
        assert!(!owns_script(
            "pwsh.exe",
            r#"pwsh.exe -Command "& 'D:\Quiz\dashboard.ps1'""#,
            r"D:\Quiz\dashboard.ps1"
        ));
    }

    #[test]
    fn detects_bili_paths_and_runtimes() {
        assert!(is_bili_path(r"D:\Yoncode\repos\billion-context\contrib\yoncode\bili_dashboard.py"));
        assert!(!is_bili_path(r"D:\Yoncode\other\script.py"));
        assert!(is_runtime("python3.11.exe"));
        assert!(is_runtime("pwsh.exe"));
        assert!(!is_runtime("argus.exe"));
    }
}

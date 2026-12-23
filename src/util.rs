

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::crypto;

pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

static DATA_DIR_OVERRIDE: OnceLock<PathBuf> = OnceLock::new();



pub fn set_data_dir_override(path: PathBuf) {
    let _ = DATA_DIR_OVERRIDE.set(path);
}

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}


pub fn os_user() -> String {
    std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_default()
}





pub fn data_dir() -> PathBuf {
    if let Some(dir) = DATA_DIR_OVERRIDE.get() {
        return dir.clone();
    }
    if let Some(home) = std::env::var_os("APEX_HOME") {
        if !home.is_empty() {
            return PathBuf::from(home);
        }
    }
    
    
    if let Ok(exe) = std::env::current_exe() {
        let stem = exe.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        if stem.eq_ignore_ascii_case("APexPortable") {
            if let Some(dir) = exe.parent() {
                let portable = dir.join("APexData");
                if portable.is_dir() || fs::create_dir_all(&portable).is_ok() {
                    return portable;
                }
            }
        }
    }
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        if !local.is_empty() {
            return PathBuf::from(local).join("APex");
        }
    }
    #[cfg(unix)]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
            if !xdg.is_empty() {
                return PathBuf::from(xdg).join("APex");
            }
        }
        if let Some(home) = std::env::var_os("HOME") {
            if !home.is_empty() {
                return PathBuf::from(home).join(".local").join("share").join("APex");
            }
        }
    }
    std::env::temp_dir().join("APex")
}

pub fn logs_dir() -> PathBuf {
    data_dir().join("logs")
}

pub fn reports_dir() -> PathBuf {
    data_dir().join("reports")
}

pub fn inbox_dir() -> PathBuf {
    data_dir().join("ports").join("inbox")
}

pub fn ensure_dir(path: &Path) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|e| format!("Failed to create '{}': {}", path.display(), e))
}

pub fn init_dirs() -> Result<(), String> {
    let base = data_dir();
    fs::create_dir_all(&base).map_err(|e| format!("Failed to create '{}': {}", base.display(), e))?;
    for sub in ["logs", "reports", "workspaces", "plugins", "recovery", "integrity", "ports", "ports/inbox", "tmp", "seclists", "seclists/bundled"] {
        ensure_dir(&base.join(sub))?;
    }
    Ok(())
}

pub fn resolve_path(cwd: &Path, raw: &str) -> PathBuf {
    let raw = raw.trim();
    if raw == "~" {
        if let Some(profile) = std::env::var_os("USERPROFILE") {
            return PathBuf::from(profile);
        }
    }
    if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\")) {
        if let Some(profile) = std::env::var_os("USERPROFILE") {
            return PathBuf::from(profile).join(rest);
        }
    }
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        cwd.join(p)
    }
}

pub fn path_to_string(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}


pub fn strip_verbatim(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        if rest.len() >= 2 && rest.as_bytes()[1] == b':' {
            return PathBuf::from(rest);
        }
        if let Some(unc) = rest.strip_prefix(r"UNC\") {
            return PathBuf::from(format!(r"\\{}", unc));
        }
    }
    path.to_path_buf()
}


pub fn normalize_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}





pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn now_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

pub fn system_time_to_unix(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (y + if m <= 2 { 1 } else { 0 }, m, d)
}

pub fn format_time(unix: u64) -> String {
    let days = (unix / 86_400) as i64;
    let secs = unix % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        y,
        m,
        d,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

pub fn compact_timestamp() -> String {
    let unix = now_unix();
    let days = (unix / 86_400) as i64;
    let secs = unix % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}{:02}{:02}-{:02}{:02}{:02}",
        y,
        m,
        d,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

pub fn format_system_time(t: SystemTime) -> String {
    format_time(system_time_to_unix(t))
}

pub fn format_duration(total_secs: u64) -> String {
    let days = total_secs / 86_400;
    let hours = (total_secs % 86_400) / 3600;
    let mins = (total_secs % 3600) / 60;
    let secs = total_secs % 60;
    if days > 0 {
        format!("{}d {}h {}m {}s", days, hours, mins, secs)
    } else if hours > 0 {
        format!("{}h {}m {}s", hours, mins, secs)
    } else if mins > 0 {
        format!("{}m {}s", mins, secs)
    } else {
        format!("{}s", secs)
    }
}





pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    if bytes < 1024 {
        return format!("{} B", bytes);
    }
    let mut value = bytes as f64;
    let mut idx = 0;
    while value >= 1024.0 && idx < UNITS.len() - 1 {
        value /= 1024.0;
        idx += 1;
    }
    format!("{:.2} {}", value, UNITS[idx])
}

pub fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(3)).collect();
        out.push_str("...");
        out
    }
}

pub fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            if chars.peek() == Some(&'[') {
                chars.next();
                while let Some(&n) = chars.peek() {
                    chars.next();
                    if ('@'..='~').contains(&n) && n != '[' {
                        break;
                    }
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

pub fn has_ansi(s: &str) -> bool {
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' && chars.peek() == Some(&'[') {
            return true;
        }
    }
    false
}

pub fn parse_u64_flex(s: &str) -> Option<u64> {
    let t = s.trim().replace('_', "");
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

pub fn parse_size(s: &str) -> Option<u64> {
    let t = s.trim().to_ascii_lowercase();
    if t.is_empty() {
        return None;
    }
    let (num, mult): (&str, u64) = if let Some(n) = t.strip_suffix("tb") {
        (n, 1024u64.pow(4))
    } else if let Some(n) = t.strip_suffix("gb").or_else(|| t.strip_suffix('g')) {
        (n, 1024u64.pow(3))
    } else if let Some(n) = t.strip_suffix("mb").or_else(|| t.strip_suffix('m')) {
        (n, 1024u64.pow(2))
    } else if let Some(n) = t.strip_suffix("kb").or_else(|| t.strip_suffix('k')) {
        (n, 1024)
    } else if let Some(n) = t.strip_suffix('b') {
        (n, 1)
    } else {
        (t.as_str(), 1)
    };
    let value: f64 = num.trim().parse().ok()?;
    if value < 0.0 {
        return None;
    }
    Some((value * mult as f64) as u64)
}





#[derive(Debug)]
pub struct ToolOutput {
    pub success: bool,
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl ToolOutput {
    pub fn combined(&self) -> String {
        let out = self.stdout.trim_end();
        let err = self.stderr.trim_end();
        if out.is_empty() {
            err.to_string()
        } else if err.is_empty() {
            out.to_string()
        } else {
            format!("{}\n{}", out, err)
        }
    }
}

pub fn capture(program: &str, args: &[&str]) -> Result<Output, String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    hide_window(&mut cmd);
    cmd.output()
        .map_err(|e| format!("Failed to start '{}': {}", program, e))
}


#[cfg(windows)]
pub fn hide_window(cmd: &mut Command) {
    cmd.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(not(windows))]
pub fn hide_window(_cmd: &mut Command) {}

pub fn run_tool(program: &str, args: &[&str]) -> Result<ToolOutput, String> {
    let out = capture(program, args)?;
    Ok(ToolOutput {
        success: out.status.success(),
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

pub fn print_block(text: &str) {
    let t = text.trim_end();
    if t.trim().is_empty() {
        println!("(no output)");
    } else {
        println!("{}", t);
    }
}

pub fn print_tool(program: &str, args: &[&str]) -> Result<(), String> {
    let out = run_tool(program, args)?;
    print_block(&out.combined());
    Ok(())
}

pub fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}


pub fn powershell(script: &str) -> Result<String, String> {
    if !cfg!(windows) {
        return Err("This command requires Windows.".to_string());
    }
    let full = format!(
        "$ErrorActionPreference = 'Continue'\n[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n{}",
        script
    );
    let encoded = crypto::base64_utf16le(&full);
    let out = capture(
        "powershell.exe",
        &[
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            &encoded,
        ],
    )?;
    let stdout = String::from_utf8_lossy(&out.stdout)
        .trim_start_matches('\u{feff}')
        .trim_end()
        .to_string();
    let stderr = String::from_utf8_lossy(&out.stderr)
        .trim_start_matches('\u{feff}')
        .trim_end()
        .to_string();
    if stdout.trim().is_empty() {
        if !stderr.trim().is_empty() {
            return Err(stderr);
        }
        if !out.status.success() {
            return Err(format!(
                "PowerShell exited with status {}.",
                out.status.code().unwrap_or(-1)
            ));
        }
    }
    Ok(stdout)
}

pub fn ps_print(script: &str) -> Result<(), String> {
    let text = powershell(script)?;
    print_block(&text);
    Ok(())
}





pub fn which_in(name: &str, extra_dirs: &[PathBuf]) -> Option<PathBuf> {
    let p = Path::new(name);
    if p.is_absolute() || name.contains('/') || name.contains('\\') {
        let cand = p.to_path_buf();
        return if cand.is_file() { Some(cand) } else { None };
    }
    let exts: Vec<String> = std::env::var("PATHEXT")
        .unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string())
        .split(';')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let has_ext = p.extension().is_some();
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(path) = std::env::var_os("PATH") {
        for d in std::env::split_paths(&path) {
            dirs.push(d);
        }
    }
    for d in extra_dirs {
        dirs.push(d.clone());
    }
    for dir in dirs {
        if dir.as_os_str().is_empty() {
            continue;
        }
        if has_ext {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand);
            }
            continue;
        }
        for ext in &exts {
            let cand = dir.join(format!("{}{}", name, ext));
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

pub fn which(name: &str) -> Option<PathBuf> {
    which_in(name, &[])
}





pub fn hash_file(path: &Path, algo: &str) -> Result<String, String> {
    let algo_l = algo.to_ascii_lowercase();
    match algo_l.as_str() {
        "sha256" | "sha-256" => {
            let mut file = fs::File::open(path)
                .map_err(|e| format!("Failed to open '{}': {}", path.display(), e))?;
            let mut hasher = crypto::Sha256::new();
            let mut buf = [0u8; 64 * 1024];
            use std::io::Read;
            loop {
                let n = file
                    .read(&mut buf)
                    .map_err(|e| format!("Failed to read '{}': {}", path.display(), e))?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            Ok(crypto::hex_encode(&hasher.finalize()))
        }
        "sha1" | "sha-1" => {
            let data = fs::read(path)
                .map_err(|e| format!("Failed to read '{}': {}", path.display(), e))?;
            Ok(crypto::sha1_hex(&data))
        }
        "md5" => {
            let data = fs::read(path)
                .map_err(|e| format!("Failed to read '{}': {}", path.display(), e))?;
            Ok(crypto::md5_hex(&data))
        }
        _ => Err(format!(
            "Unsupported hash algorithm '{}' (use sha256, sha1 or md5).",
            algo
        )),
    }
}





pub fn detect_magic(head: &[u8]) -> String {
    if head.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]) {
        "PNG image".into()
    } else if head.starts_with(&[0xff, 0xd8, 0xff]) {
        "JPEG image".into()
    } else if head.starts_with(b"GIF87a") || head.starts_with(b"GIF89a") {
        "GIF image".into()
    } else if head.starts_with(b"BM") {
        "BMP image".into()
    } else if head.starts_with(&[0x49, 0x49, 0x2a, 0x00]) || head.starts_with(&[0x4d, 0x4d, 0x00, 0x2a]) {
        "TIFF image".into()
    } else if head.len() >= 12 && &head[0..4] == b"RIFF" && &head[8..12] == b"WEBP" {
        "WebP image".into()
    } else if head.starts_with(b"%PDF-") {
        "PDF document".into()
    } else if head.starts_with(&[0x50, 0x4b, 0x03, 0x04]) || head.starts_with(&[0x50, 0x4b, 0x05, 0x06]) {
        "ZIP archive / Office document".into()
    } else if head.starts_with(&[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]) {
        "7-Zip archive".into()
    } else if head.starts_with(b"Rar!") {
        "RAR archive".into()
    } else if head.starts_with(&[0x1f, 0x8b]) {
        "GZIP archive".into()
    } else if head.starts_with(&[0x7f, b'E', b'L', b'F']) {
        "ELF executable".into()
    } else if head.starts_with(b"MZ") {
        "Windows PE executable".into()
    } else if head.starts_with(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]) {
        "OLE2 compound document".into()
    } else if head.starts_with(b"SQLite format 3") {
        "SQLite database".into()
    } else if head.len() >= 12 && &head[0..4] == b"RIFF" && &head[8..12] == b"WAVE" {
        "WAV audio".into()
    } else if head.len() >= 12 && &head[0..4] == b"RIFF" && &head[8..12] == b"AVI " {
        "AVI video".into()
    } else if head.len() >= 8 && &head[4..8] == b"ftyp" {
        "ISO media (MP4/MOV)".into()
    } else if head.starts_with(&[0x1a, 0x45, 0xdf, 0xa3]) {
        "Matroska/WebM media".into()
    } else if head.starts_with(&[0x4f, 0x67, 0x67, 0x53]) {
        "OGG media".into()
    } else if head.starts_with(b"ID3") {
        "MP3 audio".into()
    } else if head.starts_with(&[0xca, 0xfe, 0xba, 0xbe]) {
        "Java class / Mach-O fat binary".into()
    } else if head.starts_with(&[0xcf, 0xfa, 0xed, 0xfe]) {
        "Mach-O binary".into()
    } else {
        let text = head.iter().take(2048).all(|&b| b == 0 || b == 9 || b == 10 || b == 13 || (0x20..=0x7e).contains(&b));
        if text && head.iter().any(|&b| b != 0) {
            let s = String::from_utf8_lossy(head).trim_start().to_ascii_lowercase();
            if s.starts_with("<!doctype html") || s.starts_with("<html") {
                "HTML text".into()
            } else if s.starts_with("<?xml") {
                "XML text".into()
            } else {
                "Text data".into()
            }
        } else {
            "Unknown binary data".into()
        }
    }
}

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}





pub fn walk_files(root: &Path, max_files: usize) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        entries.sort();
        for path in entries.into_iter().rev() {
            if files.len() >= max_files {
                return files;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else { continue };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                files.push(path);
            }
        }
    }
    files
}

pub fn count_lines(path: &Path) -> u64 {
    match fs::read(path) {
        Ok(bytes) => {
            if bytes.is_empty() {
                0
            } else {
                bytes.iter().filter(|&&b| b == b'\n').count() as u64
                    + if bytes.ends_with(b"\n") { 0 } else { 1 }
            }
        }
        Err(_) => 0,
    }
}

pub fn read_text_lossy(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| format!("Failed to read '{}': {}", path.display(), e))?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}





pub fn append_log(file_name: &str, line: &str) -> std::io::Result<()> {
    let dir = logs_dir();
    fs::create_dir_all(&dir)?;
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join(file_name))?;
    writeln!(f, "{}", line)
}

pub fn log_activity(user: &str, access: &str, text: &str) {
    let line = format!("[{}] [{}] [{}] {}", format_time(now_unix()), user, access, text);
    let _ = append_log("APex.log", &line);
}

pub fn log_access(user: &str, success: bool, detail: &str) {
    let line = format!(
        "[{}] user={} result={} {}",
        format_time(now_unix()),
        user,
        if success { "success" } else { "failure" },
        detail
    );
    let _ = append_log("access.log", &line);
}

pub fn log_trace(user: &str, command: &str, error: &str) {
    let line = format!(
        "[{}] user={} command={} error={}",
        format_time(now_unix()),
        user,
        command.replace('\n', " "),
        error.replace('\n', " ")
    );
    let _ = append_log("trace.log", &line);
}

pub fn tail_lines(path: &Path, n: usize) -> Vec<String> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
    let start = lines.len().saturating_sub(n);
    lines[start..].to_vec()
}

pub fn write_atomic(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create '{}': {}", parent.display(), e))?;
    }
    let tmp = path.with_extension(format!(
        "{}.tmp-{}",
        path.extension().and_then(|e| e.to_str()).unwrap_or(""),
        std::process::id()
    ));
    fs::write(&tmp, content).map_err(|e| format!("Failed to write '{}': {}", tmp.display(), e))?;
    match fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(_) => {
            let _ = fs::remove_file(&tmp);
            fs::write(path, content).map_err(|e| format!("Failed to write '{}': {}", path.display(), e))
        }
    }
}

pub fn sleep_ms(ms: u64) {
    std::thread::sleep(Duration::from_millis(ms));
}

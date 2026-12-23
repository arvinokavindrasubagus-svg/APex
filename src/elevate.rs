












use std::fs;
use std::path::{Path, PathBuf};

use crate::crypto;
use crate::json::Json;
use crate::state::{self, Access, UserRecord};
use crate::util;



pub const HANDOFF_TTL_SECS: u64 = 120;

const MAX_HANDOFF_AGE_SECS: u64 = 600;




#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowGeometry {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
    pub maximized: bool,
}

impl WindowGeometry {
    
    pub fn parse(s: &str) -> Option<WindowGeometry> {
        let mut parts = s.trim().split(',');
        let x = parts.next()?.trim().parse::<i32>().ok()?;
        let y = parts.next()?.trim().parse::<i32>().ok()?;
        let width = parts.next()?.trim().parse::<i32>().ok()?;
        let height = parts.next()?.trim().parse::<i32>().ok()?;
        let maximized = match parts.next().map(|p| p.trim().to_ascii_lowercase()) {
            None => false,
            Some(f) if f == "max" => true,
            Some(_) => return None,
        };
        if parts.next().is_some() {
            return None;
        }
        let g = WindowGeometry { x, y, width, height, maximized };
        if g.is_valid() { Some(g) } else { None }
    }

    pub fn is_valid(&self) -> bool {
        self.width >= 64
            && self.height >= 64
            && self.width <= 30_000
            && self.height <= 30_000
            && (-100_000..=100_000).contains(&self.x)
            && (-100_000..=100_000).contains(&self.y)
    }

    pub fn to_arg(&self) -> String {
        if self.maximized {
            format!("{},{},{},{},max", self.x, self.y, self.width, self.height)
        } else {
            format!("{},{},{},{}", self.x, self.y, self.width, self.height)
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum LaunchOutcome {
    
    Started,
    
    Cancelled,
    
    Failed(String),
}

pub fn disabled_by_env() -> bool {
    match std::env::var("APEX_NO_ELEVATE") {
        Ok(v) => {
            let t = v.trim();
            !t.is_empty() && t != "0"
        }
        Err(_) => false,
    }
}







pub fn should_elevate(user: &UserRecord, _elevated: bool, interactive: bool, disabled: bool) -> bool {
    user.role >= Access::Admin && interactive && !disabled
}





fn handoff_dir() -> PathBuf {
    util::data_dir().join("handoff")
}

fn valid_nonce(nonce: &str) -> bool {
    nonce.len() == 64 && nonce.chars().all(|c| c.is_ascii_hexdigit())
}

fn handoff_payload(nonce: &str, username: &str, now: u64) -> String {
    Json::obj(vec![
        ("nonce", Json::str(nonce)),
        ("username", Json::str(username)),
        ("expires", Json::Num((now + HANDOFF_TTL_SECS).to_string())),
    ])
    .compact()
}

fn parse_handoff(text: &str, nonce: &str, now: u64) -> Option<String> {
    let json = Json::parse(text).ok()?;
    if json.get("nonce").and_then(|v| v.as_str())? != nonce {
        return None;
    }
    let expires = json.get("expires").and_then(|v| v.as_u64())?;
    if now > expires {
        return None;
    }
    let username = json.get("username").and_then(|v| v.as_str())?.trim().to_string();
    if username.is_empty() {
        return None;
    }
    Some(username)
}

fn prune_handoffs(dir: &Path) {
    let cutoff = util::now_unix().saturating_sub(MAX_HANDOFF_AGE_SECS);
    let Ok(rd) = fs::read_dir(dir) else { return };
    for entry in rd.flatten() {
        let Ok(meta) = entry.metadata() else { continue };
        if !meta.is_file() {
            continue;
        }
        let modified = meta.modified().map(util::system_time_to_unix).unwrap_or(0);
        if modified < cutoff {
            let _ = fs::remove_file(entry.path());
        }
    }
}


pub fn create_handoff(username: &str) -> Result<String, String> {
    let dir = handoff_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("Cannot create handoff directory: {}", e))?;
    prune_handoffs(&dir);
    let nonce = format!("{}{}", crypto::random_salt(), crypto::random_salt());
    let payload = handoff_payload(&nonce, username, util::now_unix());
    let path = dir.join(format!("{}.json", nonce));
    fs::write(&path, payload).map_err(|e| format!("Cannot write handoff token: {}", e))?;
    Ok(nonce)
}

pub fn discard_handoff(nonce: &str) {
    if valid_nonce(nonce) {
        let _ = fs::remove_file(handoff_dir().join(format!("{}.json", nonce)));
    }
}

fn take_handoff(dir: &Path, nonce: &str, now: u64) -> Option<String> {
    if !valid_nonce(nonce) {
        return None;
    }
    let path = dir.join(format!("{}.json", nonce));
    let text = fs::read_to_string(&path).ok()?;
    let _ = fs::remove_file(&path);
    parse_handoff(&text, nonce, now)
}




pub fn claim_handoff(nonce: &str) -> Option<UserRecord> {
    let username = take_handoff(&handoff_dir(), nonce, util::now_unix())?;
    if state::is_locked(&username) {
        return None;
    }
    let db = state::load_users();
    state::find_user(&db, &username).cloned()
}





fn quote_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| c.is_whitespace() || c == '"') {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            other => {
                out.extend(std::iter::repeat_n('\\', backslashes));
                backslashes = 0;
                out.push(other);
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

fn launch_arguments(nonce: &str, data_dir: &Path, geometry: Option<WindowGeometry>) -> String {
    let mut args = format!(
        "--handoff {} --apex-home {}",
        quote_arg(nonce),
        quote_arg(&data_dir.to_string_lossy())
    );
    if let Some(g) = geometry {
        args.push_str(&format!(" --window {}", quote_arg(&g.to_arg())));
    }
    args
}






pub fn relaunch_elevated(username: &str) -> LaunchOutcome {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => return LaunchOutcome::Failed(format!("Cannot locate APex executable: {}", e)),
    };
    let nonce = match create_handoff(username) {
        Ok(n) => n,
        Err(e) => return LaunchOutcome::Failed(e),
    };
    let geometry = capture_window_geometry();
    let params = launch_arguments(&nonce, &util::data_dir(), geometry);
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let need_uac = !is_elevated();
    let outcome = win::shell_execute(
        &exe.to_string_lossy(),
        &params,
        &cwd.to_string_lossy(),
        need_uac,
    );
    if outcome == LaunchOutcome::Started {
        
        
        win::close_console_window();
    } else {
        discard_handoff(&nonce);
    }
    outcome
}



pub fn capture_window_geometry() -> Option<WindowGeometry> {
    win::capture_console_geometry()
}



pub fn apply_window_geometry(geometry: WindowGeometry) {
    if geometry.is_valid() {
        win::apply_console_geometry(geometry);
    }
}

#[cfg(windows)]
mod win {
    use super::{LaunchOutcome, WindowGeometry};
    use std::ffi::c_void;

    type Handle = *mut c_void;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ADJUST_PRIVILEGES: u32 = 0x0020;
    const TOKEN_ELEVATION_CLASS: u32 = 20;
    const SE_PRIVILEGE_ENABLED: u32 = 0x0000_0002;
    const ERROR_NOT_ALL_ASSIGNED: u32 = 1300;
    const STD_INPUT_HANDLE: u32 = 0xFFFF_FFF6;
    const STD_OUTPUT_HANDLE: u32 = 0xFFFF_FFF5;
    const SW_HIDE: i32 = 0;
    const SW_SHOWNORMAL: i32 = 1;
    const SW_SHOWMINIMIZED: i32 = 2;
    const SW_SHOWMAXIMIZED: i32 = 3;
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const WM_CLOSE: u32 = 0x0010;
    const ERROR_CANCELLED: u32 = 1223;
    const SE_ERR_ACCESSDENIED: isize = 5;

    #[repr(C)]
    struct TokenElevation {
        token_is_elevated: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Luid {
        low: u32,
        high: i32,
    }

    #[repr(C)]
    struct TokenPrivileges {
        count: u32,
        luid: Luid,
        attributes: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Point {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    #[repr(C)]
    struct WindowPlacement {
        length: u32,
        flags: u32,
        show_cmd: u32,
        pt_min_position: Point,
        pt_max_position: Point,
        rc_normal_position: Rect,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
        fn GetTokenInformation(
            token: Handle,
            class: u32,
            info: *mut c_void,
            len: u32,
            ret_len: *mut u32,
        ) -> i32;
        fn LookupPrivilegeValueW(system: *const u16, name: *const u16, luid: *mut Luid) -> i32;
        fn AdjustTokenPrivileges(
            token: Handle,
            disable_all: i32,
            new_state: *const TokenPrivileges,
            len: u32,
            prev: *mut c_void,
            ret_len: *mut u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> Handle;
        fn CloseHandle(handle: Handle) -> i32;
        fn GetLastError() -> u32;
        fn SetLastError(code: u32);
        fn GetStdHandle(which: u32) -> Handle;
        fn GetConsoleMode(handle: Handle, mode: *mut u32) -> i32;
        fn GetConsoleWindow() -> Handle;
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn IsWindow(hwnd: Handle) -> i32;
        fn IsWindowVisible(hwnd: Handle) -> i32;
        fn GetClassNameW(hwnd: Handle, buf: *mut u16, max_count: i32) -> i32;
        fn GetWindowPlacement(hwnd: Handle, placement: *mut WindowPlacement) -> i32;
        fn GetWindowRect(hwnd: Handle, rect: *mut Rect) -> i32;
        fn SetWindowPos(
            hwnd: Handle,
            after: Handle,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            flags: u32,
        ) -> i32;
        fn ShowWindow(hwnd: Handle, cmd: i32) -> i32;
        fn SetForegroundWindow(hwnd: Handle) -> i32;
        fn PostMessageW(hwnd: Handle, msg: u32, wparam: usize, lparam: isize) -> i32;
    }

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteW(
            hwnd: Handle,
            operation: *const u16,
            file: *const u16,
            parameters: *const u16,
            directory: *const u16,
            show: i32,
        ) -> isize;
    }

    
    pub fn is_elevated() -> bool {
        unsafe {
            let mut token: Handle = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut info = TokenElevation { token_is_elevated: 0 };
            let mut ret_len: u32 = 0;
            let ok = GetTokenInformation(
                token,
                TOKEN_ELEVATION_CLASS,
                &mut info as *mut TokenElevation as *mut c_void,
                std::mem::size_of::<TokenElevation>() as u32,
                &mut ret_len,
            );
            CloseHandle(token);
            ok != 0 && info.token_is_elevated != 0
        }
    }

    
    pub fn is_console() -> bool {
        unsafe {
            let mut mode: u32 = 0;
            let input = GetStdHandle(STD_INPUT_HANDLE);
            let output = GetStdHandle(STD_OUTPUT_HANDLE);
            GetConsoleMode(input, &mut mode) != 0 && GetConsoleMode(output, &mut mode) != 0
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    
    pub fn enable_privileges(names: &[&str]) -> Vec<String> {
        let mut enabled = Vec::new();
        unsafe {
            let mut token: Handle = std::ptr::null_mut();
            if OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                &mut token,
            ) == 0
            {
                return enabled;
            }
            for name in names {
                let wname = wide(name);
                let mut luid = Luid { low: 0, high: 0 };
                if LookupPrivilegeValueW(std::ptr::null(), wname.as_ptr(), &mut luid) == 0 {
                    continue;
                }
                let state = TokenPrivileges {
                    count: 1,
                    luid,
                    attributes: SE_PRIVILEGE_ENABLED,
                };
                SetLastError(0);
                let ok = AdjustTokenPrivileges(
                    token,
                    0,
                    &state,
                    std::mem::size_of::<TokenPrivileges>() as u32,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                );
                let err = GetLastError();
                if ok != 0 && err != ERROR_NOT_ALL_ASSIGNED {
                    enabled.push((*name).to_string());
                }
            }
            CloseHandle(token);
        }
        enabled
    }

    
    
    
    fn classic_console_window() -> Option<Handle> {
        unsafe {
            let hwnd = GetConsoleWindow();
            if hwnd.is_null() || IsWindow(hwnd) == 0 || IsWindowVisible(hwnd) == 0 {
                return None;
            }
            let mut buf = [0u16; 64];
            let n = GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
            if n <= 0 {
                return None;
            }
            let class = String::from_utf16_lossy(&buf[..n as usize]);
            if class == "ConsoleWindowClass" {
                Some(hwnd)
            } else {
                None
            }
        }
    }

    pub fn capture_console_geometry() -> Option<WindowGeometry> {
        unsafe {
            let hwnd = classic_console_window()?;
            let mut placement = WindowPlacement {
                length: std::mem::size_of::<WindowPlacement>() as u32,
                flags: 0,
                show_cmd: 0,
                pt_min_position: Point::default(),
                pt_max_position: Point::default(),
                rc_normal_position: Rect::default(),
            };
            let have_placement = GetWindowPlacement(hwnd, &mut placement) != 0;
            let maximized = have_placement && placement.show_cmd == SW_SHOWMAXIMIZED as u32;
            let minimized = have_placement && placement.show_cmd == SW_SHOWMINIMIZED as u32;
            let rect = if maximized || minimized {
                placement.rc_normal_position
            } else {
                let mut r = Rect::default();
                if GetWindowRect(hwnd, &mut r) != 0 {
                    r
                } else if have_placement {
                    placement.rc_normal_position
                } else {
                    return None;
                }
            };
            let geometry = WindowGeometry {
                x: rect.left,
                y: rect.top,
                width: rect.right - rect.left,
                height: rect.bottom - rect.top,
                maximized,
            };
            if geometry.is_valid() { Some(geometry) } else { None }
        }
    }

    pub fn apply_console_geometry(geometry: WindowGeometry) {
        unsafe {
            let Some(hwnd) = classic_console_window() else { return };
            
            
            let mut placement = WindowPlacement {
                length: std::mem::size_of::<WindowPlacement>() as u32,
                flags: 0,
                show_cmd: 0,
                pt_min_position: Point::default(),
                pt_max_position: Point::default(),
                rc_normal_position: Rect::default(),
            };
            if GetWindowPlacement(hwnd, &mut placement) != 0
                && (placement.show_cmd == SW_SHOWMAXIMIZED as u32
                    || placement.show_cmd == SW_SHOWMINIMIZED as u32)
            {
                ShowWindow(hwnd, SW_SHOWNORMAL);
            }
            
            
            ShowWindow(hwnd, SW_HIDE);
            SetWindowPos(
                hwnd,
                std::ptr::null_mut(),
                geometry.x,
                geometry.y,
                geometry.width,
                geometry.height,
                SWP_NOZORDER | SWP_NOACTIVATE,
            );
            if geometry.maximized {
                ShowWindow(hwnd, SW_SHOWMAXIMIZED);
            } else {
                ShowWindow(hwnd, SW_SHOWNORMAL);
            }
            SetForegroundWindow(hwnd);
        }
    }

    
    
    pub fn close_console_window() {
        unsafe {
            let Some(hwnd) = classic_console_window() else { return };
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
        }
        std::thread::sleep(std::time::Duration::from_millis(40));
    }

    pub fn shell_execute(exe: &str, params: &str, dir: &str, elevate: bool) -> LaunchOutcome {
        let op = wide(if elevate { "runas" } else { "open" });
        let file = wide(exe);
        let prm = wide(params);
        let cwd = wide(dir);
        unsafe {
            let result = ShellExecuteW(
                std::ptr::null_mut(),
                op.as_ptr(),
                file.as_ptr(),
                prm.as_ptr(),
                cwd.as_ptr(),
                SW_SHOWNORMAL,
            );
            if result > 32 {
                LaunchOutcome::Started
            } else {
                let err = GetLastError();
                if elevate && (err == ERROR_CANCELLED || result == SE_ERR_ACCESSDENIED) {
                    LaunchOutcome::Cancelled
                } else {
                    LaunchOutcome::Failed(format!(
                        "ShellExecuteW returned {} (error {})",
                        result, err
                    ))
                }
            }
        }
    }
}

#[cfg(not(windows))]
mod win {
    use super::{LaunchOutcome, WindowGeometry};

    pub fn is_elevated() -> bool {
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|text| {
                text.lines()
                    .find(|line| line.starts_with("Uid:"))
                    .and_then(|line| line.split_whitespace().nth(2))
                    .and_then(|uid| uid.parse::<u32>().ok())
            })
            .map(|euid| euid == 0)
            .unwrap_or(false)
    }

    pub fn is_console() -> bool {
        false
    }

    pub fn shell_execute(_exe: &str, _params: &str, _dir: &str, _elevate: bool) -> LaunchOutcome {
        LaunchOutcome::Failed("elevation is only supported on Windows".into())
    }

    pub fn enable_privileges(_names: &[&str]) -> Vec<String> {
        Vec::new()
    }

    pub fn capture_console_geometry() -> Option<WindowGeometry> {
        None
    }

    pub fn apply_console_geometry(_geometry: WindowGeometry) {}

    pub fn close_console_window() {}
}

pub fn is_elevated() -> bool {
    win::is_elevated()
}


pub fn is_console() -> bool {
    win::is_console()
}




const ADMIN_PRIVILEGES: &[&str] = &[
    "SeDebugPrivilege",
    "SeBackupPrivilege",
    "SeRestorePrivilege",
    "SeTakeOwnershipPrivilege",
    "SeLoadDriverPrivilege",
    "SeSecurityPrivilege",
    "SeShutdownPrivilege",
    "SeSystemtimePrivilege",
    "SeTimeZonePrivilege",
    "SeSystemEnvironmentPrivilege",
    "SeManageVolumePrivilege",
    "SeImpersonatePrivilege",
    "SeAssignPrimaryTokenPrivilege",
    "SeIncreaseQuotaPrivilege",
    "SeProfileSingleProcessPrivilege",
    "SeIncreaseBasePriorityPrivilege",
    "SeCreatePagefilePrivilege",
    "SeLockMemoryPrivilege",
    "SeUndockPrivilege",
    "SeSyncAgentPrivilege",
    "SeRemoteShutdownPrivilege",
    "SeRelabelPrivilege",
    "SeTcbPrivilege",
];




pub fn enable_admin_privileges() -> Vec<String> {
    if !is_elevated() {
        return Vec::new();
    }
    win::enable_privileges(ADMIN_PRIVILEGES)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(role: Access) -> UserRecord {
        UserRecord {
            username: "tester".into(),
            salt: String::new(),
            hash: String::new(),
            iterations: 1,
            role,
            created: 0,
            builtin: false,
        }
    }

    #[test]
    fn elevation_policy() {
        
        
        
        assert!(should_elevate(&user(Access::Kernel), false, true, false));
        assert!(should_elevate(&user(Access::Admin), false, true, false));
        assert!(should_elevate(&user(Access::Kernel), true, true, false));
        assert!(!should_elevate(&user(Access::User), false, true, false));
        assert!(!should_elevate(&user(Access::Kernel), false, false, false));
        assert!(!should_elevate(&user(Access::Kernel), false, true, true));
    }

    #[test]
    fn window_geometry_roundtrip() {
        let g = WindowGeometry::parse("100,50,1200,800").unwrap();
        assert_eq!(g, WindowGeometry { x: 100, y: 50, width: 1200, height: 800, maximized: false });
        assert_eq!(g.to_arg(), "100,50,1200,800");
        assert_eq!(WindowGeometry::parse(&g.to_arg()), Some(g));

        let m = WindowGeometry::parse("-1920,40,1280,720,max").unwrap();
        assert!(m.maximized);
        assert_eq!(m.x, -1920);
        assert_eq!(m.to_arg(), "-1920,40,1280,720,max");
        assert_eq!(WindowGeometry::parse(&m.to_arg()), Some(m));
        assert!(WindowGeometry::parse("-1920,40,1280,720,MAX").unwrap().maximized);

        assert!(WindowGeometry::parse("").is_none());
        assert!(WindowGeometry::parse("1,2,3").is_none());
        assert!(WindowGeometry::parse("1,2,3,4,5").is_none());
        assert!(WindowGeometry::parse("1,2,3,4,min").is_none());
        assert!(WindowGeometry::parse("a,2,300,400").is_none());
        assert!(WindowGeometry::parse("1,2,10,400").is_none());
        assert!(WindowGeometry::parse("1,2,300,99999").is_none());
        assert!(WindowGeometry::parse("999999,2,300,400").is_none());
    }

    #[test]
    fn handoff_roundtrip_and_expiry() {
        let nonce = "a".repeat(64);
        assert!(valid_nonce(&nonce));
        assert!(!valid_nonce("short"));
        assert!(!valid_nonce(&"g".repeat(64)));
        let payload = handoff_payload(&nonce, "APex", 1_000);
        assert_eq!(parse_handoff(&payload, &nonce, 1_000).as_deref(), Some("APex"));
        assert_eq!(parse_handoff(&payload, &nonce, 1_000 + HANDOFF_TTL_SECS).as_deref(), Some("APex"));
        assert_eq!(parse_handoff(&payload, &nonce, 1_001 + HANDOFF_TTL_SECS), None);
        assert_eq!(parse_handoff(&payload, &"b".repeat(64), 1_000), None);
        assert_eq!(parse_handoff("not json", &nonce, 1_000), None);
    }

    #[test]
    fn handoff_file_is_single_use() {
        let dir = std::env::temp_dir().join(format!("apex-handoff-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let nonce = "c".repeat(64);
        let now = 2_000u64;
        fs::write(dir.join(format!("{}.json", nonce)), handoff_payload(&nonce, "APex", now)).unwrap();
        assert_eq!(take_handoff(&dir, &nonce, now).as_deref(), Some("APex"));
        assert!(take_handoff(&dir, &nonce, now).is_none(), "token must be single use");
        fs::write(dir.join(format!("{}.json", nonce)), handoff_payload(&nonce, "APex", now)).unwrap();
        assert!(take_handoff(&dir, &nonce, now + HANDOFF_TTL_SECS + 1).is_none(), "expired token must be rejected");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn windows_argument_quoting() {
        assert_eq!(quote_arg("plain"), "plain");
        assert_eq!(quote_arg("two words"), "\"two words\"");
        assert_eq!(quote_arg(r"C:\Program Files\APex\"), r#""C:\Program Files\APex\\""#);
        assert_eq!(quote_arg("a\"b"), "\"a\\\"b\"");
        assert_eq!(launch_arguments("abc", Path::new(r"D:\data"), None), "--handoff abc --apex-home D:\\data");
        assert_eq!(
            launch_arguments("abc", Path::new(r"C:\Users\A B\APex"), None),
            "--handoff abc --apex-home \"C:\\Users\\A B\\APex\""
        );
        let geometry = WindowGeometry::parse("-100,20,1200,800,max").unwrap();
        assert_eq!(
            launch_arguments("abc", Path::new(r"D:\data"), Some(geometry)),
            "--handoff abc --apex-home D:\\data --window -100,20,1200,800,max"
        );
    }
}

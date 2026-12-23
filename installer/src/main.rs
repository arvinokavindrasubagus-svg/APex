





use std::env;
use std::ffi::{c_void, OsStr};
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const PAYLOAD: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../target/release/APex.exe"
));





type Hkey = isize;
const HKEY_CURRENT_USER: Hkey = 0x8000_0001u32 as i32 as isize;
const KEY_QUERY_VALUE: u32 = 0x0001;
const KEY_SET_VALUE: u32 = 0x0002;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const ERROR_SUCCESS: i32 = 0;
const ERROR_FILE_NOT_FOUND: i32 = 2;
const ERROR_MORE_DATA: i32 = 234;

const HWND_BROADCAST: *mut c_void = 0xFFFF as *mut c_void;
const WM_SETTINGCHANGE: u32 = 0x001A;
const SMTO_ABORTIFHUNG: u32 = 0x0002;

const MB_OK: u32 = 0x0000_0000;
const MB_ICONERROR: u32 = 0x0000_0010;
const MB_ICONINFORMATION: u32 = 0x0000_0040;
const MB_SETFOREGROUND: u32 = 0x0001_0000;

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegOpenKeyExW(
        hkey: Hkey,
        subkey: *const u16,
        options: u32,
        sam: u32,
        result: *mut Hkey,
    ) -> i32;
    fn RegQueryValueExW(
        hkey: Hkey,
        name: *const u16,
        reserved: *mut u32,
        typ: *mut u32,
        data: *mut u8,
        cb: *mut u32,
    ) -> i32;
    fn RegSetValueExW(
        hkey: Hkey,
        name: *const u16,
        reserved: u32,
        typ: u32,
        data: *const u8,
        cb: u32,
    ) -> i32;
    fn RegCloseKey(hkey: Hkey) -> i32;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn SendMessageTimeoutW(
        hwnd: *mut c_void,
        msg: u32,
        wparam: usize,
        lparam: isize,
        flags: u32,
        timeout: u32,
        result: *mut usize,
    ) -> isize;
    fn MessageBoxW(hwnd: *mut c_void, text: *const u16, caption: *const u16, flags: u32) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetConsoleProcessList(list: *mut u32, count: u32) -> u32;
}

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}





fn read_user_path() -> Result<(String, u32), String> {
    let subkey = wide("Environment");
    let name = wide("Path");
    unsafe {
        let mut key: Hkey = 0;
        let rc = RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            KEY_QUERY_VALUE | KEY_SET_VALUE,
            &mut key,
        );
        if rc != ERROR_SUCCESS {
            return Err(format!("Cannot open HKCU\\Environment (error {}).", rc));
        }
        let mut typ: u32 = 0;
        let mut cb: u32 = 0;
        let rc = RegQueryValueExW(
            key,
            name.as_ptr(),
            std::ptr::null_mut(),
            &mut typ,
            std::ptr::null_mut(),
            &mut cb,
        );
        if rc == ERROR_FILE_NOT_FOUND {
            RegCloseKey(key);
            return Ok((String::new(), REG_SZ));
        }
        if rc != ERROR_SUCCESS && rc != ERROR_MORE_DATA {
            RegCloseKey(key);
            return Err(format!("Cannot read the user PATH value (error {}).", rc));
        }
        let mut buf = vec![0u8; (cb as usize).max(2)];
        let mut cb2 = buf.len() as u32;
        let rc = RegQueryValueExW(
            key,
            name.as_ptr(),
            std::ptr::null_mut(),
            &mut typ,
            buf.as_mut_ptr(),
            &mut cb2,
        );
        RegCloseKey(key);
        if rc != ERROR_SUCCESS {
            return Err(format!("Cannot read the user PATH value (error {}).", rc));
        }
        if typ != REG_SZ && typ != REG_EXPAND_SZ {
            return Err(format!(
                "The user PATH value has an unexpected registry type ({}).",
                typ
            ));
        }
        let units: Vec<u16> = buf[..cb2 as usize]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let text = String::from_utf16_lossy(&units)
            .trim_end_matches('\0')
            .to_string();
        Ok((text, typ))
    }
}

fn write_user_path(value: &str, typ: u32) -> Result<(), String> {
    let subkey = wide("Environment");
    let name = wide("Path");
    unsafe {
        let mut key: Hkey = 0;
        let rc = RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_SET_VALUE, &mut key);
        if rc != ERROR_SUCCESS {
            return Err(format!("Cannot open HKCU\\Environment for writing (error {}).", rc));
        }
        let units: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
        let rc = RegSetValueExW(
            key,
            name.as_ptr(),
            0,
            typ,
            units.as_ptr() as *const u8,
            (units.len() * 2) as u32,
        );
        RegCloseKey(key);
        if rc != ERROR_SUCCESS {
            return Err(format!("Cannot update the user PATH value (error {}).", rc));
        }
    }
    broadcast_environment_change();
    Ok(())
}

fn broadcast_environment_change() {
    let param = wide("Environment");
    unsafe {
        let mut result: usize = 0;
        SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            param.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            3000,
            &mut result,
        );
    }
}

fn normalize_path_entry(entry: &str) -> String {
    entry
        .trim()
        .trim_matches('"')
        .trim_end_matches(['\\', '/'])
        .to_lowercase()
}

fn path_contains(current: &str, dir: &Path) -> bool {
    let target = normalize_path_entry(&dir.to_string_lossy());
    current
        .split(';')
        .any(|entry| normalize_path_entry(entry) == target)
}

fn add_to_user_path(dir: &Path) -> Result<bool, String> {
    let (current, typ) = read_user_path()?;
    if path_contains(&current, dir) {
        return Ok(false);
    }
    let dir_str = dir.to_string_lossy().into_owned();
    let new_value = if current.trim().is_empty() {
        dir_str
    } else if current.ends_with(';') {
        format!("{}{}", current, dir_str)
    } else {
        format!("{};{}", current, dir_str)
    };
    write_user_path(&new_value, typ)?;
    Ok(true)
}

fn remove_from_user_path(dir: &Path) -> Result<bool, String> {
    let (current, typ) = read_user_path()?;
    let target = normalize_path_entry(&dir.to_string_lossy());
    let parts: Vec<&str> = current.split(';').collect();
    let kept: Vec<&str> = parts
        .iter()
        .copied()
        .filter(|entry| normalize_path_entry(entry) != target)
        .collect();
    if kept.len() == parts.len() {
        return Ok(false);
    }
    let new_value = kept.join(";");
    write_user_path(&new_value, if new_value.is_empty() { REG_SZ } else { typ })?;
    Ok(true)
}





fn local_appdata() -> Result<PathBuf, String> {
    if let Some(v) = env::var_os("LOCALAPPDATA") {
        if !v.is_empty() {
            return Ok(PathBuf::from(v));
        }
    }
    if let Some(profile) = env::var_os("USERPROFILE") {
        return Ok(PathBuf::from(profile).join("AppData").join("Local"));
    }
    Err("LOCALAPPDATA is not set; cannot determine the install location.".into())
}

fn install_dir() -> Result<PathBuf, String> {
    Ok(local_appdata()?.join("Programs").join("APex"))
}

fn data_dir() -> Result<PathBuf, String> {
    Ok(local_appdata()?.join("APex"))
}

fn cmd_install() -> Result<String, String> {
    let dir = install_dir()?;
    fs::create_dir_all(&dir).map_err(|e| format!("Cannot create '{}': {}", dir.display(), e))?;
    let target = dir.join("APex.exe");
    let old = dir.join("APex.exe.old");
    let tmp = dir.join("APex.exe.new");
    
    let _ = fs::remove_file(&old);
    let _ = fs::remove_file(&tmp);
    fs::write(&tmp, PAYLOAD).map_err(|e| format!("Cannot write '{}': {}", tmp.display(), e))?;
    let written = fs::metadata(&tmp)
        .map_err(|e| format!("Cannot inspect '{}': {}", tmp.display(), e))?
        .len();
    if written != PAYLOAD.len() as u64 {
        let _ = fs::remove_file(&tmp);
        return Err("Payload verification failed (size mismatch).".into());
    }
    if let Err(first_err) = fs::rename(&tmp, &target) {
        
        
        let moved_aside = target.exists() && fs::rename(&target, &old).is_ok();
        if !moved_aside || fs::rename(&tmp, &target).is_err() {
            let _ = fs::remove_file(&tmp);
            return Err(format!(
                "Cannot install '{}': {}. Close any running APex instance and try again.",
                target.display(),
                first_err
            ));
        }
        
        
        let _ = fs::remove_file(&old);
    }
    let path_added = add_to_user_path(&dir)?;
    let version = Command::new(&target)
        .arg("--version")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    let verification = if version.starts_with("APex") {
        version
    } else {
        "binary present (run 'APex --version' to verify)".to_string()
    };
    let mut out = String::new();
    out.push_str(&format!("APex Setup v{}\n", VERSION));
    out.push_str("-----------------\n");
    out.push_str(&format!("Install directory: {}\n", dir.display()));
    out.push_str(&format!(
        "Installed:         {} ({} bytes)\n",
        target.display(),
        PAYLOAD.len()
    ));
    out.push_str(&format!(
        "User PATH:         {}\n",
        if path_added {
            format!("added {}", dir.display())
        } else {
            "already present".to_string()
        }
    ));
    out.push_str(&format!("Verification:      {}\n", verification));
    out.push_str("Installation complete. Open a new terminal and type: APex\n");
    Ok(out)
}

fn cmd_uninstall() -> Result<String, String> {
    let dir = install_dir()?;
    let target = dir.join("APex.exe");
    let old = dir.join("APex.exe.old");
    let existed = target.is_file();
    if existed {
        fs::remove_file(&target).map_err(|e| {
            format!(
                "Cannot remove '{}': {}. Close any running APex instance and try again.",
                target.display(),
                e
            )
        })?;
    }
    let _ = fs::remove_file(&old);
    if existed {
        let _ = fs::remove_dir(&dir);
    }
    let removed_path = remove_from_user_path(&dir)?;
    let mut out = String::new();
    out.push_str(&format!("APex Setup v{} - uninstall\n", VERSION));
    out.push_str("---------------------------\n");
    if !existed && !removed_path {
        out.push_str("APex is not installed for this user.\n");
        return Ok(out);
    }
    if existed {
        out.push_str(&format!("Removed: {}\n", target.display()));
    }
    if removed_path {
        out.push_str(&format!("User PATH: removed {}\n", dir.display()));
    } else {
        out.push_str("User PATH: entry was not present\n");
    }
    out.push_str(&format!(
        "User data in {} was left intact.\n",
        data_dir()?.display()
    ));
    Ok(out)
}

fn cmd_status() -> Result<String, String> {
    let dir = install_dir()?;
    let target = dir.join("APex.exe");
    let installed = target.is_file();
    let (current, _) = read_user_path()?;
    let on_path = path_contains(&current, &dir);
    let mut out = String::new();
    out.push_str(&format!("APex Setup v{}\n", VERSION));
    out.push_str("-----------------\n");
    out.push_str(&format!("Install directory: {}\n", dir.display()));
    out.push_str(&format!(
        "Installed:         {}\n",
        if installed {
            match fs::metadata(&target) {
                Ok(m) => format!("yes ({} bytes)", m.len()),
                Err(_) => "yes".to_string(),
            }
        } else {
            "no".to_string()
        }
    ));
    out.push_str(&format!(
        "User PATH:         {}\n",
        if on_path { "present" } else { "not present" }
    ));
    out.push_str(&format!("Data directory:    {}\n", data_dir()?.display()));
    Ok(out)
}

fn usage() -> String {
    format!(
        "APex Setup v{}\n\
         Usage: APexSetup.exe [options]\n\
         \n\
         Installs APex to %LOCALAPPDATA%\\Programs\\APex and adds that directory\n\
         to your user PATH so 'APex' works in any new terminal.\n\
         \n\
         Options:\n\
         \x20 --quiet, -q       Suppress console output\n\
         \x20 --uninstall, -u   Remove APex.exe and its PATH entry (user data is kept)\n\
         \x20 --status          Show installation status\n\
         \x20 --help, -h        Show this help\n",
        VERSION
    )
}





fn launched_from_explorer() -> bool {
    unsafe {
        let mut list = [0u32; 4];
        GetConsoleProcessList(list.as_mut_ptr(), 4) == 1
    }
}

fn show_message(title: &str, text: &str, error: bool) {
    let t = wide(text);
    let c = wide(title);
    let flags = MB_OK
        | MB_SETFOREGROUND
        | if error { MB_ICONERROR } else { MB_ICONINFORMATION };
    unsafe {
        MessageBoxW(std::ptr::null_mut(), t.as_ptr(), c.as_ptr(), flags);
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut quiet = false;
    let mut uninstall = false;
    let mut status = false;
    for a in &args {
        match a.to_ascii_lowercase().as_str() {
            "--quiet" | "-q" => quiet = true,
            "--uninstall" | "/uninstall" | "-u" => uninstall = true,
            "--status" => status = true,
            "--help" | "-h" | "/?" | "/help" => {
                print!("{}", usage());
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("Unknown option '{}'.", other);
                eprintln!("{}", usage());
                return ExitCode::from(2);
            }
        }
    }
    let result = if status {
        cmd_status()
    } else if uninstall {
        cmd_uninstall()
    } else {
        cmd_install()
    };
    let interactive = launched_from_explorer();
    match result {
        Ok(msg) => {
            if !quiet {
                print!("{}", msg);
            }
            if interactive && !quiet {
                show_message("APex Setup", &msg, false);
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            if !quiet {
                eprintln!("Error: {}", e);
            }
            if interactive {
                show_message("APex Setup", &format!("Installation failed.\n\n{}", e), true);
            }
            ExitCode::from(1)
        }
    }
}

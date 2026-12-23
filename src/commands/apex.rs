

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::commands::system::c_device;
use crate::commands::{cmd, first_positional, lookup, registry};
use crate::crypto;
use crate::json::Json;
use crate::shell::{CommandSpec, Shell};
use crate::state::{self, Access};
use crate::util;

pub fn commands() -> Vec<CommandSpec> {
    let c = |name, usage, description, handler| cmd(name, usage, description, "APex Extensions", Access::User, handler);
    vec![
        cmd("APex", "APex <subcommand> [args]  (or: <subcommand> [args])", "Run an APex extension subcommand", "APex Extensions", Access::User, c_apex),
        c("workspace", "workspace [list | create <name> | use <name> | remove <name> | info]", "Manage security testing workspaces", c_workspace),
        c("profiles", "profiles [list | create <name> [description...] | use <name> | show [name] | delete <name> | current]", "Manage testing profiles", c_profiles),
        c("plugins", "plugins [list | info <name> | template <name> | enable <name> | disable <name> | run <name>]", "Manage extensions", c_plugins),
        c("permissions", "permissions [audit]", "Audit privileged permissions", c_permissions),
        c("session", "session [list | current | show <id> | note <text...> | purge]", "Manage testing sessions", c_session),
        c("logs", "logs [list | show <name> [N] | path | clear <name|all>]", "Manage APex logs", c_logs),
        c("environment", "environment", "Inspect the APex environment", c_environment),
        c("recovery", "recovery [backup | restore [name|all] | list | clear]", "Access recovery utilities", c_recovery),
        c("selftest", "selftest", "Test APex components", c_selftest),
        c("integrity", "integrity [create | verify | status]", "Verify APex installation integrity", c_integrity),
    ]
}

pub fn c_apex(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let Some(first) = args.first() else {
        return print_router_help();
    };
    let sub = first.to_ascii_lowercase();
    let rest = &args[1..];
    match sub.as_str() {
        "sysinfo" => c_sysinfo(shell, rest),
        "syshealth" => c_syshealth(shell, rest),
        "uptime" => c_uptime(shell, rest),
        "device" | "devices" => c_device(shell, rest),
        "devreport" => crate::commands::devreport::c_devreport(shell, rest),
        "authscan" => crate::commands::websec::c_authscan(shell, rest),
        "remotehost" | "remote" => crate::remote::c_remotehost(shell, rest),
        "ports" => crate::ports::handle(shell, rest),
        "brute-force" | "bruteforce" | "hydra" => crate::tools::c_hydra(shell, rest),
        "subdomain" | "gobuster" | "gotbuster" => crate::tools::c_gobuster(shell, rest),
        "status" => c_status(shell, rest),
        "version" => c_apex_version(shell, rest),
        "modules" => c_apex_modules(shell, rest),
        "doctor" => c_apex_doctor(shell, rest),
        "audit" => c_apex_audit(shell, rest),
        "sandbox" | "sandboxes" => c_sandbox(shell, rest),
        "workspace" => c_workspace(shell, rest),
        "profiles" => c_profiles(shell, rest),
        "plugins" => c_plugins(shell, rest),
        "permissions" => c_permissions(shell, rest),
        "config" => c_apex_config(shell, rest),
        "update" => c_apex_update(shell, rest),
        "diagnostics" => c_apex_diagnostics(shell, rest),
        "session" => c_session(shell, rest),
        "logs" => c_logs(shell, rest),
        "environment" => c_environment(shell, rest),
        "recovery" => c_recovery(shell, rest),
        "selftest" => c_selftest(shell, rest),
        "integrity" => c_integrity(shell, rest),
        "help" | "--help" | "-h" => print_router_help(),
        other => Err(format!(
            "Unknown APex subcommand '{}'. Run 'APex help' for the list.",
            other
        )),
    }
}

fn print_router_help() -> Result<(), String> {
    println!("APex subcommands:");
    for c in registry().iter().filter(|c| c.category == "APex Extensions" && c.name != "APex") {
        println!("  {:<12} {}", c.name, c.description);
    }
    println!();
    println!("Example: APex Ports --list --free");
    println!("Example: APex Device --type --printer --list");
    println!("Example: APex devreport --type printer");
    println!("Example: APex authscan https://example.com --authorized example.com");
    println!("Example: APex remotehost --host");
    println!("Example: APex workspace create lab1");
    println!("Example: APex selftest");
    Ok(())
}

fn require_admin(shell: &Shell, what: &str) -> Result<(), String> {
    if shell.access < Access::Admin {
        Err(format!(
            "Access denied. '{}' requires admin access (current: {}).",
            what, shell.access
        ))
    } else {
        Ok(())
    }
}

fn valid_name(name: &str, what: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 48 {
        return Err(format!("{} name must be between 1 and 48 characters.", what));
    }
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.') {
        return Err(format!(
            "{} name may only contain letters, digits, '.', '-' and '_'.",
            what
        ));
    }
    if name == "." || name == ".." || name.starts_with('.') {
        return Err(format!("Invalid {} name '{}'.", what, name));
    }
    Ok(())
}

fn looks_like_help(args: &[String]) -> bool {
    args.iter().any(|a| a == "--help" || a == "-h" || a.eq_ignore_ascii_case("help"))
}





pub fn c_sysinfo(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
"OS: " + $os.Caption + " (Build " + $os.BuildNumber + ")"
"Architecture: " + $os.OSArchitecture
"Hostname: " + $env:COMPUTERNAME
"User: " + $env:USERNAME
"Domain/Workgroup: " + $cs.Domain
"Manufacturer/Model: " + $cs.Manufacturer + " " + $cs.Model
"CPU: " + ($cpu.Name -replace '\s+', ' ')
"Total memory: " + [math]::Round($cs.TotalPhysicalMemory / 1GB, 2) + " GB"
"Uptime: " + ((Get-Date) - $os.LastBootUpTime).ToString()
"##)
}

pub fn c_syshealth(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
$os = Get-CimInstance Win32_OperatingSystem
$memUsed = [math]::Round((($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / $os.TotalVisibleMemorySize) * 100, 1)
$cpuLoad = (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average
$disk = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$env:SystemDrive'"
"Memory load: $memUsed% [" + $(if ($memUsed -lt 85) { 'OK' } else { 'WARN' }) + "]"
"CPU load: $cpuLoad% [" + $(if ($cpuLoad -lt 85) { 'OK' } else { 'WARN' }) + "]"
if ($disk -and $disk.Size -gt 0) { "System drive free: " + [math]::Round(($disk.FreeSpace / $disk.Size) * 100, 1) + "%" }
"##)
}

pub fn c_uptime(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
$os = Get-CimInstance Win32_OperatingSystem
"Boot time: " + $os.LastBootUpTime.ToString("yyyy-MM-dd HH:mm:ss")
"Uptime: " + ((Get-Date) - $os.LastBootUpTime).ToString()
"##)
}





fn workspaces_dir() -> PathBuf {
    util::data_dir().join("workspaces")
}

pub fn c_workspace(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let sub = args.first().map(|s| s.to_ascii_lowercase()).unwrap_or_else(|| "list".to_string());
    if looks_like_help(args) {
        println!("Usage: workspace [list | create <name> | use <name> | remove <name> | info]");
        return Ok(());
    }
    match sub.as_str() {
        "list" | "ls" => {
            util::ensure_dir(&workspaces_dir())?;
            let mut names: Vec<String> = fs::read_dir(workspaces_dir())
                .map_err(|e| format!("Failed to read workspaces: {}", e))?
                .flatten()
                .filter(|e| e.path().is_dir())
                .filter_map(|e| e.file_name().to_str().map(|s| s.to_string()))
                .collect();
            names.sort();
            if names.is_empty() {
                println!("No workspaces. Create one with 'workspace create <name>'.");
            } else {
                println!("Workspaces ({}):", names.len());
                for n in names {
                    let mark = if shell.workspace.as_deref() == Some(n.as_str()) || (shell.workspace.is_none() && shell.config.last_workspace == n) {
                        " *active"
                    } else {
                        ""
                    };
                    println!("  {}{}", n, mark);
                }
            }
            Ok(())
        }
        "create" | "new" => {
            let name = first_positional(&args[1..], &[]).ok_or_else(|| "Missing name. Usage: workspace create <name>".to_string())?;
            valid_name(&name, "Workspace")?;
            let dir = workspaces_dir().join(&name);
            if dir.exists() {
                return Err(format!("Workspace '{}' already exists.", name));
            }
            util::ensure_dir(&dir)?;
            for sub in ["notes", "scans", "evidence", "reports"] {
                util::ensure_dir(&dir.join(sub))?;
            }
            let meta = Json::obj(vec![
                ("name", Json::str(&name)),
                ("owner", Json::str(&shell.user)),
                ("created", Json::Num(util::now_unix().to_string())),
                ("description", Json::str("")),
            ]);
            util::write_atomic(&dir.join("APex.json"), &meta.pretty())?;
            shell.config.last_workspace = name.clone();
            shell.workspace = Some(name.clone());
            shell.config.save()?;
            println!("Workspace created: {} ({})", name, dir.display());
            Ok(())
        }
        "use" | "switch" => {
            let name = first_positional(&args[1..], &[]).ok_or_else(|| "Missing name. Usage: workspace use <name>".to_string())?;
            let dir = workspaces_dir().join(&name);
            if !dir.is_dir() {
                return Err(format!("Workspace '{}' does not exist.", name));
            }
            shell.workspace = Some(name.clone());
            shell.config.last_workspace = name.clone();
            shell.config.save()?;
            println!("Active workspace: {}", name);
            Ok(())
        }
        "remove" | "delete" | "rm" => {
            require_admin(shell, "workspace remove")?;
            let name = first_positional(&args[1..], &[]).ok_or_else(|| "Missing name. Usage: workspace remove <name>".to_string())?;
            valid_name(&name, "Workspace")?;
            let dir = workspaces_dir().join(&name);
            if !dir.is_dir() {
                return Err(format!("Workspace '{}' does not exist.", name));
            }
            fs::remove_dir_all(&dir).map_err(|e| format!("Failed to remove workspace '{}': {}", name, e))?;
            if shell.workspace.as_deref() == Some(name.as_str()) {
                shell.workspace = None;
            }
            if shell.config.last_workspace == name {
                shell.config.last_workspace.clear();
                let _ = shell.config.save();
            }
            println!("Workspace removed: {}", name);
            Ok(())
        }
        "info" | "show" => {
            let name = first_positional(&args[1..], &[]).unwrap_or_else(|| {
                shell.workspace.clone().unwrap_or_else(|| shell.config.last_workspace.clone())
            });
            if name.is_empty() {
                println!("No active workspace. Use 'workspace create <name>' or 'workspace use <name>'.");
                return Ok(());
            }
            let dir = workspaces_dir().join(&name);
            if !dir.is_dir() {
                return Err(format!("Workspace '{}' does not exist.", name));
            }
            println!("Workspace: {}", name);
            println!("Path: {}", dir.display());
            if let Ok(text) = fs::read_to_string(dir.join("APex.json")) {
                if let Ok(j) = Json::parse(&text) {
                    if let Some(o) = j.get("owner").and_then(|v| v.as_str()) {
                        println!("Owner: {}", o);
                    }
                    if let Some(c) = j.get("created").and_then(|v| v.as_u64()) {
                        println!("Created: {}", util::format_time(c));
                    }
                }
            }
            for sub in ["notes", "scans", "evidence", "reports"] {
                let count = util::walk_files(&dir.join(sub), 10_000).len();
                println!("  {:<10} {} files", sub, count);
            }
            Ok(())
        }
        other => Err(format!("Unknown workspace option '{}'. Run 'workspace' for usage.", other)),
    }
}





fn profiles_dir() -> PathBuf {
    util::data_dir().join("profiles")
}

fn active_profile_path() -> PathBuf {
    profiles_dir().join("active.txt")
}

fn ensure_default_profile() -> Result<(), String> {
    util::ensure_dir(&profiles_dir())?;
    let def = profiles_dir().join("default.json");
    if !def.exists() {
        let j = Json::obj(vec![
            ("name", Json::str("default")),
            ("description", Json::str("Default testing profile")),
            ("target", Json::str("")),
            ("created", Json::Num(util::now_unix().to_string())),
        ]);
        util::write_atomic(&def, &j.pretty())?;
    }
    if !active_profile_path().exists() {
        let _ = fs::write(active_profile_path(), "default\n");
    }
    Ok(())
}

fn active_profile() -> String {
    fs::read_to_string(active_profile_path())
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "default".to_string())
}

fn profile_names() -> Result<Vec<String>, String> {
    ensure_default_profile()?;
    let mut names: Vec<String> = fs::read_dir(profiles_dir())
        .map_err(|e| format!("Failed to read profiles: {}", e))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
        .filter_map(|p| p.file_stem().and_then(|s| s.to_str()).map(|s| s.to_string()))
        .collect();
    names.sort();
    Ok(names)
}

pub fn c_profiles(_shell: &mut Shell, args: &[String]) -> Result<(), String> {
    ensure_default_profile()?;
    let sub = args.first().map(|s| s.to_ascii_lowercase()).unwrap_or_else(|| "list".to_string());
    match sub.as_str() {
        "list" | "ls" => {
            let active = active_profile();
            let names = profile_names()?;
            println!("Profiles ({}):", names.len());
            for n in names {
                let path = profiles_dir().join(format!("{}.json", n));
                let j = Json::parse(&fs::read_to_string(&path).unwrap_or_default()).unwrap_or(Json::Null);
                let desc = j.get("description").and_then(|v| v.as_str()).unwrap_or("");
                let target = j.get("target").and_then(|v| v.as_str()).unwrap_or("");
                println!(
                    "  {:<16} {}{}{}",
                    n,
                    if n == active { "* " } else { "  " },
                    if target.is_empty() { String::new() } else { format!("target={} ", target) },
                    desc
                );
            }
            println!("Active profile: {}", active);
            Ok(())
        }
        "current" | "active" => {
            let active = active_profile();
            println!("Active profile: {}", active);
            Ok(())
        }
        "create" | "new" => {
            let name = args.get(1).ok_or_else(|| "Missing name. Usage: profiles create <name> [description...]".to_string())?;
            let name_l = name.to_ascii_lowercase();
            valid_name(name, "Profile")?;
            let path = profiles_dir().join(format!("{}.json", name_l));
            if path.exists() {
                return Err(format!("Profile '{}' already exists.", name_l));
            }
            let description = if args.len() > 2 { args[2..].join(" ") } else { String::new() };
            let j = Json::obj(vec![
                ("name", Json::str(&name_l)),
                ("description", Json::str(description)),
                ("target", Json::str("")),
                ("created", Json::Num(util::now_unix().to_string())),
            ]);
            util::write_atomic(&path, &j.pretty())?;
            println!("Profile created: {}", name_l);
            Ok(())
        }
        "use" | "set" => {
            let name = args.get(1).ok_or_else(|| "Missing name. Usage: profiles use <name>".to_string())?.to_ascii_lowercase();
            if !profiles_dir().join(format!("{}.json", name)).is_file() {
                return Err(format!("Profile '{}' does not exist.", name));
            }
            fs::write(active_profile_path(), format!("{}\n", name))
                .map_err(|e| format!("Failed to set active profile: {}", e))?;
            println!("Active profile: {}", name);
            Ok(())
        }
        "show" | "info" => {
            let name = args.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_else(active_profile);
            let path = profiles_dir().join(format!("{}.json", name));
            if !path.is_file() {
                return Err(format!("Profile '{}' does not exist.", name));
            }
            let text = fs::read_to_string(&path).map_err(|e| format!("Failed to read profile: {}", e))?;
            let j = Json::parse(&text).map_err(|e| format!("Invalid profile JSON: {}", e))?;
            println!("{}", j.pretty());
            Ok(())
        }
        "delete" | "remove" | "rm" => {
            let name = args.get(1).ok_or_else(|| "Missing name. Usage: profiles delete <name>".to_string())?.to_ascii_lowercase();
            if name == "default" {
                return Err("The default profile cannot be deleted.".into());
            }
            if active_profile() == name {
                return Err("Cannot delete the active profile. Switch profiles first.".into());
            }
            let path = profiles_dir().join(format!("{}.json", name));
            if !path.is_file() {
                return Err(format!("Profile '{}' does not exist.", name));
            }
            fs::remove_file(&path).map_err(|e| format!("Failed to delete profile: {}", e))?;
            println!("Profile deleted: {}", name);
            Ok(())
        }
        other => Err(format!("Unknown profiles option '{}'. Use list|create|use|show|delete|current.", other)),
    }
}





fn plugins_dir() -> PathBuf {
    util::data_dir().join("plugins")
}

fn enabled_plugins_path() -> PathBuf {
    plugins_dir().join("enabled.txt")
}

fn enabled_plugins() -> BTreeSet<String> {
    fs::read_to_string(enabled_plugins_path())
        .map(|t| t.lines().map(|l| l.trim().to_ascii_lowercase()).filter(|l| !l.is_empty()).collect())
        .unwrap_or_default()
}

fn save_enabled(set: &BTreeSet<String>) -> Result<(), String> {
    util::ensure_dir(&plugins_dir())?;
    let body: String = set.iter().map(|s| format!("{}\n", s)).collect();
    fs::write(enabled_plugins_path(), body).map_err(|e| format!("Failed to save plugin state: {}", e))
}

fn plugin_names() -> Vec<String> {
    let Ok(rd) = fs::read_dir(plugins_dir()) else { return Vec::new() };
    let mut names: Vec<String> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
        .filter_map(|p| p.file_stem().and_then(|s| s.to_str()).map(|s| s.to_string()))
        .collect();
    names.sort();
    names
}

fn load_plugin(name: &str) -> Result<Json, String> {
    let path = plugins_dir().join(format!("{}.json", name));
    if !path.is_file() {
        return Err(format!("Plugin '{}' does not exist.", name));
    }
    let text = fs::read_to_string(&path).map_err(|e| format!("Failed to read plugin: {}", e))?;
    Json::parse(&text).map_err(|e| format!("Invalid plugin JSON: {}", e))
}

pub fn c_plugins(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    util::ensure_dir(&plugins_dir())?;
    let sub = args.first().map(|s| s.to_ascii_lowercase()).unwrap_or_else(|| "list".to_string());
    let enabled = enabled_plugins();
    match sub.as_str() {
        "list" | "ls" => {
            let names = plugin_names();
            if names.is_empty() {
                println!("No plugins installed. Create one with 'APex plugins template <name>'.");
            } else {
                println!("Plugins ({}):", names.len());
                for n in names {
                    let j = load_plugin(&n).unwrap_or(Json::Null);
                    let desc = j.get("description").and_then(|v| v.as_str()).unwrap_or("(no description)");
                    println!(
                        "  {:<18} {:<8} {}",
                        n,
                        if enabled.contains(&n.to_ascii_lowercase()) { "enabled" } else { "disabled" },
                        desc
                    );
                }
            }
            println!("Plugins directory: {}", plugins_dir().display());
            Ok(())
        }
        "info" | "show" => {
            let name = args.get(1).ok_or_else(|| "Missing plugin name. Usage: plugins info <name>".to_string())?.to_ascii_lowercase();
            let j = load_plugin(&name)?;
            println!("Plugin: {}", name);
            println!("Enabled: {}", enabled.contains(&name));
            println!("{}", j.pretty());
            Ok(())
        }
        "template" | "new" => {
            require_admin(shell, "plugins template")?;
            let name = args.get(1).ok_or_else(|| "Missing plugin name. Usage: plugins template <name>".to_string())?;
            valid_name(name, "Plugin")?;
            let name_l = name.to_ascii_lowercase();
            let path = plugins_dir().join(format!("{}.json", name_l));
            if path.exists() {
                return Err(format!("Plugin '{}' already exists.", name_l));
            }
            let j = Json::obj(vec![
                ("name", Json::str(&name_l)),
                ("description", Json::str("Describe what this plugin does")),
                ("command", Json::str("Write-Output 'Plugin executed.'")),
                ("author", Json::str(&shell.user)),
                ("created", Json::Num(util::now_unix().to_string())),
            ]);
            util::write_atomic(&path, &j.pretty())?;
            println!("Plugin template created: {}", path.display());
            Ok(())
        }
        "enable" => {
            require_admin(shell, "plugins enable")?;
            let name = args.get(1).ok_or_else(|| "Missing plugin name. Usage: plugins enable <name>".to_string())?.to_ascii_lowercase();
            load_plugin(&name)?;
            let mut set = enabled;
            set.insert(name.clone());
            save_enabled(&set)?;
            println!("Plugin enabled: {}", name);
            Ok(())
        }
        "disable" => {
            require_admin(shell, "plugins disable")?;
            let name = args.get(1).ok_or_else(|| "Missing plugin name. Usage: plugins disable <name>".to_string())?.to_ascii_lowercase();
            load_plugin(&name)?;
            let mut set = enabled;
            set.remove(&name);
            save_enabled(&set)?;
            println!("Plugin disabled: {}", name);
            Ok(())
        }
        "run" | "exec" => {
            require_admin(shell, "plugins run")?;
            let name = args.get(1).ok_or_else(|| "Missing plugin name. Usage: plugins run <name>".to_string())?.to_ascii_lowercase();
            let j = load_plugin(&name)?;
            if !enabled.contains(&name) {
                return Err(format!("Plugin '{}' is disabled. Enable it with 'APex plugins enable {}'.", name, name));
            }
            let command = j
                .get("command")
                .and_then(|v| v.as_str())
                .ok_or_else(|| format!("Plugin '{}' has no 'command' field.", name))?;
            let out = util::powershell(command)?;
            util::print_block(&out);
            Ok(())
        }
        other => Err(format!("Unknown plugins option '{}'. Use list|info|template|enable|disable|run.", other)),
    }
}





pub fn c_permissions(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let sub = args.first().map(|s| s.to_ascii_lowercase()).unwrap_or_else(|| "audit".to_string());
    match sub.as_str() {
        "audit" | "list" => util::ps_print(r##"
"Local user accounts:"
Get-LocalUser -ErrorAction SilentlyContinue | Select-Object Name, Enabled, @{n='LastLogon';e={ if ($_.LastLogon) { $_.LastLogon.ToString('yyyy-MM-dd HH:mm') } else { 'never' } }}, PasswordRequired | Format-Table -AutoSize | Out-String -Width 160
""
"Administrators group members:"
Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Select-Object Name, ObjectClass, PrincipalSource | Format-Table -AutoSize | Out-String -Width 160
$svc = @(Get-CimInstance Win32_Service | Where-Object { $_.StartName -match 'LocalSystem|SYSTEM' })
"Services running as SYSTEM: " + $svc.Count
$uac = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue).EnableLUA
"UAC enabled: " + $(if ($uac -eq 1) { 'yes' } else { 'no' })
$admins = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue)
"Admin members: " + $admins.Count
"##),
        "me" | "whoami" => {
            println!("APex user: {}", shell.user);
            println!("APex access: {}", shell.access);
            println!("Process user: {}", std::env::var("USERNAME").unwrap_or_default());
            println!("Shell admin: {}", shell.access >= Access::Admin);
            Ok(())
        }
        other => Err(format!("Unknown permissions option '{}'. Use 'permissions audit'.", other)),
    }
}





pub fn c_session(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let sub = args.first().map(|s| s.to_ascii_lowercase()).unwrap_or_else(|| "current".to_string());
    match sub.as_str() {
        "current" => {
            println!("Session: {}", shell.session_id);
            println!("User: {}", shell.user);
            println!("Access: {}", shell.access);
            println!("Started: {}", util::format_time(shell.started_unix));
            println!("Uptime: {}", util::format_duration(shell.uptime_secs()));
            println!("CWD: {}", shell.cwd.display());
            Ok(())
        }
        "list" | "ls" => {
            let sessions = state::load_sessions();
            if sessions.is_empty() {
                println!("No sessions recorded.");
                return Ok(());
            }
            println!("Sessions ({}):", sessions.len());
            println!(
                "  {:<22} {:<12} {:<7} {:<20} {:<20} {}",
                "ID", "USER", "ACCESS", "STARTED", "ENDED", "NOTE"
            );
            for s in sessions {
                let ended = s.ended.map(util::format_time).unwrap_or_else(|| "active".to_string());
                println!(
                    "  {:<22} {:<12} {:<7} {:<20} {:<20} {}",
                    s.id,
                    util::truncate_chars(&s.user, 12),
                    s.access.as_str(),
                    util::format_time(s.started),
                    ended,
                    s.note
                );
            }
            Ok(())
        }
        "show" | "info" => {
            let id = args.get(1).ok_or_else(|| "Missing session id. Usage: session show <id>".to_string())?;
            let sessions = state::load_sessions();
            let Some(s) = sessions.iter().find(|s| s.id == *id || s.id.starts_with(id.as_str())) else {
                return Err(format!("Session '{}' was not found.", id));
            };
            println!("Session: {}", s.id);
            println!("User: {}", s.user);
            println!("Access: {}", s.access);
            println!("Started: {}", util::format_time(s.started));
            println!("Ended: {}", s.ended.map(util::format_time).unwrap_or_else(|| "active".to_string()));
            println!("CWD: {}", s.cwd);
            println!("Note: {}", if s.note.is_empty() { "(none)" } else { &s.note });
            Ok(())
        }
        "note" => {
            if args.len() < 2 {
                return Err("Missing note text. Usage: session note <text...>".into());
            }
            let text = args[1..].join(" ");
            let id = shell.session_id.clone();
            state::update_session(&id, |s| s.note = text.clone());
            println!("Session note updated.");
            Ok(())
        }
        "purge" | "clean" => {
            require_admin(shell, "session purge")?;
            let mut sessions = state::load_sessions();
            let before = sessions.len();
            let now = util::now_unix();
            sessions.retain(|s| s.id == shell.session_id || (s.ended.is_none() && now.saturating_sub(s.started) < 86_400));
            let removed = before - sessions.len();
            state::save_sessions(&sessions)?;
            println!("Sessions purged: {} removed, {} kept.", removed, sessions.len());
            Ok(())
        }
        other => Err(format!("Unknown session option '{}'. Use current|list|show|note|purge.", other)),
    }
}





fn resolve_log(name: &str) -> Result<PathBuf, String> {
    if Path::new(name).file_name().and_then(|s| s.to_str()) != Some(name) || name.contains("..") {
        return Err("Invalid log name.".into());
    }
    let path = util::logs_dir().join(name);
    if !path.is_file() {
        return Err(format!("Log '{}' does not exist. Run 'APex logs' to list logs.", name));
    }
    Ok(path)
}

pub fn c_logs(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let sub = args.first().map(|s| s.to_ascii_lowercase()).unwrap_or_else(|| "list".to_string());
    match sub.as_str() {
        "list" | "ls" => {
            println!("Log directory: {}", util::logs_dir().display());
            let mut files: Vec<PathBuf> = fs::read_dir(util::logs_dir())
                .map(|rd| rd.flatten().map(|e| e.path()).filter(|p| p.is_file()).collect())
                .unwrap_or_default();
            files.sort();
            if files.is_empty() {
                println!("No log files yet.");
            }
            for f in files {
                let meta = fs::metadata(&f).ok();
                println!(
                    "  {:<16} {:>10}  {:>6} lines  modified {}",
                    f.file_name().and_then(|s| s.to_str()).unwrap_or("?"),
                    util::human_size(meta.as_ref().map(|m| m.len()).unwrap_or(0)),
                    util::count_lines(&f),
                    meta.and_then(|m| m.modified().ok()).map(util::format_system_time).unwrap_or_default()
                );
            }
            Ok(())
        }
        "path" => {
            println!("{}", util::logs_dir().display());
            Ok(())
        }
        "show" | "tail" | "view" => {
            let name = args.get(1).cloned().unwrap_or_else(|| "APex.log".to_string());
            let n: usize = args.get(2).and_then(|v| v.parse().ok()).unwrap_or(50).clamp(1, 5000);
            let path = resolve_log(&name)?;
            let lines = util::tail_lines(&path, n);
            if lines.is_empty() {
                println!("(log is empty)");
            } else {
                for l in lines {
                    println!("{}", l);
                }
            }
            Ok(())
        }
        "clear" => {
            require_admin(shell, "logs clear")?;
            let target = args.get(1).ok_or_else(|| "Missing log name or 'all'. Usage: logs clear <name|all>".to_string())?;
            if target.eq_ignore_ascii_case("all") {
                let mut cleared = 0;
                if let Ok(rd) = fs::read_dir(util::logs_dir()) {
                    for e in rd.flatten() {
                        let p = e.path();
                        if p.is_file() && fs::write(&p, "").is_ok() {
                            cleared += 1;
                        }
                    }
                }
                println!("Logs cleared: {}.", cleared);
            } else {
                let path = resolve_log(target)?;
                fs::write(&path, "").map_err(|e| format!("Failed to clear log: {}", e))?;
                println!("Log cleared: {}", target);
            }
            Ok(())
        }
        other => Err(format!("Unknown logs option '{}'. Use list|show|path|clear.", other)),
    }
}





pub fn c_environment(shell: &mut Shell, _args: &[String]) -> Result<(), String> {
    let base = util::data_dir();
    println!("APex v{}", util::version());
    println!("Data directory: {}", base.display());
    println!("  user.json:   {}", if state::user_db_path().is_file() { "present" } else { "missing" });
    println!("  config.json: {}", if state::config_path().is_file() { "present" } else { "default" });
    println!("  logs:        {}", util::logs_dir().display());
    println!("  workspaces:  {}", workspaces_dir().display());
    println!("  profiles:    {} (active: {})", profiles_dir().display(), active_profile());
    println!("  plugins:     {} ({} installed)", plugins_dir().display(), plugin_names().len());
    println!("  SecLists:    configured='{}' repository={}",
        if shell.config.seclists_dir.is_empty() { "(auto)" } else { &shell.config.seclists_dir },
        match crate::tools::find_repo(&shell.config.seclists_dir) { Some(p) => p.display().to_string(), None => "not installed".into() }
    );
    println!("  commands:    {} registered", registry().len());
    println!("Settings: completion={} log_commands={} default_port={} aliases={}",
        shell.config.completion, shell.config.log_commands, shell.config.default_port, shell.config.aliases.len());
    println!("Environment variables:");
    for key in ["APEX_HOME", "LOCALAPPDATA", "USERPROFILE", "COMPUTERNAME", "USERNAME", "PATH"] {
        let value = std::env::var(key).unwrap_or_default();
        let shown = if key == "PATH" {
            format!("{} entries", std::env::split_paths(&value).count())
        } else {
            util::truncate_chars(&value, 100)
        };
        println!("  {}={}", key, shown);
    }
    println!("External tools and built-in engines:");
    for (label, found) in [
        ("powershell", util::which("powershell.exe").or_else(|| util::which("powershell"))),
        ("git", util::which("git")),
    ] {
        println!("  {:<12} {}", label, found.map(|p| p.display().to_string()).unwrap_or_else(|| "not found".into()));
    }
    println!("  {:<12} built-in (APex Brute-Force / hydra)", "Brute-Force");
    println!("  {:<12} built-in (APex Subdomain / gobuster / gotbuster)", "Subdomain");
    Ok(())
}





fn recovery_dir() -> PathBuf {
    util::data_dir().join("recovery")
}

fn recovery_sources() -> Vec<&'static str> {
    vec!["user.json", "config.json", "ports.json", "sessions.json", "history.txt"]
}

pub fn c_recovery(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let sub = args.first().map(|s| s.to_ascii_lowercase()).unwrap_or_else(|| "list".to_string());
    let base = util::data_dir();
    match sub.as_str() {
        "list" | "ls" | "status" => {
            println!("Recovery directory: {}", recovery_dir().display());
            let mut files: Vec<PathBuf> = fs::read_dir(recovery_dir())
                .map(|rd| rd.flatten().map(|e| e.path()).filter(|p| p.is_file()).collect())
                .unwrap_or_default();
            files.sort();
            if files.is_empty() {
                println!("No recovery points. Run 'APex recovery backup' to create one.");
            } else {
                for f in files {
                    println!(
                        "  {:<18} {:>10}  {}",
                        f.file_name().and_then(|s| s.to_str()).unwrap_or("?"),
                        util::human_size(fs::metadata(&f).map(|m| m.len()).unwrap_or(0)),
                        fs::metadata(&f).and_then(|m| m.modified()).map(util::format_system_time).unwrap_or_default()
                    );
                }
            }
            Ok(())
        }
        "backup" | "now" | "save" => {
            util::ensure_dir(&recovery_dir())?;
            let mut count = 0;
            for name in recovery_sources() {
                let src = base.join(name);
                if src.is_file() {
                    let dst = recovery_dir().join(name);
                    fs::copy(&src, &dst).map_err(|e| format!("Failed to back up '{}': {}", name, e))?;
                    count += 1;
                }
            }
            println!("Backup complete: {} files -> {}", count, recovery_dir().display());
            Ok(())
        }
        "restore" | "recover" => {
            let which = args.get(1).map(|s| s.to_ascii_lowercase());
            let mut names: Vec<String> = fs::read_dir(recovery_dir())
                .map(|rd| rd.flatten().map(|e| e.path()).filter(|p| p.is_file()).filter_map(|p| p.file_name().and_then(|s| s.to_str()).map(|s| s.to_string())).collect())
                .unwrap_or_default();
            names.sort();
            if names.is_empty() {
                return Err("No recovery points available. Run 'APex recovery backup' first.".into());
            }
            let targets: Vec<String> = match which.as_deref() {
                None | Some("all") => names,
                Some(name) => {
                    let found = names.iter().find(|n| n.eq_ignore_ascii_case(name)).cloned();
                    match found {
                        Some(n) => vec![n],
                        None => return Err(format!("Recovery point '{}' does not exist.", name)),
                    }
                }
            };
            let mut restored = 0;
            for name in targets {
                let src = recovery_dir().join(&name);
                let dst = base.join(&name);
                fs::copy(&src, &dst).map_err(|e| format!("Failed to restore '{}': {}", name, e))?;
                println!("Restored: {}", name);
                restored += 1;
            }
            println!("Restore complete: {} files. Reload shell or reconnect to apply.", restored);
            Ok(())
        }
        "clear" | "delete" => {
            require_admin(shell, "recovery clear")?;
            let mut removed = 0;
            if let Ok(rd) = fs::read_dir(recovery_dir()) {
                for e in rd.flatten() {
                    if e.path().is_file() && fs::remove_file(e.path()).is_ok() {
                        removed += 1;
                    }
                }
            }
            println!("Recovery points cleared: {}.", removed);
            Ok(())
        }
        other => Err(format!("Unknown recovery option '{}'. Use list|backup|restore|clear.", other)),
    }
}





pub fn c_selftest(_shell: &mut Shell, _args: &[String]) -> Result<(), String> {
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut check = |name: &str, ok: bool, detail: &str| {
        if ok {
            passed += 1;
            println!("  [PASS] {:<28} {}", name, detail);
        } else {
            failed += 1;
            println!("  [FAIL] {:<28} {}", name, detail);
        }
    };

    let probe = util::data_dir().join(format!("tmp/selftest-{}.tmp", std::process::id()));
    let write_ok = fs::write(&probe, b"APex-selftest").is_ok()
        && fs::read(&probe).map(|b| b == b"APex-selftest").unwrap_or(false);
    let _ = fs::remove_file(&probe);
    check("data directory writable", write_ok, &util::data_dir().display().to_string());

    let json_ok = match Json::parse(r#"{"a":[1,true,null,"x"],"b":{"c":2}}"#) {
        Ok(j) => Json::parse(&j.compact()).ok() == Some(j),
        Err(_) => false,
    };
    check("json parser", json_ok, "parse and compact roundtrip");

    let sha_ok = crypto::sha256_hex(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    check("sha256", sha_ok, "known test vector");
    let sha1_ok = crypto::sha1_hex(b"abc") == "a9993e364706816aba3e25717850c26c9cd0d89d";
    check("sha1", sha1_ok, "known test vector");
    let md5_ok = crypto::md5_hex(b"abc") == "900150983cd24fb0d6963f7d28e17f72";
    check("md5", md5_ok, "known test vector");
    let b64_ok = crypto::base64_encode(b"APex") == "QVBleA==";
    check("base64", b64_ok, "known test vector");

    let cfg_ok = state::Config::load_result().is_ok();
    check("config readable", cfg_ok, &state::config_path().display().to_string());

    let db = state::load_users();
    let builtin_ok = db.users.iter().any(|u| u.builtin && u.role == Access::Kernel && state::authenticate(&db, state::BUILTIN_USER, state::BUILTIN_PASSWORD).is_some());
    check("user database", builtin_ok, &state::user_db_path().display().to_string());

    let dirs_ok = util::logs_dir().is_dir() && workspaces_dir().is_dir();
    check("data directories", dirs_ok, "logs and workspaces present");

    let history_ok = fs::read_to_string(state::history_path()).is_ok() || !state::history_path().exists();
    check("history readable", history_ok, &state::history_path().display().to_string());

    let reg = registry();
    let count_ok = reg.len() >= 100;
    check("command count >= 100", count_ok, &format!("{} registered", reg.len()));

    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut dup = false;
    for c in reg {
        for n in std::iter::once(c.name).chain(c.aliases.iter().copied()) {
            if !seen.insert(n.to_ascii_lowercase()) {
                dup = true;
            }
        }
    }
    check("command names unique", !dup, "names and aliases");

    let meta_ok = reg.iter().all(|c| !c.usage.trim().is_empty() && !c.description.trim().is_empty() && !c.category.trim().is_empty());
    check("command metadata", meta_ok, "usage, description and category set");

    let blocked_ok = ["sudo", "su", "runas", "elevate", "doas"].iter().all(|n| lookup(n).is_none());
    check("no privilege escalation verbs", blocked_ok, "sudo/su/runas/elevate/doas not registered");

    let (ps_ok, ps_detail) = if cfg!(windows) {
        (
            util::powershell("'ok'").map(|s| s.trim() == "ok").unwrap_or(false),
            "EncodedCommand execution",
        )
    } else {
        (true, "not required on this platform")
    };
    check("powershell available", ps_ok, ps_detail);

    println!();
    println!("Selftest: {} passed, {} failed.", passed, failed);
    if failed > 0 {
        Err(format!("Selftest failed: {} check(s) failed.", failed))
    } else {
        Ok(())
    }
}





fn integrity_dir() -> PathBuf {
    util::data_dir().join("integrity")
}

fn manifest_path() -> PathBuf {
    integrity_dir().join("manifest.json")
}

fn integrity_targets() -> Vec<PathBuf> {
    let base = util::data_dir();
    let mut files = Vec::new();
    for name in ["user.json", "config.json"] {
        let p = base.join(name);
        if p.is_file() {
            files.push(p);
        }
    }
    let bundled = base.join("seclists").join("bundled");
    for (name, _) in [("directories.txt", 0), ("usernames.txt", 0), ("passwords.txt", 0), ("subdomains.txt", 0)] {
        let p = bundled.join(name);
        if p.is_file() {
            files.push(p);
        }
    }
    files
}

fn rel_to_base(path: &Path) -> String {
    path.strip_prefix(util::data_dir())
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn manifest_entry(path: &Path) -> Result<(String, Json), String> {
    let meta = fs::metadata(path).map_err(|e| format!("Failed to stat '{}': {}", path.display(), e))?;
    let hash = util::hash_file(path, "sha256")?;
    let entry = Json::obj(vec![
        ("size", Json::Num(meta.len().to_string())),
        ("sha256", Json::str(hash)),
    ]);
    Ok((rel_to_base(path), entry))
}

pub fn c_integrity(_shell: &mut Shell, args: &[String]) -> Result<(), String> {
    util::ensure_dir(&integrity_dir())?;
    let sub = args.first().map(|s| s.to_ascii_lowercase()).unwrap_or_else(|| "verify".to_string());
    match sub.as_str() {
        "create" | "baseline" | "init" => {
            let targets = integrity_targets();
            if targets.is_empty() {
                return Err("No state files found to record. Log in and configure APex first.".into());
            }
            let mut files = Vec::new();
            for p in &targets {
                let (rel, mut entry) = manifest_entry(p)?;
                entry.set("path", Json::str(&rel));
                files.push(entry);
            }
            let root = Json::obj(vec![
                ("created", Json::Num(util::now_unix().to_string())),
                ("files", Json::Arr(files)),
            ]);
            util::write_atomic(&manifest_path(), &root.pretty())?;
            println!("Integrity baseline created: {} files recorded.", targets.len());
            println!("Manifest: {}", manifest_path().display());
            Ok(())
        }
        "verify" | "status" | "check" => {
            if !manifest_path().is_file() {
                return Err("No integrity baseline exists. Run 'APex integrity create' first.".into());
            }
            let text = fs::read_to_string(manifest_path()).map_err(|e| format!("Failed to read manifest: {}", e))?;
            let root = Json::parse(&text).map_err(|e| format!("Invalid manifest: {}", e))?;
            let files = root.get("files").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let base = util::data_dir();
            let (mut ok, mut changed, mut missing) = (0usize, 0usize, 0usize);
            let mut issues: Vec<(String, String)> = Vec::new();
            for entry in &files {
                let rel = entry.get("path").and_then(|v| v.as_str()).unwrap_or("");
                let expected_size = entry.get("size").and_then(|v| v.as_u64()).unwrap_or(u64::MAX);
                let expected_hash = entry.get("sha256").and_then(|v| v.as_str()).unwrap_or("");
                let path = base.join(rel);
                if !path.is_file() {
                    missing += 1;
                    println!("  MISSING  {}", rel);
                    issues.push((rel.to_string(), "missing".into()));
                    continue;
                }
                let actual_size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                let actual_hash = util::hash_file(&path, "sha256").unwrap_or_default();
                if actual_size == expected_size && actual_hash == expected_hash {
                    ok += 1;
                } else {
                    changed += 1;
                    println!("  CHANGED  {}", rel);
                    issues.push((rel.to_string(), "changed".into()));
                }
            }
            println!();
            println!(
                "Integrity: {} ok, {} changed, {} missing ({} tracked files).",
                ok, changed, missing, files.len()
            );
            if issues.is_empty() {
                println!("Status: OK");
                Ok(())
            } else {
                Err(format!("Integrity verification failed: {} file(s) differ from the baseline.", issues.len()))
            }
        }
        other => Err(format!("Unknown integrity option '{}'. Use create|verify|status.", other)),
    }
}





fn sandbox_root() -> PathBuf {
    util::data_dir().join("sandboxes")
}

fn load_sandbox_meta(dir: &Path) -> Option<Json> {
    let text = fs::read_to_string(dir.join("APex.json")).ok()?;
    Json::parse(&text).ok()
}

pub fn c_status(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    if looks_like_help(args) {
        println!("Usage: APex status");
        println!("Displays APex version, user, active workspace/profile and subsystem summary.");
        return Ok(());
    }
    let base = util::data_dir();
    println!("APex v{} status", util::version());
    println!("---------------------");
    println!("User:            {} ({})", shell.user, shell.access);
    println!(
        "Session:         {} (up {})",
        shell.session_id,
        util::format_duration(shell.uptime_secs())
    );
    println!("Data directory:  {}", base.display());
    println!("Commands:        {} registered", registry().len());
    let ws = fs::read_dir(workspaces_dir())
        .map(|rd| rd.flatten().filter(|e| e.path().is_dir()).count())
        .unwrap_or(0);
    println!(
        "Workspaces:      {}{}",
        ws,
        shell
            .workspace
            .as_ref()
            .map(|w| format!(" (active: {})", w))
            .unwrap_or_default()
    );
    println!(
        "Profile:         {} ({} total)",
        active_profile(),
        profile_names().map(|p| p.len()).unwrap_or(0)
    );
    println!(
        "Plugins:         {} installed, {} enabled",
        plugin_names().len(),
        enabled_plugins().len()
    );
    let ps = crate::ports::load_state();
    let port_line = if ps.active_port == 0 {
        "no active port".to_string()
    } else {
        format!("active port {}", ps.active_port)
    };
    let listen_line = if ps.last_listen_port == 0 {
        "no recent listener".to_string()
    } else {
        format!("last listener {}:{}", ps.last_listen_ip, ps.last_listen_port)
    };
    println!("Ports:           {}, {}", port_line, listen_line);
    let sessions = state::load_sessions();
    let active_sessions = sessions.iter().filter(|s| s.ended.is_none()).count();
    println!(
        "Sessions:        {} recorded, {} active",
        sessions.len(),
        active_sessions
    );
    println!(
        "Integrity:       {}",
        if manifest_path().is_file() {
            "baseline present"
        } else {
            "no baseline recorded"
        }
    );
    let log_path = util::logs_dir().join("APex.log");
    println!("Activity log:    {} line(s)", util::count_lines(&log_path));
    let recovery_points = fs::read_dir(recovery_dir())
        .map(|rd| rd.flatten().filter(|e| e.path().is_file()).count())
        .unwrap_or(0);
    println!("Recovery points: {}", recovery_points);
    Ok(())
}

pub fn c_apex_version(_shell: &mut Shell, args: &[String]) -> Result<(), String> {
    if looks_like_help(args) {
        println!("Usage: APex version");
        println!("Displays APex version and build information.");
        return Ok(());
    }
    println!("APex v{}", util::version());
    println!("Product: APex command shell");
    println!("Platform: {} / {}", std::env::consts::OS, std::env::consts::ARCH);
    println!("Data directory: {}", util::data_dir().display());
    println!("Registered commands: {}", registry().len());
    Ok(())
}

pub fn c_apex_modules(_shell: &mut Shell, args: &[String]) -> Result<(), String> {
    if looks_like_help(args) {
        println!("Usage: APex modules");
        println!("Lists the modules (command categories) loaded in this build.");
        return Ok(());
    }
    let mut map: std::collections::BTreeMap<&'static str, usize> = std::collections::BTreeMap::new();
    for c in registry() {
        *map.entry(c.category).or_insert(0) += 1;
    }
    println!("Loaded modules (command categories):");
    for (cat, count) in &map {
        println!("  {:<26} {} command(s)", cat, count);
    }
    println!();
    println!("Modules: {} | Commands: {}", map.len(), registry().len());
    Ok(())
}

pub fn c_apex_doctor(_shell: &mut Shell, args: &[String]) -> Result<(), String> {
    if looks_like_help(args) {
        println!("Usage: APex doctor");
        println!("Checks the APex installation and reports OK / WARN / FAIL for each component.");
        return Ok(());
    }
    let mut ok = 0usize;
    let mut warn = 0usize;
    let mut problems = 0usize;
    macro_rules! ok_check {
        ($name:expr, $detail:expr) => {{
            ok += 1;
            println!("  [OK]   {:<24} {}", $name, $detail);
        }};
    }
    macro_rules! warn_check {
        ($name:expr, $detail:expr) => {{
            warn += 1;
            println!("  [WARN] {:<24} {}", $name, $detail);
        }};
    }
    macro_rules! problem_check {
        ($name:expr, $detail:expr) => {{
            problems += 1;
            println!("  [FAIL] {:<24} {}", $name, $detail);
        }};
    }
    println!("APex doctor");
    println!("-----------");
    let base = util::data_dir();
    let probe = base.join("tmp").join(format!("doctor-{}.tmp", std::process::id()));
    let write_ok = fs::create_dir_all(base.join("tmp")).is_ok() && fs::write(&probe, b"doctor").is_ok();
    let _ = fs::remove_file(&probe);
    if write_ok {
        ok_check!("data directory", format!("writable ({})", base.display()));
    } else {
        problem_check!("data directory", format!("not writable ({})", base.display()));
    }
    let mut missing_dirs: Vec<&str> = Vec::new();
    for sub in ["logs", "workspaces", "profiles", "recovery", "integrity", "plugins"] {
        if !base.join(sub).is_dir() {
            missing_dirs.push(sub);
        }
    }
    if missing_dirs.is_empty() {
        ok_check!("data directories", "logs, workspaces, profiles, recovery, integrity, plugins");
    } else {
        warn_check!(
            "data directories",
            format!("missing {} (recreated on demand)", missing_dirs.join(", "))
        );
    }
    match state::Config::load_result() {
        Ok(cfg) => {
            if cfg.default_port == 0 {
                problem_check!("config", "default_port is 0; run 'config reset'");
            } else {
                ok_check!(
                    "config",
                    format!(
                        "valid (default_port={}, aliases={}, completion={})",
                        cfg.default_port,
                        cfg.aliases.len(),
                        cfg.completion
                    )
                );
            }
        }
        Err(e) => problem_check!("config", e),
    }
    let db = state::load_users();
    let builtin_ok = db.users.iter().any(|u| {
        u.builtin
            && u.role == Access::Kernel
            && state::authenticate(&db, state::BUILTIN_USER, state::BUILTIN_PASSWORD).is_some()
    });
    if builtin_ok {
        ok_check!(
            "user database",
            format!("{} account(s); built-in account present", db.users.len())
        );
    } else {
        problem_check!("user database", "built-in account missing or modified");
    }
    let reg = registry();
    let mut seen = BTreeSet::new();
    let mut dup = false;
    for c in reg {
        for n in std::iter::once(c.name).chain(c.aliases.iter().copied()) {
            if !seen.insert(n.to_ascii_lowercase()) {
                dup = true;
            }
        }
    }
    if dup {
        problem_check!("command registry", "duplicate command names or aliases");
    } else if reg.len() >= 100 {
        ok_check!("command registry", format!("{} commands, names unique", reg.len()));
    } else {
        problem_check!("command registry", format!("only {} commands registered", reg.len()));
    }
    let ps_ok = util::powershell("'ok'").map(|o| o.trim() == "ok").unwrap_or(false);
    if ps_ok {
        ok_check!("powershell", "available");
    } else {
        problem_check!("powershell", "unavailable; system commands will fail");
    }
    if state::history_path().exists() {
        ok_check!("history", state::history_path().display().to_string());
    } else {
        warn_check!("history", "not created yet");
    }
    let ports_path = base.join("ports.json");
    if ports_path.exists() {
        match fs::read_to_string(&ports_path)
            .ok()
            .and_then(|t| Json::parse(&t).ok())
        {
            Some(_) => ok_check!("ports.json", "valid"),
            None => problem_check!("ports.json", "invalid JSON (run 'APex Ports reset')"),
        }
    } else {
        ok_check!("ports.json", "defaults (no state file yet)");
    }
    let bundled = base.join("seclists").join("bundled").join("directories.txt");
    if bundled.is_file() {
        ok_check!("seclists bundle", "present");
    } else {
        warn_check!("seclists bundle", "not created yet; run 'selftest' to create the bundled lists");
    }
    if manifest_path().is_file() {
        ok_check!("integrity baseline", manifest_path().display().to_string());
    } else {
        warn_check!("integrity baseline", "not created; run 'APex integrity create'");
    }
    println!();
    println!("Doctor: {} ok, {} warning(s), {} problem(s).", ok, warn, problems);
    if problems > 0 {
        Err(format!("APex doctor found {} problem(s).", problems))
    } else {
        println!("Result: installation is healthy.");
        Ok(())
    }
}

pub fn c_apex_audit(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    if looks_like_help(args) {
        println!("Usage: APex audit [N]");
        println!("Lists the most recent privileged activity entries from the activity log.");
        return Ok(());
    }
    require_admin(shell, "APex audit")?;
    let count: usize = match args.first() {
        Some(v) => v.parse().map_err(|_| "Invalid count. Usage: APex audit [N]".to_string())?,
        None => 20,
    }
    .clamp(1, 500);
    let log_path = util::logs_dir().join("APex.log");
    println!("Privileged activity audit");
    println!("-------------------------");
    if !log_path.is_file() {
        println!("No activity log found at {}.", log_path.display());
        return Ok(());
    }
    let lines = util::tail_lines(&log_path, 5000);
    let admin_events = lines.iter().filter(|l| l.contains("[admin]")).count();
    let kernel_events = lines.iter().filter(|l| l.contains("[kernel]")).count();
    let privileged: Vec<&String> = lines
        .iter()
        .filter(|l| l.contains("[admin]") || l.contains("[kernel]"))
        .collect();
    println!("Activity log: {}", log_path.display());
    println!("Entries scanned: {} | admin: {} | kernel: {}", lines.len(), admin_events, kernel_events);
    println!();
    if privileged.is_empty() {
        println!("No privileged activity recorded in the scanned window.");
        return Ok(());
    }
    let shown: Vec<&&String> = privileged.iter().rev().take(count).collect();
    println!("Most recent privileged entries ({} of {}):", shown.len(), privileged.len());
    for l in shown.iter().rev() {
        println!("  {}", l);
    }
    Ok(())
}

pub fn c_sandbox(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let sub = args
        .first()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "list".to_string());
    if looks_like_help(args) {
        println!("Usage: APex sandbox [list | create <name> | info <name> | path <name> | remove <name>]");
        println!("Sandboxes are isolated working folders under the APex data directory.");
        return Ok(());
    }
    let root = sandbox_root();
    match sub.as_str() {
        "list" | "ls" => {
            let mut dirs: Vec<PathBuf> = fs::read_dir(&root)
                .map(|rd| {
                    rd.flatten()
                        .map(|e| e.path())
                        .filter(|p| p.is_dir())
                        .collect()
                })
                .unwrap_or_default();
            dirs.sort();
            println!("Sandbox directory: {}", root.display());
            if dirs.is_empty() {
                println!("No sandboxes. Create one with 'APex sandbox create <name>'.");
                return Ok(());
            }
            println!("{:<20} {:<24} {:<8} {}", "NAME", "CREATED", "FILES", "OWNER");
            for d in &dirs {
                let name = d.file_name().and_then(|s| s.to_str()).unwrap_or("?");
                let meta = load_sandbox_meta(d);
                let files = util::walk_files(d, 10_000).len();
                let created = meta
                    .as_ref()
                    .and_then(|m| m.get("created"))
                    .and_then(|v| v.as_u64())
                    .map(util::format_time)
                    .unwrap_or_else(|| "unknown".into());
                let owner = meta
                    .as_ref()
                    .and_then(|m| m.get("created_by"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                println!(
                    "{:<20} {:<24} {:<8} {}",
                    util::truncate_chars(name, 20),
                    created,
                    files,
                    owner
                );
            }
            println!();
            println!("Sandboxes: {}.", dirs.len());
            Ok(())
        }
        "create" | "new" => {
            let name = args
                .get(1)
                .ok_or_else(|| "Missing sandbox name. Usage: APex sandbox create <name>".to_string())?;
            valid_name(name, "Sandbox")?;
            let dir = root.join(name);
            if dir.exists() {
                return Err(format!("Sandbox '{}' already exists.", name));
            }
            util::ensure_dir(&dir)?;
            let meta = Json::obj(vec![
                ("name", Json::str(name)),
                ("created", Json::Num(util::now_unix().to_string())),
                ("created_by", Json::str(&shell.user)),
                ("note", Json::str("")),
            ]);
            util::write_atomic(&dir.join("APex.json"), &meta.pretty())?;
            util::log_activity(&shell.user, shell.access.as_str(), &format!("sandbox created: {}", name));
            println!("Sandbox created: {}", name);
            println!("Path: {}", dir.display());
            Ok(())
        }
        "info" | "show" => {
            let name = args
                .get(1)
                .ok_or_else(|| "Missing sandbox name. Usage: APex sandbox info <name>".to_string())?;
            valid_name(name, "Sandbox")?;
            let dir = root.join(name);
            if !dir.is_dir() {
                return Err(format!("Sandbox '{}' does not exist.", name));
            }
            let meta = load_sandbox_meta(&dir);
            let files = util::walk_files(&dir, 100_000);
            let total: u64 = files
                .iter()
                .filter_map(|f| fs::metadata(f).ok())
                .map(|m| m.len())
                .sum();
            println!("Sandbox: {}", name);
            println!("Path: {}", dir.display());
            println!(
                "Created: {}",
                meta.as_ref()
                    .and_then(|m| m.get("created"))
                    .and_then(|v| v.as_u64())
                    .map(util::format_time)
                    .unwrap_or_else(|| "unknown".into())
            );
            println!(
                "Owner: {}",
                meta.as_ref()
                    .and_then(|m| m.get("created_by"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
            );
            println!("Files: {} | Size: {}", files.len(), util::human_size(total));
            println!(
                "Metadata: {}",
                if meta.is_some() {
                    "APex.json valid"
                } else {
                    "APex.json missing or invalid"
                }
            );
            Ok(())
        }
        "path" | "dir" => {
            let name = args
                .get(1)
                .ok_or_else(|| "Missing sandbox name. Usage: APex sandbox path <name>".to_string())?;
            valid_name(name, "Sandbox")?;
            let dir = root.join(name);
            if !dir.is_dir() {
                return Err(format!("Sandbox '{}' does not exist.", name));
            }
            println!("{}", dir.display());
            Ok(())
        }
        "remove" | "delete" | "rm" => {
            let name = args
                .get(1)
                .ok_or_else(|| "Missing sandbox name. Usage: APex sandbox remove <name>".to_string())?;
            valid_name(name, "Sandbox")?;
            let dir = root.join(name);
            if !dir.is_dir() {
                return Err(format!("Sandbox '{}' does not exist.", name));
            }
            let meta = load_sandbox_meta(&dir);
            let owner = meta
                .as_ref()
                .and_then(|m| m.get("created_by"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if shell.access < Access::Admin && !owner.eq_ignore_ascii_case(&shell.user) {
                return Err(format!(
                    "Access denied. Sandbox '{}' belongs to {}; only its owner or an admin can remove it.",
                    name,
                    if owner.is_empty() { "another user" } else { owner }
                ));
            }
            fs::remove_dir_all(&dir)
                .map_err(|e| format!("Failed to remove sandbox '{}': {}", name, e))?;
            util::log_activity(&shell.user, shell.access.as_str(), &format!("sandbox removed: {}", name));
            println!("Sandbox removed: {}", name);
            Ok(())
        }
        other => Err(format!(
            "Unknown sandbox option '{}'. Use list|create|info|path|remove.",
            other
        )),
    }
}

pub fn c_apex_config(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let sub = args
        .first()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "show".to_string());
    if looks_like_help(args) {
        println!("Usage: APex config [show | keys | get <key> | set <key> <value> | reset]");
        println!("Changes are saved to config.json; set and reset require admin access.");
        return Ok(());
    }
    match sub.as_str() {
        "show" | "list" => {
            println!("APex configuration:");
            for key in state::Config::keys() {
                println!("  {:<14} = {}", key, shell.config.get_value(key).unwrap_or_default());
            }
            println!("  {:<14} = {} entries", "aliases", shell.config.aliases.len());
            println!("Config file: {}", state::config_path().display());
            Ok(())
        }
        "keys" => {
            println!("{}", state::Config::keys().join(", "));
            Ok(())
        }
        "get" => {
            let key = args
                .get(1)
                .ok_or_else(|| "Missing key. Usage: APex config get <key>".to_string())?;
            match shell.config.get_value(key) {
                Some(v) => {
                    println!("{} = {}", key.to_ascii_lowercase(), v);
                    Ok(())
                }
                None => Err(format!(
                    "Unknown config key '{}'. Valid keys: {}.",
                    key,
                    state::Config::keys().join(", ")
                )),
            }
        }
        "set" => {
            require_admin(shell, "APex config set")?;
            let key = args
                .get(1)
                .ok_or_else(|| "Missing key. Usage: APex config set <key> <value>".to_string())?;
            let value = args[2..].join(" ");
            if value.trim().is_empty() {
                return Err("Missing value. Usage: APex config set <key> <value>".into());
            }
            let mut cfg = shell.config.clone();
            cfg.set_value(key, &value)?;
            cfg.save()?;
            shell.config = cfg;
            let shown = shell.config.get_value(key).unwrap_or_default();
            util::log_activity(
                &shell.user,
                shell.access.as_str(),
                &format!("config changed: {} = {}", key.to_ascii_lowercase(), shown),
            );
            println!("{} = {}", key.to_ascii_lowercase(), shown);
            Ok(())
        }
        "reset" => {
            require_admin(shell, "APex config reset")?;
            let keep_ws = shell.config.last_workspace.clone();
            let mut fresh = state::Config::default();
            fresh.last_workspace = keep_ws;
            fresh.save()?;
            shell.config = fresh;
            util::log_activity(&shell.user, shell.access.as_str(), "config reset to defaults");
            println!("APex configuration reset to defaults.");
            Ok(())
        }
        other => Err(format!(
            "Unknown config option '{}'. Use show|keys|get|set|reset.",
            other
        )),
    }
}

pub fn c_apex_update(_shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let sub = args
        .first()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "status".to_string());
    if looks_like_help(args) {
        println!("Usage: APex update [status | check | history]");
        println!("Inspects staged update manifests in the updates directory. APex does not download or run installers.");
        return Ok(());
    }
    let dir = util::data_dir().join("updates");
    match sub.as_str() {
        "status" | "check" | "list" => {
            println!("APex update status");
            println!("------------------");
            println!("Installed version: {}", util::version());
            println!("Update directory:  {}", dir.display());
            let manifest = dir.join("update.json");
            if !manifest.is_file() {
                println!("Update manifest:   none");
                println!("State:             current (no pending update package)");
                println!("Automatic downloads are disabled. Stage an update by placing update.json in the update directory.");
                return Ok(());
            }
            let text = fs::read_to_string(&manifest)
                .map_err(|e| format!("Failed to read update manifest: {}", e))?;
            let json = Json::parse(&text).map_err(|e| format!("Invalid update manifest: {}", e))?;
            let version = json.get("version").and_then(|v| v.as_str()).unwrap_or("unknown");
            let notes = json.get("notes").and_then(|v| v.as_str()).unwrap_or("");
            println!("Update manifest:   {}", manifest.display());
            println!("Available version: {}", version);
            if !notes.is_empty() {
                println!("Notes:             {}", notes);
            }
            if version != util::version() {
                println!("State:             update staged ({} -> {}).", util::version(), version);
                println!("Apply manually by replacing the APex binary with the staged release; APex does not execute installers.");
            } else {
                println!("State:             current (staged manifest matches installed version)");
            }
            Ok(())
        }
        "history" => {
            println!("Update directory: {}", dir.display());
            let mut files: Vec<PathBuf> = fs::read_dir(&dir)
                .map(|rd| rd.flatten().map(|e| e.path()).filter(|p| p.is_file()).collect())
                .unwrap_or_default();
            files.sort();
            if files.is_empty() {
                println!("No update packages staged.");
                return Ok(());
            }
            for f in files {
                let meta = fs::metadata(&f).ok();
                println!(
                    "  {:<28} {:>10}  {}",
                    f.file_name().and_then(|s| s.to_str()).unwrap_or("?"),
                    util::human_size(meta.as_ref().map(|m| m.len()).unwrap_or(0)),
                    meta.and_then(|m| m.modified().ok())
                        .map(util::format_system_time)
                        .unwrap_or_default()
                );
            }
            Ok(())
        }
        other => Err(format!(
            "Unknown update option '{}'. Use status|check|history.",
            other
        )),
    }
}

pub fn c_apex_diagnostics(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    if looks_like_help(args) {
        println!("Usage: APex diagnostics");
        println!("Reports a runtime snapshot of the current APex session and subsystem health.");
        return Ok(());
    }
    let mut passed = 0usize;
    let mut failed = 0usize;
    macro_rules! pass_check {
        ($name:expr, $detail:expr) => {{
            passed += 1;
            println!("  [PASS] {:<24} {}", $name, $detail);
        }};
    }
    macro_rules! fail_check {
        ($name:expr, $detail:expr) => {{
            failed += 1;
            println!("  [FAIL] {:<24} {}", $name, $detail);
        }};
    }
    macro_rules! info {
        ($name:expr, $detail:expr) => {{
            println!("  [INFO] {:<24} {}", $name, $detail);
        }};
    }
    println!("APex diagnostics");
    println!("----------------");
    let base = util::data_dir();
    let probe = base.join("tmp").join(format!("APexdiag-{}.tmp", std::process::id()));
    let write_ok = fs::create_dir_all(base.join("tmp")).is_ok() && fs::write(&probe, b"diag").is_ok();
    let _ = fs::remove_file(&probe);
    if write_ok {
        pass_check!("runtime storage", "data directory writable");
    } else {
        fail_check!("runtime storage", "data directory not writable");
    }
    let cfg = &shell.config;
    let seclists_ok = cfg.seclists_dir.is_empty() || Path::new(&cfg.seclists_dir).is_dir();
    if cfg.default_port != 0 && seclists_ok {
        pass_check!(
            "shell configuration",
            format!(
                "completion={}, log_commands={}, default_port={}, aliases={}",
                cfg.completion,
                cfg.log_commands,
                cfg.default_port,
                cfg.aliases.len()
            )
        );
    } else {
        fail_check!("shell configuration", "invalid settings loaded; run 'configtest'");
    }
    if shell.cwd.is_dir() {
        pass_check!("working directory", shell.cwd.display().to_string());
    } else {
        fail_check!("working directory", format!("missing: {}", shell.cwd.display()));
    }
    let ports_path = base.join("ports.json");
    if ports_path.exists() {
        match fs::read_to_string(&ports_path)
            .ok()
            .and_then(|t| Json::parse(&t).ok())
        {
            Some(_) => {
                let ps = crate::ports::load_state();
                let active = if ps.active_port == 0 {
                    "none".to_string()
                } else {
                    ps.active_port.to_string()
                };
                let listener = if ps.last_listen_port == 0 {
                    "none".to_string()
                } else {
                    format!(
                        "{}:{}",
                        if ps.last_listen_ip.is_empty() { "0.0.0.0" } else { ps.last_listen_ip.as_str() },
                        ps.last_listen_port
                    )
                };
                pass_check!(
                    "ports state",
                    format!("valid (active port: {}, last listener: {})", active, listener)
                );
            }
            None => fail_check!("ports state", "ports.json is not valid JSON"),
        }
    } else {
        pass_check!("ports state", "defaults (no ports.json)");
    }
    let sessions = state::load_sessions();
    let active = sessions.iter().filter(|s| s.ended.is_none()).count();
    info!(
        "sessions",
        format!("{} recorded, {} marked active", sessions.len(), active)
    );
    info!(
        "current session",
        format!(
            "{} | {} ({}) | up {}",
            shell.session_id,
            shell.user,
            shell.access,
            util::format_duration(shell.uptime_secs())
        )
    );
    for name in ["APex.log", "access.log", "trace.log"] {
        let p = util::logs_dir().join(name);
        if p.is_file() {
            info!(format!("log {}", name), format!("{} line(s)", util::count_lines(&p)));
        } else {
            info!(format!("log {}", name), "not created yet");
        }
    }
    let ps_ok = util::powershell("'ok'").map(|o| o.trim() == "ok").unwrap_or(false);
    if ps_ok {
        pass_check!("powershell", "available");
    } else {
        fail_check!("powershell", "unavailable");
    }
    let workspaces = fs::read_dir(workspaces_dir())
        .map(|rd| rd.flatten().filter(|e| e.path().is_dir()).count())
        .unwrap_or(0);
    let plugins = plugin_names().len();
    let enabled = enabled_plugins().len();
    info!(
        "modules in use",
        format!(
            "{} workspace(s), {} plugin(s) ({} enabled), profile '{}'",
            workspaces,
            plugins,
            enabled,
            active_profile()
        )
    );
    let bundled = base.join("seclists").join("bundled").join("directories.txt");
    if bundled.is_file() {
        pass_check!("seclists bundle", "present");
    } else {
        info!("seclists bundle", "not created yet (bundled automatically on first use)");
    }
    let mut present: Vec<&str> = Vec::new();
    let mut absent: Vec<&str> = Vec::new();
    for (name, found) in [("git", util::which("git").is_some())] {
        if found {
            present.push(name);
        } else {
            absent.push(name);
        }
    }
    info!(
        "optional tools",
        format!(
            "present: {} | absent: {}",
            if present.is_empty() { "none".to_string() } else { present.join(", ") },
            if absent.is_empty() { "none".to_string() } else { absent.join(", ") }
        )
    );
    info!(
        "built-in engines",
        "Brute-Force (hydra) and Subdomain (gobuster/gotbuster) are built in"
    );
    println!();
    println!("APex diagnostics: {} passed, {} issue(s).", passed, failed);
    if failed > 0 {
        Err(format!("APex diagnostics found {} issue(s).", failed))
    } else {
        println!("Result: OK");
        Ok(())
    }
}

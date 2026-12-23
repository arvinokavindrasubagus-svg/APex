

use std::fs;
use std::path::Path;

use crate::commands::{cmd, first_positional, has_flag};
use crate::json::Json;
use crate::shell::{CommandSpec, Shell};
use crate::state::{self, Access};
use crate::util;

pub fn commands() -> Vec<CommandSpec> {
    vec![
        cmd("hashfile", "hashfile [--algo sha256|sha1|md5] <file> [file...]", "Calculate file hashes", "Security Auditing", Access::User, c_hashfile),
        cmd("sigcheck", "sigcheck [file]", "Verify digital signatures", "Security Auditing", Access::User, c_sigcheck),
        cmd("permcheck", "permcheck [path]", "Audit file permissions", "Security Auditing", Access::User, c_permcheck),
        cmd("logaudit", "logaudit [--count N] [--source <log>] [--failed]", "Analyze security log", "Security Auditing", Access::Admin, c_logaudit),
        cmd("policycheck", "policycheck", "Audit system policies", "Security Auditing", Access::User, c_policycheck),
        cmd("vulnreport", "vulnreport", "Generate vulnerability report", "Security Auditing", Access::Admin, c_vulnreport),
        cmd("authlog", "authlog", "Review authentication logs", "Security Auditing", Access::Admin, c_authlog),
        cmd("accesscheck", "accesscheck [list | verify | create <user> <pass> [admin] | delete <user>]", "Audit account access", "Security Auditing", Access::User, c_accesscheck),
        cmd("securityscore", "securityscore", "Calculate security score", "Security Auditing", Access::Admin, c_securityscore),
    ]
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

fn existing_path(shell: &Shell, raw: &str) -> Result<std::path::PathBuf, String> {
    let p = util::resolve_path(&shell.cwd, raw);
    if !p.exists() {
        return Err(format!("Path not found: {}", p.display()));
    }
    Ok(p)
}

pub(crate) fn c_hashfile(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let algo = crate::commands::flag_value(args, "--algo")
        .or_else(|| crate::commands::flag_value(args, "-a"))
        .unwrap_or_else(|| "sha256".to_string());
    let files = crate::commands::positional(args, &["--algo", "-a"]);
    if files.is_empty() {
        return Err("Missing file. Usage: hashfile [--algo sha256|sha1|md5] <file> [file...]".into());
    }
    for f in &files {
        let p = util::resolve_path(&shell.cwd, f);
        if !p.is_file() {
            return Err(format!("File not found: {}", p.display()));
        }
        let hash = util::hash_file(&p, &algo)?;
        println!("{}  {}", hash, p.display());
    }
    Ok(())
}

fn c_sigcheck(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let files_expr = if let Some(target) = first_positional(args, &[]) {
        let p = existing_path(shell, &target)?;
        if !p.is_file() {
            return Err("sigcheck expects a file, or no argument to inspect signed drivers.".into());
        }
        format!("$files = @({})", util::ps_quote(&p.to_string_lossy()))
    } else {
        r##"
$inf = Get-CimInstance Win32_PnPSignedDriver -ErrorAction SilentlyContinue | Where-Object { $_.InfName } | Select-Object -ExpandProperty InfName -Unique | Select-Object -First 20
$files = @()
foreach ($d in $inf) { $p = Join-Path $env:WINDIR "INF\$d"; if (Test-Path -LiteralPath $p) { $files += $p } }
if ($files.Count -eq 0) { "No signed driver records found." }
"##.to_string()
    };
    let script = format!(
        r##"
{}
$ok = 0; $bad = 0; $unsigned = 0
foreach ($f in $files) {{
  $s = Get-AuthenticodeSignature -LiteralPath $f -ErrorAction SilentlyContinue
  if ($s -and $s.SignerCertificate) {{
    $subj = $s.SignerCertificate.Subject
    if ($subj.Length -gt 80) {{ $subj = $subj.Substring(0, 80) }}
    $status = [string]$s.Status
    if ($status -eq 'Valid') {{ $ok++ }} else {{ $bad++ }}
    "{{0}} | {{1}} | {{2}}" -f $status, $subj, (Split-Path $f -Leaf)
  }} else {{
    $unsigned++
    "NotSigned | - | " + (Split-Path $f -Leaf)
  }}
}}
if ($files.Count -gt 0) {{ "Valid: $ok | Invalid/Untrusted: $bad | Unsigned: $unsigned" }}
"##,
        files_expr
    );
    util::ps_print(&script)
}

fn c_permcheck(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let target = first_positional(args, &[])
        .map(|t| existing_path(shell, &t))
        .transpose()?
        .unwrap_or_else(|| shell.cwd.clone());
    let script = format!(
        r##"
$target = {}
$acl = Get-Acl -LiteralPath $target -ErrorAction Stop
"Path: " + $target
"Owner: " + $acl.Owner
"Access rules:"
$acl.Access | ForEach-Object {{ "  {{0}} | {{1}} | {{2}} | inherited={{3}}" -f $_.IdentityReference, $_.FileSystemRights, $_.AccessControlType, $_.IsInherited }}
$weak = @($acl.Access | Where-Object {{ ($_.FileSystemRights -match 'FullControl|Modify|Write') -and ($_.IdentityReference -match 'Everyone|BUILTIN\\Users|Authenticated Users') }})
"Broad write access entries: " + $weak.Count
if ($weak.Count -gt 0) {{ "Finding: non-administrative principals have write access." }} else {{ "Result: no broad write access entries." }}
"##,
        util::ps_quote(&target.to_string_lossy())
    );
    util::ps_print(&script)
}

fn c_logaudit(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let failed = has_flag(args, "--failed");
    let source = crate::commands::flag_value(args, "--source").unwrap_or_else(|| "Security".to_string());
    let count: u32 = crate::commands::flag_value(args, "--count")
        .map(|c| c.parse().map_err(|_| "Invalid --count value.".to_string()))
        .transpose()?
        .unwrap_or(20)
        .clamp(1, 500);
    let script = format!(
        r##"
$src = {}
$n = {}
$failed = {}
try {{
  if ($failed) {{ $ev = Get-WinEvent -FilterHashtable @{{LogName='Security'; Id=4625}} -MaxEvents $n -ErrorAction Stop }}
  else {{ $ev = Get-WinEvent -LogName $src -MaxEvents $n -ErrorAction Stop }}
  "Source: $src | Failed logons only: $failed | Events: " + @($ev).Count
  $ev | Sort-Object TimeCreated | ForEach-Object {{
    $msg = ($_.Message -split "`n")[0]
    if ($msg.Length -gt 90) {{ $msg = $msg.Substring(0, 90) }}
    "{{0:yyyy-MM-dd HH:mm:ss}} | {{1}} | {{2}} | {{3}}" -f $_.TimeCreated, $_.Id, $_.LevelDisplayName, $msg
  }}
}} catch {{
  "Unable to read log '$src': " + $_.Exception.Message
}}
"##,
        util::ps_quote(&source),
        count,
        if failed { "$true" } else { "$false" }
    );
    util::ps_print(&script)
}

fn c_policycheck(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::print_tool("auditpol", &["/get", "/category:*"])
}

fn c_vulnreport(shell: &mut Shell, _a: &[String]) -> Result<(), String> {
    let out = util::powershell(r##"
$os = Get-CimInstance Win32_OperatingSystem
$uac = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue).EnableLUA
$fw = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue)
$fwOn = @($fw | Where-Object { $_.Enabled })
$fwAllow = @($fw | Where-Object { $_.Enabled -and $_.DefaultInboundAction -eq 'Allow' })
$smb1 = 'unknown'
try { $smb1 = [string](Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol } catch {}
$rdp = 'unknown'
try { $rdp = [string](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction Stop).fDenyTSConnections } catch {}
$hot = @(Get-HotFix -ErrorAction SilentlyContinue)
$latest = $hot | Sort-Object InstalledOn -Descending | Select-Object -First 1
$admins = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue)
$noPwd = @(Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -and $_.PasswordRequired -eq $false })
"os=" + $os.Caption + " build " + $os.BuildNumber
"uac=" + $(if ($uac -eq 1) { 'enabled' } else { 'disabled' })
"firewall_profiles_enabled=" + $fwOn.Count + " of " + $fw.Count
"firewall_allow_inbound=" + $fwAllow.Count
"smb1=" + $smb1
"rdp_fDenyTSConnections=" + $rdp
"hotfixes=" + $hot.Count
"latest_hotfix=" + $(if ($latest) { "$($latest.HotFixID) $($latest.InstalledOn)" } else { 'none' })
"admins=" + $admins.Count
"password_not_required=" + $noPwd.Count
"##)?;
    let mut info: Vec<(String, String)> = Vec::new();
    let mut findings: Vec<String> = Vec::new();
    let mut passed: Vec<String> = Vec::new();
    for line in out.lines() {
        let Some((k, v)) = line.split_once('=') else { continue };
        info.push((k.trim().to_string(), v.trim().to_string()));
        match k.trim() {
            "uac" => {
                if v.trim() == "disabled" {
                    findings.push("User Account Control (UAC) is disabled.".into());
                } else {
                    passed.push("UAC is enabled.".into());
                }
            }
            "firewall_profiles_enabled" => {
                if v.trim().starts_with('0') {
                    findings.push("Windows Firewall is disabled for all profiles.".into());
                } else {
                    passed.push(format!("Windows Firewall enabled profiles: {}.", v.trim()));
                }
            }
            "firewall_allow_inbound" => {
                if v.trim() != "0" {
                    findings.push(format!("Enabled firewall profiles default to allow inbound: {}.", v.trim()));
                } else {
                    passed.push("Enabled firewall profiles block inbound by default.".into());
                }
            }
            "smb1" => {
                if v.trim().eq_ignore_ascii_case("true") {
                    findings.push("SMBv1 protocol is enabled.".into());
                } else {
                    passed.push("SMBv1 is not enabled.".into());
                }
            }
            "rdp_fDenyTSConnections" => {
                if v.trim() == "0" {
                    findings.push("Remote Desktop (RDP) is enabled.".into());
                } else {
                    passed.push("Remote Desktop is disabled.".into());
                }
            }
            "admins" => {
                if v.trim().parse::<usize>().unwrap_or(0) > 2 {
                    findings.push(format!("Administrators group has {} members.", v.trim()));
                } else {
                    passed.push(format!("Administrators group has {} member(s).", v.trim()));
                }
            }
            "password_not_required" => {
                if v.trim().parse::<usize>().unwrap_or(0) > 0 {
                    findings.push(format!("{} enabled account(s) do not require a password.", v.trim()));
                }
            }
            _ => {}
        }
    }
    if info.is_empty() {
        return Err("Vulnerability scan failed to collect system data.".into());
    }
    let mut report = String::new();
    report.push_str("APex Vulnerability Report\n");
    report.push_str("=========================\n");
    report.push_str(&format!("Generated: {}\n", util::format_time(util::now_unix())));
    report.push_str(&format!("User: {} ({})\n\n", shell.user, shell.access));
    report.push_str("System information\n------------------\n");
    for (k, v) in &info {
        report.push_str(&format!("{:<28} {}\n", k, v));
    }
    report.push_str("\nFindings\n--------\n");
    if findings.is_empty() {
        report.push_str("No findings.\n");
    } else {
        for (i, f) in findings.iter().enumerate() {
            report.push_str(&format!("{}. {}\n", i + 1, f));
        }
    }
    report.push_str("\nPassed checks\n-------------\n");
    for p in &passed {
        report.push_str(&format!("- {}\n", p));
    }
    report.push_str(&format!(
        "\nSummary: {} findings, {} checks passed.\n",
        findings.len(),
        passed.len()
    ));
    util::ensure_dir(&util::reports_dir())?;
    let path = util::reports_dir().join(format!("vulnreport-{}.txt", util::compact_timestamp()));
    fs::write(&path, &report).map_err(|e| format!("Failed to save report: {}", e))?;
    print!("{}", report);
    println!("Report saved: {}", path.display());
    Ok(())
}

fn c_authlog(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
$since = (Get-Date).AddDays(-7)
foreach ($id in 4624, 4625, 4740) {
  $count = 0
  try {
    $ev = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=$id; StartTime=$since} -MaxEvents 500 -ErrorAction Stop
    $count = @($ev).Count
  } catch { $count = 0 }
  $label = switch ($id) { 4624 {'successful logons'} 4625 {'failed logons'} 4740 {'locked accounts'} }
  "Event $id ($label), last 7 days (max 500 examined): $count"
}
""
"Recent failed logons:"
try {
  Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 10 -ErrorAction Stop | ForEach-Object {
    $user = ''
    $ip = ''
    try { $user = $_.Properties[5].Value } catch {}
    try { $ip = $_.Properties[19].Value } catch {}
    "{0:yyyy-MM-dd HH:mm:ss} | user={1} | ip={2}" -f $_.TimeCreated, $user, $ip
  }
} catch {
  "  No failed logon events available (" + $_.Exception.Message + ")"
}
"##)
}

fn c_accesscheck(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let sub = args.first().map(|s| s.to_ascii_lowercase()).unwrap_or_else(|| "list".to_string());
    match sub.as_str() {
        "list" | "ls" => {
            let db = state::load_users();
            let users = state::visible_users(&db);
            println!("Registered users: {}", users.len());
            for u in users {
                println!(
                    "  {:<20} {:<7} created {}",
                    u.username,
                    u.role.as_str(),
                    util::format_time(u.created)
                );
            }
            println!("Hidden built-in account: {}", if db.users.iter().any(|u| u.builtin) { "present" } else { "missing" });
            Ok(())
        }
        "verify" | "check" => {
            let db = state::load_users();
            let mut problems = 0;
            let mut seen = std::collections::BTreeSet::new();
            for u in &db.users {
                let mut ok = true;
                if u.username.trim().is_empty() || u.salt.is_empty() || u.hash.len() != 64 || u.iterations == 0 {
                    ok = false;
                }
                if !seen.insert(u.username.to_ascii_lowercase()) {
                    ok = false;
                }
                if !ok {
                    problems += 1;
                    println!("  INVALID  {}", u.username);
                }
            }
            let builtin_ok = db.users.iter().any(|u| u.builtin && u.role == Access::Kernel);
            if !builtin_ok {
                problems += 1;
                println!("  MISSING  built-in kernel account");
            }
            println!("Users checked: {}. Problems: {}.", db.users.len(), problems);
            if problems > 0 {
                Err(format!("Access database verification failed: {} problem(s).", problems))
            } else {
                println!("Access database verified.");
                Ok(())
            }
        }
        "create" | "add" => {
            require_admin(shell, "accesscheck create")?;
            let username = args.get(1).ok_or_else(|| "Missing username. Usage: accesscheck create <user> <pass> [admin]".to_string())?;
            let password = args.get(2).ok_or_else(|| "Missing password. Usage: accesscheck create <user> <pass> [admin]".to_string())?;
            let make_admin = args.get(3).map(|s| s.eq_ignore_ascii_case("admin") || s == "--admin").unwrap_or(false);
            let mut db = state::load_users();
            state::create_user(&mut db, username, password)?;
            if make_admin {
                if let Some(u) = db.users.iter_mut().find(|u| u.username.eq_ignore_ascii_case(username.trim())) {
                    u.role = Access::Admin;
                    state::save_users(&db)?;
                }
            }
            println!(
                "User created: {} ({}).",
                username.trim(),
                if make_admin { "admin" } else { "user" }
            );
            Ok(())
        }
        "delete" | "remove" | "rm" => {
            require_admin(shell, "accesscheck delete")?;
            let username = args.get(1).ok_or_else(|| "Missing username. Usage: accesscheck delete <user>".to_string())?;
            let mut db = state::load_users();
            let Some(pos) = db.users.iter().position(|u| u.username.eq_ignore_ascii_case(username.trim())) else {
                return Err(format!("User '{}' does not exist.", username.trim()));
            };
            if db.users[pos].builtin {
                return Err("The built-in account cannot be deleted.".into());
            }
            let removed = db.users.remove(pos);
            state::save_users(&db)?;
            println!("User deleted: {} ({}).", removed.username, removed.role);
            Ok(())
        }
        other => Err(format!("Unknown accesscheck option '{}'. Use list|verify|create|delete.", other)),
    }
}

fn c_securityscore(shell: &mut Shell, _a: &[String]) -> Result<(), String> {
    let out = util::powershell(r##"
$nopwd = @(Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -and $_.PasswordRequired -eq $false }).Count
$uac = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue).EnableLUA
$fwOn = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | Where-Object { $_.Enabled }).Count
$smb1 = 'unknown'
try { $smb1 = [string](Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol } catch {}
$rdp = 'unknown'
try { $rdp = [string](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction Stop).fDenyTSConnections } catch {}
$admins = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue).Count
"nopwd=$nopwd"
"uac=$uac"
"fw=$fwOn"
"smb1=$smb1"
"rdp=$rdp"
"admins=$admins"
"##)?;
    let mut map = std::collections::BTreeMap::new();
    for line in out.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    if map.is_empty() {
        return Err("Security score could not be calculated.".into());
    }
    let mut score: i32 = 100;
    let mut notes: Vec<String> = Vec::new();
    let get = |k: &str| map.get(k).map(|s| s.as_str()).unwrap_or("");
    let nopwd = get("nopwd").parse::<i32>().unwrap_or(0);
    if nopwd > 0 {
        score -= 15;
        notes.push(format!("-15  {} enabled account(s) do not require a password", nopwd));
    }
    if get("uac") != "1" {
        score -= 15;
        notes.push("-15  UAC is disabled".into());
    }
    let fw = get("fw").parse::<i32>().unwrap_or(0);
    if fw < 3 {
        let deduct = (3 - fw) * 5;
        score -= deduct;
        notes.push(format!("-{}  only {}/3 firewall profiles enabled", deduct, fw));
    }
    if get("smb1").eq_ignore_ascii_case("true") {
        score -= 15;
        notes.push("-15  SMBv1 is enabled".into());
    }
    if get("rdp") == "0" {
        score -= 10;
        notes.push("-10  Remote Desktop is enabled".into());
    }
    let admins = get("admins").parse::<i32>().unwrap_or(0);
    if admins > 2 {
        score -= 5;
        notes.push(format!("-5   Administrators group has {} members", admins));
    }
    let score = score.clamp(0, 100);
    let grade = match score {
        90..=100 => "A",
        80..=89 => "B",
        70..=79 => "C",
        60..=69 => "D",
        _ => "F",
    };
    let mut report = String::new();
    report.push_str("APex Security Score\n");
    report.push_str("===================\n");
    report.push_str(&format!("Generated: {}\n", util::format_time(util::now_unix())));
    report.push_str(&format!("User: {} ({})\n\n", shell.user, shell.access));
    report.push_str(&format!("Score: {}/100 (Grade {})\n\n", score, grade));
    report.push_str("Deductions\n----------\n");
    if notes.is_empty() {
        report.push_str("None.\n");
    } else {
        for n in &notes {
            report.push_str(n);
            report.push('\n');
        }
    }
    util::ensure_dir(&util::reports_dir())?;
    let path = util::reports_dir().join(format!("securityscore-{}.txt", util::compact_timestamp()));
    fs::write(&path, &report).map_err(|e| format!("Failed to save report: {}", e))?;
    print!("{}", report);
    println!("Report saved: {}", path.display());
    Ok(())
}

#[allow(dead_code)]
fn _unused(_: &Path, _: &Json) {}

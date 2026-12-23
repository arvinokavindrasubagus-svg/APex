

use std::fs;
use std::io::{self, Write};

use crate::commands::{cmd, first_positional};
use crate::shell::{CommandSpec, Shell};
use crate::state::{self, Access};
use crate::util;

pub fn commands() -> Vec<CommandSpec> {
    vec![
        cmd("userinfo", "userinfo [username]", "Display user information", "User Management", Access::User, c_userinfo),
        cmd("whoami", "whoami", "Display the current user and session", "User Management", Access::User, c_whoami),
        cmd("passwd", "passwd [username]", "Change your password (or reset another user's as admin)", "User Management", Access::User, c_passwd),
        cmd("userlist", "userlist", "List local APex users", "User Management", Access::User, c_userlist),
        cmd("adduser", "adduser <username> <password> [user|admin]", "Create a new local user", "User Management", Access::Admin, c_adduser),
        cmd("deluser", "deluser <username>", "Delete a local user", "User Management", Access::Admin, c_deluser),
        cmd("role", "role <username> <user|admin>", "Change a user's role", "User Management", Access::Admin, c_role),
        cmd("lock", "lock <username>", "Lock a user account", "User Management", Access::Admin, c_lock),
        cmd("unlock", "unlock <username>", "Unlock a user account", "User Management", Access::Admin, c_unlock),
        cmd("accesslog", "accesslog [N]", "Display recent authentication attempts", "User Management", Access::Admin, c_accesslog),
        
        cmd("userview", "userview", "Display user accounts", "User Management", Access::User, c_userview),
        cmd("roleview", "roleview", "Display user roles", "User Management", Access::User, c_roleview),
        cmd("groupview", "groupview", "Display user groups", "User Management", Access::User, c_groupview),
        cmd("sessionview", "sessionview", "View active sessions", "User Management", Access::User, c_sessionview),
        cmd("authcheck", "authcheck", "Inspect authentication settings", "User Management", Access::User, c_authcheck),
        cmd("passwordpolicy", "passwordpolicy", "Inspect password policies", "User Management", Access::User, c_passwordpolicy),
        cmd("privcheck", "privcheck", "Audit privilege assignments", "User Management", Access::Admin, c_privcheck),
        cmd("accountaudit", "accountaudit", "Audit user accounts", "User Management", Access::Admin, c_accountaudit),
        cmd("permissionmap", "permissionmap", "Map permission assignments", "User Management", Access::User, c_permissionmap),
    ]
}

fn prompt(label: &str) -> Option<String> {
    print!("{}", label);
    let _ = io::stdout().flush();
    let mut buf = String::new();
    match io::stdin().read_line(&mut buf) {
        Ok(0) | Err(_) => None,
        Ok(_) => {
            while buf.ends_with('\n') || buf.ends_with('\r') {
                buf.pop();
            }
            Some(buf)
        }
    }
}

fn c_whoami(shell: &mut Shell, _a: &[String]) -> Result<(), String> {
    println!("User: {}", shell.user);
    println!("Access: {}", shell.access);
    println!("Session: {}", shell.session_id);
    println!("Shell admin: {}", shell.access >= Access::Admin);
    println!("OS admin: {}", crate::elevate::is_elevated());
    println!("CWD: {}", shell.cwd.display());
    println!("Process: {} (pid {})", std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_else(|_| "APex".into()), std::process::id());
    println!("OS user: {}", std::env::var("USERNAME").unwrap_or_default());
    Ok(())
}

fn c_userinfo(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let target = first_positional(args, &[]).unwrap_or_else(|| shell.user.clone());
    let db = state::load_users();
    let Some(u) = state::find_user(&db, &target) else {
        return Err(format!("User '{}' does not exist.", target));
    };
    println!("Username: {}", u.username);
    println!("Access: {}", u.role);
    println!("Created: {}", util::format_time(u.created));
    println!("Locked: {}", state::is_locked(&u.username));
    println!("Built-in: {}", u.builtin);
    println!("Password hash: sha256 x{} with salt", u.iterations);
    Ok(())
}

fn update_password(db: &mut state::UserDb, username: &str, new_password: &str) -> Result<(), String> {
    if new_password.chars().count() < state::MIN_PASSWORD_LEN {
        return Err(format!(
            "Password must be at least {} characters.",
            state::MIN_PASSWORD_LEN
        ));
    }
    if new_password.eq_ignore_ascii_case(username) {
        return Err("Password must not match the username.".into());
    }
    let Some(u) = db.users.iter_mut().find(|u| u.username.eq_ignore_ascii_case(username)) else {
        return Err(format!("User '{}' does not exist.", username));
    };
    if u.builtin {
        return Err("The built-in account password is managed by APex and cannot be changed.".into());
    }
    let salt = crate::crypto::random_salt();
    u.salt = salt.clone();
    u.hash = crate::crypto::password_hash(new_password, &salt, state::PASSWORD_ITERATIONS);
    u.iterations = state::PASSWORD_ITERATIONS;
    state::save_users(db)
}

fn c_passwd(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let target = first_positional(args, &[]).unwrap_or_else(|| shell.user.clone());
    let is_self = target.eq_ignore_ascii_case(&shell.user);
    if !is_self && shell.access < Access::Admin {
        return Err(format!(
            "Access denied. Changing another user's password requires admin access (current: {}).",
            shell.access
        ));
    }
    let mut db = state::load_users();
    let Some(existing) = state::find_user(&db, &target) else {
        return Err(format!("User '{}' does not exist.", target));
    };
    let canonical = existing.username.clone();
    if existing.builtin {
        return Err("The built-in account password is managed by APex and cannot be changed.".into());
    }
    if is_self {
        let Some(current) = prompt("Current password: ") else { return Ok(()) };
        if state::authenticate(&db, &canonical, &current).is_none() {
            util::log_access(&shell.user, false, "password change: wrong current password");
            return Err("Current password is incorrect.".into());
        }
    }
    let Some(new_pw) = prompt("New password: ") else { return Ok(()) };
    let Some(confirm) = prompt("Confirm new password: ") else { return Ok(()) };
    if new_pw != confirm {
        return Err("Passwords do not match.".into());
    }
    update_password(&mut db, &canonical, &new_pw)?;
    util::log_access(&shell.user, true, &format!("password changed for {}", canonical));
    if is_self {
        println!("Password updated.");
    } else {
        println!("Password updated for {}.", canonical);
    }
    Ok(())
}

fn c_userlist(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    let db = state::load_users();
    let locked = state::load_locked();
    let users = state::visible_users(&db);
    println!("Local users: {}", users.len());
    println!("  {:<20} {:<7} {:<9} {}", "USERNAME", "ACCESS", "LOCKED", "CREATED");
    for u in users {
        let is_locked = locked.iter().any(|l| l.eq_ignore_ascii_case(&u.username));
        println!(
            "  {:<20} {:<7} {:<9} {}",
            u.username,
            u.role.as_str(),
            if is_locked { "locked" } else { "no" },
            util::format_time(u.created)
        );
    }
    let hidden = db.users.iter().filter(|u| u.builtin).count();
    println!("Hidden built-in accounts: {}", hidden);
    Ok(())
}

fn c_adduser(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let username = args.first().ok_or_else(|| "Missing username. Usage: adduser <username> <password> [user|admin]".to_string())?;
    let password = args.get(1).ok_or_else(|| "Missing password. Usage: adduser <username> <password> [user|admin]".to_string())?;
    let role = match args.get(2).map(|s| s.to_ascii_lowercase()).as_deref() {
        None | Some("user") => Access::User,
        Some("admin") => Access::Admin,
        Some(other) => return Err(format!("Invalid role '{}'. Use user or admin.", other)),
    };
    let mut db = state::load_users();
    state::create_user(&mut db, username, password)?;
    if role == Access::Admin {
        if let Some(u) = db.users.iter_mut().find(|u| u.username.eq_ignore_ascii_case(username.trim())) {
            u.role = Access::Admin;
        }
        state::save_users(&db)?;
    }
    util::log_access(&shell.user, true, &format!("created user {} ({})", username.trim(), role));
    println!("User created: {} ({}).", username.trim(), role);
    Ok(())
}

fn c_deluser(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let username = args.first().ok_or_else(|| "Missing username. Usage: deluser <username>".to_string())?;
    let mut db = state::load_users();
    let Some(pos) = db.users.iter().position(|u| u.username.eq_ignore_ascii_case(username.trim())) else {
        return Err(format!("User '{}' does not exist.", username.trim()));
    };
    if db.users[pos].builtin {
        return Err("The built-in account cannot be deleted.".into());
    }
    if db.users[pos].username.eq_ignore_ascii_case(&shell.user) {
        return Err("You cannot delete the account you are logged in with.".into());
    }
    let removed = db.users.remove(pos);
    state::save_users(&db)?;
    let _ = state::set_locked(&removed.username, false);
    util::log_access(&shell.user, true, &format!("deleted user {}", removed.username));
    println!("User deleted: {}.", removed.username);
    Ok(())
}

fn manageable_user<'a>(db: &'a mut state::UserDb, username: &str) -> Result<&'a mut state::UserRecord, String> {
    let Some(u) = db.users.iter_mut().find(|u| u.username.eq_ignore_ascii_case(username.trim())) else {
        return Err(format!("User '{}' does not exist.", username.trim()));
    };
    if u.builtin {
        return Err("The built-in account cannot be modified.".into());
    }
    Ok(u)
}

fn c_role(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let username = args.first().ok_or_else(|| "Missing username. Usage: role <username> <user|admin>".to_string())?;
    let role_str = args.get(1).ok_or_else(|| "Missing role. Use user or admin.".to_string())?;
    let role = Access::parse(role_str).filter(|r| *r != Access::Kernel).ok_or_else(|| "Invalid role. Use user or admin.".to_string())?;
    if username.eq_ignore_ascii_case(&shell.user) {
        return Err("You cannot change your own role.".into());
    }
    let mut db = state::load_users();
    let user = manageable_user(&mut db, username)?;
    let name = user.username.clone();
    user.role = role;
    state::save_users(&db)?;
    util::log_access(&shell.user, true, &format!("role change {} -> {}", name, role));
    println!("Role updated: {} is now {}.", name, role);
    Ok(())
}

fn c_lock(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let username = args.first().ok_or_else(|| "Missing username. Usage: lock <username>".to_string())?;
    let db = state::load_users();
    let Some(u) = state::find_user(&db, username) else {
        return Err(format!("User '{}' does not exist.", username.trim()));
    };
    if u.builtin {
        return Err("The built-in account cannot be locked.".into());
    }
    if u.username.eq_ignore_ascii_case(&shell.user) {
        return Err("You cannot lock your own account.".into());
    }
    let name = u.username.clone();
    state::set_locked(&name, true)?;
    util::log_access(&shell.user, true, &format!("locked user {}", name));
    println!("User locked: {}.", name);
    Ok(())
}

fn c_unlock(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let username = args.first().ok_or_else(|| "Missing username. Usage: unlock <username>".to_string())?;
    let db = state::load_users();
    let Some(u) = state::find_user(&db, username) else {
        return Err(format!("User '{}' does not exist.", username.trim()));
    };
    let name = u.username.clone();
    state::set_locked(&name, false)?;
    util::log_access(&shell.user, true, &format!("unlocked user {}", name));
    println!("User unlocked: {}.", name);
    Ok(())
}

fn c_accesslog(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let n: usize = args
        .first()
        .map(|v| v.parse().map_err(|_| "Expected a number of lines.".to_string()))
        .transpose()?
        .unwrap_or(20)
        .clamp(1, 500);
    let path = util::logs_dir().join("access.log");
    let lines = util::tail_lines(&path, n);
    if lines.is_empty() {
        println!("No access log entries.");
    } else {
        for l in lines {
            println!("{}", l);
        }
    }
    Ok(())
}





fn c_userview(shell: &mut Shell, _a: &[String]) -> Result<(), String> {
    let db = state::load_users();
    let list: Vec<&state::UserRecord> = if shell.access >= Access::Admin {
        db.users.iter().collect()
    } else {
        state::visible_users(&db)
    };
    println!("User accounts: {}", list.len());
    println!(
        "{:<20} {:<8} {:<24} {:<7} {}",
        "USERNAME", "ACCESS", "CREATED", "LOCKED", "BUILT-IN"
    );
    for u in list {
        println!(
            "{:<20} {:<8} {:<24} {:<7} {}",
            util::truncate_chars(&u.username, 20),
            u.role.as_str(),
            util::format_time(u.created),
            if state::is_locked(&u.username) { "yes" } else { "no" },
            if u.builtin { "yes" } else { "no" }
        );
    }
    Ok(())
}

fn c_roleview(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    let db = state::load_users();
    let count = |role: Access| db.users.iter().filter(|u| u.role == role).count();
    println!("Access roles");
    println!("------------");
    println!("  {:<8} {:<9} CAPABILITIES", "ROLE", "ACCOUNTS");
    println!("  {:<8} {:<9} standard diagnostics, testing and developer commands", "user", count(Access::User));
    println!("  {:<8} {:<9} user commands plus user management, admin logs and APex administration", "admin", count(Access::Admin));
    println!("  {:<8} {:<9} full APex administration (reserved for the built-in account)", "kernel", count(Access::Kernel));
    println!();
    println!("Role hierarchy: user < admin < kernel");
    Ok(())
}

fn c_groupview(shell: &mut Shell, _a: &[String]) -> Result<(), String> {
    let db = state::load_users();
    let show_builtin = shell.access >= Access::Admin;
    let members = |pred: fn(&state::UserRecord) -> bool| -> Vec<String> {
        db.users
            .iter()
            .filter(|u| (show_builtin || !u.builtin) && pred(u))
            .map(|u| u.username.clone())
            .collect()
    };
    println!("User groups");
    println!("-----------");
    let groups: [(&str, &str, Vec<String>); 4] = [
        ("all-users", "every local APex account", members(|_| true)),
        ("administrators", "accounts with admin or kernel access", members(|u| u.role >= Access::Admin)),
        ("kernel", "kernel administration accounts", members(|u| u.role == Access::Kernel)),
        ("locked", "accounts currently locked", members(|u| state::is_locked(&u.username))),
    ];
    for (name, desc, list) in groups {
        println!(
            "{} ({}) - {}: {}",
            name,
            list.len(),
            desc,
            if list.is_empty() { "(none)".to_string() } else { list.join(", ") }
        );
    }
    Ok(())
}

fn c_sessionview(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    let sessions = state::load_sessions();
    let active: Vec<&state::SessionRec> = sessions.iter().filter(|s| s.ended.is_none()).collect();
    println!("Active sessions: {}", active.len());
    if active.is_empty() {
        println!("No active sessions recorded.");
        return Ok(());
    }
    println!(
        "  {:<22} {:<14} {:<8} {:<24} {}",
        "ID", "USER", "ACCESS", "STARTED", "CWD"
    );
    for s in active {
        println!(
            "  {:<22} {:<14} {:<8} {:<24} {}",
            s.id,
            util::truncate_chars(&s.user, 14),
            s.access.as_str(),
            util::format_time(s.started),
            s.cwd
        );
    }
    println!();
    println!("Sessions recorded in total: {}", sessions.len());
    Ok(())
}

fn c_authcheck(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    let mut passed = 0usize;
    let mut warned = 0usize;
    let mut failed = 0usize;
    macro_rules! pass_check {
        ($name:expr, $detail:expr) => {{
            passed += 1;
            println!("  [PASS] {:<24} {}", $name, $detail);
        }};
    }
    macro_rules! warn_check {
        ($name:expr, $detail:expr) => {{
            warned += 1;
            println!("  [WARN] {:<24} {}", $name, $detail);
        }};
    }
    macro_rules! fail_check {
        ($name:expr, $detail:expr) => {{
            failed += 1;
            println!("  [FAIL] {:<24} {}", $name, $detail);
        }};
    }
    println!("Authentication settings");
    println!("-----------------------");
    let db = state::load_users();
    match state::find_user(&db, state::BUILTIN_USER) {
        Some(u)
            if u.builtin
                && u.role == Access::Kernel
                && state::authenticate(&db, state::BUILTIN_USER, state::BUILTIN_PASSWORD).is_some() =>
        {
            pass_check!("built-in account", "present with kernel access");
        }
        Some(_) => fail_check!("built-in account", "state is inconsistent (run APex doctor)"),
        None => fail_check!("built-in account", "missing"),
    }
    let salts_ok = db
        .users
        .iter()
        .all(|u| u.salt.len() == 32 && u.salt.chars().all(|c| c.is_ascii_hexdigit()));
    let hashes_ok = db
        .users
        .iter()
        .all(|u| u.hash.len() == 64 && u.hash.chars().all(|c| c.is_ascii_hexdigit()));
    let iters_ok = db
        .users
        .iter()
        .all(|u| u.iterations >= state::PASSWORD_ITERATIONS);
    if salts_ok && hashes_ok && iters_ok {
        pass_check!(
            "credential storage",
            format!("salted SHA-256 x{} for {} account(s)", state::PASSWORD_ITERATIONS, db.users.len())
        );
    } else {
        let mut issues: Vec<&str> = Vec::new();
        if !salts_ok {
            issues.push("malformed salt");
        }
        if !hashes_ok {
            issues.push("malformed hash");
        }
        if !iters_ok {
            issues.push("low iteration count");
        }
        fail_check!("credential storage", issues.join(", "));
    }
    let locked = state::load_locked();
    if locked.is_empty() {
        pass_check!("account lockout", "no accounts locked");
    } else {
        println!(
            "  [INFO] {:<24} {} locked account(s): {}",
            "account lockout",
            locked.len(),
            locked.join(", ")
        );
    }
    let log_path = util::logs_dir().join("access.log");
    match util::read_text_lossy(&log_path) {
        Ok(text) => {
            let total = text.lines().count();
            let failures = text.lines().filter(|l| l.contains("result=failure")).count();
            if total == 0 {
                pass_check!("access log", "no authentication events recorded yet");
            } else if failures == 0 {
                pass_check!("access log", format!("{} event(s), no failures recorded", total));
            } else {
                warn_check!(
                    "access log",
                    format!("{} failed attempt(s) out of {} recorded event(s)", failures, total)
                );
            }
        }
        Err(_) => pass_check!("access log", "not created yet"),
    }
    println!();
    println!(
        "Authentication check: {} passed, {} warning(s), {} failed.",
        passed, warned, failed
    );
    if failed > 0 {
        Err(format!("Authentication check failed: {} problem(s).", failed))
    } else {
        Ok(())
    }
}

fn c_passwordpolicy(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    println!("Password policy");
    println!("---------------");
    println!("  Minimum length:        {} characters", state::MIN_PASSWORD_LEN);
    println!("  Username restriction:  password must not match the username");
    println!(
        "  Storage:               salted SHA-256 x{} iterations (never plaintext)",
        state::PASSWORD_ITERATIONS
    );
    println!("  Built-in account:      password managed by APex and cannot be changed");
    println!("  Account lockout:       manual lock/unlock by an administrator (locks.json)");
    println!("  Failed attempts:       logged to logs/access.log");
    println!("  Self-service changes:  require the current password and a confirmation");
    let db = state::load_users();
    let iterations_ok = db
        .users
        .iter()
        .all(|u| u.iterations >= state::PASSWORD_ITERATIONS);
    let builtin = state::find_user(&db, state::BUILTIN_USER);
    let builtin_ok = builtin
        .map(|u| u.builtin && u.role == Access::Kernel)
        .unwrap_or(false);
    println!();
    println!("Policy application:");
    println!("  Accounts under policy: {}", db.users.len());
    println!(
        "  Iteration policy met:  {}",
        if iterations_ok { "yes" } else { "no (some accounts use fewer iterations)" }
    );
    println!(
        "  Built-in protected:    {}",
        if builtin_ok { "yes" } else { "no" }
    );
    Ok(())
}

fn c_privcheck(shell: &mut Shell, _a: &[String]) -> Result<(), String> {
    if shell.access < Access::Admin {
        return Err(format!(
            "Access denied. 'privcheck' requires admin access (current: {}).",
            shell.access
        ));
    }
    let mut passed = 0usize;
    let mut warned = 0usize;
    let mut failed = 0usize;
    macro_rules! pass_check {
        ($name:expr, $detail:expr) => {{
            passed += 1;
            println!("  [PASS] {:<24} {}", $name, $detail);
        }};
    }
    macro_rules! warn_check {
        ($name:expr, $detail:expr) => {{
            warned += 1;
            println!("  [WARN] {:<24} {}", $name, $detail);
        }};
    }
    macro_rules! fail_check {
        ($name:expr, $detail:expr) => {{
            failed += 1;
            println!("  [FAIL] {:<24} {}", $name, $detail);
        }};
    }
    println!("Privilege assignment audit");
    println!("--------------------------");
    let db = state::load_users();
    let admins: Vec<&state::UserRecord> = db.users.iter().filter(|u| u.role >= Access::Admin).collect();
    let kernels: Vec<&state::UserRecord> = db.users.iter().filter(|u| u.role == Access::Kernel).collect();
    println!("Privileged accounts:");
    if admins.is_empty() {
        println!("  (none)");
    }
    for u in &admins {
        println!(
            "  {:<20} {:<8} {}{}",
            util::truncate_chars(&u.username, 20),
            u.role.as_str(),
            if u.builtin { "built-in" } else { "local" },
            if state::is_locked(&u.username) { " (locked)" } else { "" }
        );
    }
    let kernel_ok = kernels.len() == 1
        && kernels[0].builtin
        && kernels[0].username.eq_ignore_ascii_case(state::BUILTIN_USER)
        && state::authenticate(&db, state::BUILTIN_USER, state::BUILTIN_PASSWORD).is_some();
    if kernel_ok {
        pass_check!("kernel access", "held only by the built-in APex account");
    } else if kernels.is_empty() {
        fail_check!("kernel access", "no kernel account present");
    } else {
        warn_check!(
            "kernel access",
            format!(
                "{} kernel account(s): expected only the built-in APex account",
                kernels.len()
            )
        );
    }
    let local_admins = admins.iter().filter(|u| !u.builtin).count();
    pass_check!("admin accounts", format!("{} local admin account(s)", local_admins));
    let locked_admins: Vec<String> = admins
        .iter()
        .filter(|u| state::is_locked(&u.username))
        .map(|u| u.username.clone())
        .collect();
    if locked_admins.is_empty() {
        pass_check!("locked privileged accounts", "none");
    } else {
        warn_check!(
            "locked privileged accounts",
            format!("{} locked ({})", locked_admins.len(), locked_admins.join(", "))
        );
    }
    let builtin_role_ok = db
        .users
        .iter()
        .filter(|u| u.builtin)
        .all(|u| u.username.eq_ignore_ascii_case(state::BUILTIN_USER) && u.role == Access::Kernel);
    if builtin_role_ok {
        pass_check!("built-in flag consistency", "only the APex account is marked built-in");
    } else {
        fail_check!("built-in flag consistency", "unexpected built-in or modified account");
    }
    if crate::elevate::is_elevated() {
        pass_check!("OS elevation", "process holds an elevated administrator token");
    } else {
        warn_check!(
            "OS elevation",
            "process is not elevated; sign in from an interactive console to approve the UAC restart"
        );
    }
    println!();
    println!(
        "Privilege audit: {} passed, {} warning(s), {} failed.",
        passed, warned, failed
    );
    if failed > 0 {
        Err(format!("Privilege audit failed: {} problem(s).", failed))
    } else {
        Ok(())
    }
}

fn c_accountaudit(shell: &mut Shell, _a: &[String]) -> Result<(), String> {
    if shell.access < Access::Admin {
        return Err(format!(
            "Access denied. 'accountaudit' requires admin access (current: {}).",
            shell.access
        ));
    }
    println!("Account audit");
    println!("-------------");
    let db = state::load_users();
    let total = db.users.len();
    let builtin_count = db.users.iter().filter(|u| u.builtin).count();
    let user_count = db.users.iter().filter(|u| u.role == Access::User).count();
    let admin_count = db.users.iter().filter(|u| u.role == Access::Admin).count();
    let kernel_count = db.users.iter().filter(|u| u.role == Access::Kernel).count();
    let locked: Vec<String> = db
        .users
        .iter()
        .filter(|u| state::is_locked(&u.username))
        .map(|u| u.username.clone())
        .collect();
    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut dupes: Vec<String> = Vec::new();
    for u in &db.users {
        if !seen.insert(u.username.to_ascii_lowercase()) {
            dupes.push(u.username.clone());
        }
    }
    let now = util::now_unix();
    let future: Vec<String> = db
        .users
        .iter()
        .filter(|u| u.created > now + 300)
        .map(|u| u.username.clone())
        .collect();
    let out_of_policy: Vec<String> = db
        .users
        .iter()
        .filter(|u| u.iterations < state::PASSWORD_ITERATIONS)
        .map(|u| u.username.clone())
        .collect();
    println!("  Accounts:  {}", total);
    println!("  Access:    {} user, {} admin, {} kernel", user_count, admin_count, kernel_count);
    println!("  Locked:    {}", locked.len());
    println!("  Built-in:  {}", builtin_count);
    let mut findings: Vec<String> = Vec::new();
    if builtin_count != 1 {
        findings.push(format!("expected exactly 1 built-in account, found {}", builtin_count));
    }
    let builtin_ok = state::find_user(&db, state::BUILTIN_USER)
        .map(|u| u.builtin && u.role == Access::Kernel)
        .unwrap_or(false);
    if !builtin_ok {
        findings.push("built-in APex account is missing or has unexpected access".into());
    }
    if kernel_count != 1 {
        findings.push(format!("expected exactly 1 kernel account, found {}", kernel_count));
    }
    if !dupes.is_empty() {
        findings.push(format!("duplicate usernames (case-insensitive): {}", dupes.join(", ")));
    }
    if !future.is_empty() {
        findings.push(format!("accounts with future creation timestamps: {}", future.join(", ")));
    }
    if !out_of_policy.is_empty() {
        findings.push(format!("accounts below the iteration policy: {}", out_of_policy.join(", ")));
    }
    if !locked.is_empty() {
        findings.push(format!("{} locked account(s): {}", locked.len(), locked.join(", ")));
    }
    println!();
    println!("Findings:");
    if findings.is_empty() {
        println!("  (none)");
    } else {
        for f in &findings {
            println!("  - {}", f);
        }
    }
    println!();
    println!("Account audit complete: {} account(s), {} finding(s).", total, findings.len());
    Ok(())
}

fn c_permissionmap(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    let reg = crate::commands::registry();
    let count_at = |lvl: Access| reg.iter().filter(|c| c.access <= lvl).count();
    println!("Permission map");
    println!("--------------");
    println!("Access hierarchy: user < admin < kernel");
    println!("  {:<8} {:>8}  {}", "LEVEL", "COMMANDS", "SCOPE");
    println!(
        "  {:<8} {:>8}  {}",
        "user",
        count_at(Access::User),
        "commands available to every authenticated account"
    );
    println!(
        "  {:<8} {:>8}  {}",
        "admin",
        count_at(Access::Admin),
        "user commands plus admin-only commands"
    );
    println!(
        "  {:<8} {:>8}  {}",
        "kernel",
        count_at(Access::Kernel),
        "admin commands plus kernel-only commands"
    );
    let admin_only: Vec<&str> = reg.iter().filter(|c| c.access == Access::Admin).map(|c| c.name).collect();
    let kernel_only: Vec<&str> = reg.iter().filter(|c| c.access == Access::Kernel).map(|c| c.name).collect();
    println!();
    println!("Admin-only commands ({}):", admin_only.len());
    println!(
        "  {}",
        if admin_only.is_empty() { "(none)".to_string() } else { admin_only.join(", ") }
    );
    println!(
        "Kernel-only commands ({}): {}",
        kernel_only.len(),
        if kernel_only.is_empty() { "(none)".to_string() } else { kernel_only.join(", ") }
    );
    println!();
    let db = state::load_users();
    println!("Current assignments:");
    for role in [Access::User, Access::Admin, Access::Kernel] {
        let names: Vec<String> = db
            .users
            .iter()
            .filter(|u| u.role == role)
            .map(|u| format!("{}{}", u.username, if u.builtin { " (built-in)" } else { "" }))
            .collect();
        println!(
            "  {:<8} ({}) {}",
            role.as_str(),
            names.len(),
            if names.is_empty() { "(none)".to_string() } else { names.join(", ") }
        );
    }
    Ok(())
}

#[allow(dead_code)]
fn _unused(_: &fs::Metadata) {}

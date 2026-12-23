#![allow(dead_code)]

mod commands;
#[cfg(windows)]
mod console;
#[cfg(not(windows))]
#[path = "console_unix.rs"]
mod console;
mod convert;
mod crypto;
mod elevate;
mod json;
mod ports;
mod regex;
mod remote;
mod shell;
mod state;
mod tools;
mod util;

use std::io::{self, Write};
use std::path::PathBuf;

use shell::Flow;


fn cli_value(cli: &[String], flag: &str) -> Option<String> {
    let prefix = format!("{}=", flag);
    let mut i = 0;
    while i < cli.len() {
        let arg = &cli[i];
        if arg == flag {
            return cli.get(i + 1).cloned();
        }
        if let Some(v) = arg.strip_prefix(&prefix) {
            return Some(v.to_string());
        }
        i += 1;
    }
    None
}

fn print_menu() {
    let ver = format!("v{}", util::version());
    println!();
    println!("    ╭──────────────╮");
    println!("    │{:^14}│", "APex");
    println!("    ├──────────────┤");
    println!("    │{:^14}│", ver);
    println!("    ├──────────────┤");
    println!("    │ {:<13}│", "1. Log in");
    println!("    │ {:<13}│", "2. New user");
    println!("    │ {:<13}│", "3. Exit");
    println!("    ╰──────────────╯");
}

fn prompt_line(label: &str) -> Option<String> {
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

fn login_flow() -> Option<state::UserRecord> {
    let username = match prompt_line("Username: ") {
        Some(u) => u,
        None => return None,
    };
    if state::is_locked(&username) {
        util::log_access(username.trim(), false, "account locked");
        println!("Account is locked. Contact an administrator.");
        return None;
    }
    let password = prompt_line("Password: ")?;
    let db = state::load_users();
    match state::authenticate(&db, &username, &password) {
        Some(user) => {
            util::log_access(&user.username, true, "login via main menu");
            util::log_activity(&user.username, user.role.as_str(), "login successful");
            Some(user)
        }
        None => {
            util::log_access(username.trim(), false, "invalid credentials");
            println!("Invalid username or password.");
            None
        }
    }
}

fn new_user_flow() {
    let Some(username) = prompt_line("Username: ") else { return };
    let Some(password) = prompt_line("Password: ") else { return };
    let Some(confirm) = prompt_line("Confirm password: ") else { return };
    if password != confirm {
        println!("Error: Passwords do not match.");
        return;
    }
    let mut db = state::load_users();
    match state::create_user(&mut db, &username, &password) {
        Ok(()) => {
            util::log_activity(username.trim(), "user", "new user registered");
            println!("Success. User '{}' created with user access.", username.trim());
        }
        Err(e) => println!("Error: {}", e),
    }
}

fn main() {
    let cli: Vec<String> = std::env::args().skip(1).collect();
    if let Some(home) = cli_value(&cli, "--apex-home") {
        if !home.trim().is_empty() {
            util::set_data_dir_override(PathBuf::from(home));
        }
    }
    
    
    if let Some(geometry) = cli_value(&cli, "--window").and_then(|v| elevate::WindowGeometry::parse(&v)) {
        elevate::apply_window_geometry(geometry);
    }
    if cli.iter().any(|a| a == "--version" || a == "-V") {
        println!("APex v{}", util::version());
        return;
    }
    if cli.iter().any(|a| a == "--help" || a == "-h" || a == "/?") {
        println!("APex v{}", util::version());
        println!("Usage: APex [--version] [--help] [--no-elevate] [--apex-home <dir>]");
        println!("Run without arguments to open the interactive shell.");
        println!("Set APEX_HOME to use a custom data directory.");
        println!("Admin and kernel logins from a console close the original terminal and open a new");
        println!("one in the same position and size, elevated with full administrator privileges;");
        println!("pass --no-elevate or set APEX_NO_ELEVATE=1 to keep the current window.");
        return;
    }
    if let Err(e) = util::init_dirs() {
        eprintln!("Initialization failed: {}", e);
        std::process::exit(1);
    }
    let _ = state::load_users();

    let no_elevate = cli.iter().any(|a| a == "--no-elevate") || elevate::disabled_by_env();
    let mut pending_user: Option<state::UserRecord> = None;
    if let Some(nonce) = cli_value(&cli, "--handoff") {
        if elevate::is_elevated() {
            if let Some(user) = elevate::claim_handoff(&nonce) {
                let enabled = elevate::enable_admin_privileges();
                util::log_access(&user.username, true, "elevated session handoff");
                util::log_activity(
                    &user.username,
                    user.role.as_str(),
                    &format!(
                        "session restarted with administrator rights ({} privileges enabled)",
                        enabled.len()
                    ),
                );
                pending_user = Some(user);
            }
        } else {
            elevate::discard_handoff(&nonce);
        }
    }

    loop {
        let user = if let Some(user) = pending_user.take() {
            Some(user)
        } else {
            print_menu();
            let Some(choice) = prompt_line("Select: ") else { break };
            match choice.trim() {
                "1" => match login_flow() {
                    Some(user) => {
                        let already_elevated = elevate::is_elevated();
                        if elevate::should_elevate(&user, already_elevated, elevate::is_console(), no_elevate) {
                            if already_elevated {
                                println!("Restarting APex in a new terminal...");
                            } else {
                                println!("Restarting APex with administrator rights...");
                            }
                            match elevate::relaunch_elevated(&user.username) {
                                elevate::LaunchOutcome::Started => return,
                                elevate::LaunchOutcome::Cancelled => {
                                    println!("Elevation was cancelled. Continuing with standard rights.");
                                }
                                elevate::LaunchOutcome::Failed(e) => {
                                    if already_elevated {
                                        println!("Could not restart APex: {}. Continuing in this terminal.", e);
                                    } else {
                                        println!("Could not restart as administrator: {}. Continuing with standard rights.", e);
                                    }
                                }
                            }
                        }
                        
                        
                        if user.role >= state::Access::Admin && elevate::is_elevated() {
                            let enabled = elevate::enable_admin_privileges();
                            if !enabled.is_empty() {
                                util::log_activity(
                                    &user.username,
                                    user.role.as_str(),
                                    &format!("enabled {} administrator privileges", enabled.len()),
                                );
                            }
                        }
                        Some(user)
                    }
                    None => None,
                },
                "2" => {
                    new_user_flow();
                    None
                }
                "3" | "exit" | "quit" => break,
                "" => None,
                _ => {
                    println!("Invalid selection.");
                    None
                }
            }
        };
        let Some(user) = user else { continue };
        let cwd = std::env::current_dir().unwrap_or_default();
        let session = state::start_session(&user, &cwd);
        let flow = shell::run_shell(&user, &session);
        match flow {
            Flow::Logout | Flow::Exit => continue,
            Flow::Continue => break,
        }
    }
}

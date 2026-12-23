

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;

use crate::commands::{cmd, first_positional, registry};
use crate::shell::{CommandSpec, Flow, Shell};
use crate::state::{self, Access};
use crate::util;

pub fn commands() -> Vec<CommandSpec> {
    vec![
        cmd("help", "help [command | category]", "Display command help", "Command Management", Access::User, c_help),
        cmd("search", "search <term>...", "Search available commands", "Command Management", Access::User, c_search),
        cmd("alias", "alias [list | set <name> <command...> | remove <name> | clear]", "Manage command aliases", "Command Management", Access::User, c_alias),
        cmd("history", "history [N | --tail N | clear]", "Display command history", "Command Management", Access::User, c_history),
        cmd("clear", "clear", "Clear terminal output", "Command Management", Access::User, c_clear),
        cmd("version", "version", "Display shell version", "Command Management", Access::User, c_version),
        cmd("about", "about", "Display shell information", "Command Management", Access::User, c_about),
        cmd("commands", "commands [filter]", "List available commands", "Command Management", Access::User, c_commands),
        cmd("modules", "modules", "Display loaded modules", "Command Management", Access::User, c_modules),
        cmd("completion", "completion [on | off | <prefix>]", "Configure command completion", "Command Management", Access::User, c_completion),
        cmd("config", "config [list | get <key> | set <key> <value>]", "View or change APex settings", "Command Management", Access::Admin, c_config),
        cmd("cd", "cd [path]", "Change the working directory", "Command Management", Access::User, c_cd),
        cmd("pwd", "pwd", "Print the working directory", "Command Management", Access::User, c_pwd),
        cmd("exit", "exit", "Close the APex shell", "Shell Session", Access::User, c_exit),
        cmd("logout", "logout", "Return to the main menu", "Shell Session", Access::User, c_logout),
    ]
}

fn category_counts() -> BTreeMap<&'static str, usize> {
    let mut map = BTreeMap::new();
    for c in registry() {
        *map.entry(c.category).or_insert(0) += 1;
    }
    map
}

fn print_command_detail(c: &CommandSpec) {
    println!("{}", c.name);
    if !c.aliases.is_empty() {
        println!("  Aliases:     {}", c.aliases.join(", "));
    }
    println!("  Usage:       {}", c.usage);
    println!("  Description: {}", c.description);
    println!("  Category:    {}", c.category);
    println!("  Access:      {}", c.access);
}

fn c_help(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let target = first_positional(args, &[]);
    match target {
        None => {
            println!("APex v{} - command help", util::version());
            println!("Usage: help [command | category]");
            println!();
            println!("Categories:");
            for (cat, count) in category_counts() {
                println!("  {:<26} {} commands", cat, count);
            }
            println!();
            println!(
                "Total: {} registered commands. Access levels: user < admin < kernel.",
                registry().len()
            );
            println!("Use 'help <command>' for details, 'commands' for the full list, or 'search <term>'.");
            println!("Multi-line commands: end a line with \\ or leave a quote open.");
            Ok(())
        }
        Some(name) => {
            if let Some(c) = registry().iter().find(|c| c.matches(&name)) {
                print_command_detail(c);
                return Ok(());
            }
            let lower = name.to_ascii_lowercase();
            let matching: Vec<&CommandSpec> = registry()
                .iter()
                .filter(|c| {
                    let cat = c.category.to_ascii_lowercase();
                    cat == lower || cat.starts_with(&lower)
                })
                .collect();
            if matching.is_empty() {
                return Err(format!(
                    "No command or category named '{}'. Run 'help' for an overview.",
                    name
                ));
            }
            let mut current = "";
            for c in matching {
                if c.category != current {
                    current = c.category;
                    println!();
                    println!("{} ({} commands)", current, registry().iter().filter(|x| x.category == current).count());
                }
                println!("  {:<12} {:<44} [{}]", c.name, c.usage, c.access);
            }
            Ok(())
        }
    }
}

fn c_search(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err("Missing search term. Usage: search <term>...".into());
    }
    let terms: Vec<String> = args
        .iter()
        .filter(|a| !a.starts_with('-'))
        .map(|a| a.to_ascii_lowercase())
        .collect();
    if terms.is_empty() {
        return Err("Missing search term. Usage: search <term>...".into());
    }
    let mut matches: Vec<&CommandSpec> = Vec::new();
    for c in registry() {
        let hay = format!(
            "{} {} {} {} {}",
            c.name,
            c.aliases.join(" "),
            c.usage,
            c.description,
            c.category
        )
        .to_ascii_lowercase();
        if terms.iter().all(|t| hay.contains(t)) {
            matches.push(c);
        }
    }
    if matches.is_empty() {
        println!("No commands matched: {}.", terms.join(" "));
        return Ok(());
    }
    let mut current = "";
    for c in &matches {
        if c.category != current {
            current = c.category;
            println!("{}", current);
        }
        println!(
            "  {:<12} {:<40} [{}]",
            c.name,
            util::truncate_chars(c.description, 40),
            c.access
        );
    }
    println!();
    println!("Matches: {}.", matches.len());
    Ok(())
}

fn c_alias(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    if args.is_empty() || args[0].eq_ignore_ascii_case("list") {
        if shell.config.aliases.is_empty() {
            println!("No aliases defined.");
        } else {
            println!("Aliases:");
            for (k, v) in &shell.config.aliases {
                println!("  {:<12} = {}", k, v);
            }
        }
        return Ok(());
    }
    let sub = args[0].to_ascii_lowercase();
    if sub == "clear" {
        shell.config.aliases.clear();
        shell.config.save()?;
        println!("Aliases cleared.");
        return Ok(());
    }
    if matches!(sub.as_str(), "remove" | "delete" | "unset") {
        let name = args
            .get(1)
            .ok_or_else(|| "Missing alias name. Usage: alias remove <name>".to_string())?
            .to_ascii_lowercase();
        if shell.config.aliases.remove(&name).is_some() {
            shell.config.save()?;
            println!("Alias removed: {}", name);
            Ok(())
        } else {
            Err(format!("Alias '{}' does not exist.", name))
        }
    } else {
        let (name, expansion) = if sub == "set" {
            let Some(n) = args.get(1) else {
                return Err("Usage: alias set <name> <command...>".into());
            };
            (n.to_ascii_lowercase(), args[2..].join(" "))
        } else {
            (args[0].to_ascii_lowercase(), args[1..].join(" "))
        };
        if expansion.trim().is_empty() {
            return Err("Missing alias expansion. Usage: alias <name> <command...>".into());
        }
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
            return Err("Alias names may only contain letters, digits, '_' and '-'.".into());
        }
        if registry().iter().any(|c| c.matches(&name)) {
            return Err(format!("Cannot alias built-in command '{}'.", name));
        }
        let blocked = ["sudo", "su", "runas", "elevate", "doas"];
        if blocked.contains(&name.as_str()) {
            return Err("That alias name is reserved.".into());
        }
        shell.config.aliases.insert(name.clone(), expansion.trim().to_string());
        shell.config.save()?;
        println!("Alias set: {} = {}", name, expansion.trim());
        Ok(())
    }
}

fn c_history(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        if shell.history.is_empty() {
            println!("History is empty.");
            return Ok(());
        }
        for (i, line) in shell.history.iter().enumerate() {
            println!("{:>4}  {}", i + 1, line);
        }
        return Ok(());
    }
    let sub = args[0].to_ascii_lowercase();
    if sub == "clear" {
        shell.history.clear();
        state::clear_history()?;
        println!("History cleared.");
        return Ok(());
    }
    let n: usize = if sub == "--tail" || sub == "tail" {
        args.get(1)
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(20)
    } else {
        sub.parse::<usize>().map_err(|_| "Usage: history [N | --tail N | clear]".to_string())?
    };
    let start = shell.history.len().saturating_sub(n);
    for (i, line) in shell.history.iter().enumerate().skip(start) {
        println!("{:>4}  {}", i + 1, line);
    }
    Ok(())
}

fn c_clear(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    print!("\x1b[2J\x1b[H");
    let _ = std::io::stdout().flush();
    Ok(())
}

fn c_version(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    println!("APex v{}", util::version());
    Ok(())
}

fn c_about(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    println!("APex v{}", util::version());
    println!("Shell for authorized penetration testing, diagnostics and system administration.");
    println!("Access model: user < admin < kernel. Privilege escalation commands are not provided.");
    println!("Data directory: {}", util::data_dir().display());
    println!("Registered commands: {}", registry().len());
    println!("Platform: {} ({})", std::env::consts::OS, std::env::consts::ARCH);
    println!("Use only on systems you own or have written authorization to test.");
    Ok(())
}

fn c_commands(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let filter = first_positional(args, &[]).unwrap_or_default().to_ascii_lowercase();
    let mut shown = 0usize;
    let mut current = "";
    for c in registry() {
        let hay = format!("{} {} {} {}", c.name, c.description, c.category, c.usage).to_ascii_lowercase();
        if !filter.is_empty() && !hay.contains(&filter) {
            continue;
        }
        if c.category != current {
            current = c.category;
            println!();
            println!("[{}]", current);
        }
        let access = if c.access == Access::User {
            String::new()
        } else {
            format!(" [{}]", c.access)
        };
        println!("  {:<12} {}{}", c.name, c.description, access);
        shown += 1;
    }
    println!();
    println!("Commands shown: {} of {}.", shown, registry().len());
    Ok(())
}

fn c_modules(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    println!("Loaded modules:");
    for (cat, count) in category_counts() {
        println!("  {:<26} {} commands", cat, count);
    }
    println!();
    println!("Modules loaded: {}.", category_counts().len());
    Ok(())
}

fn c_completion(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        println!("Completion is {}.", if shell.config.completion { "on" } else { "off" });
        println!("Usage: completion [on | off | <prefix>]");
        return Ok(());
    }
    let sub = args[0].to_ascii_lowercase();
    if sub == "on" || sub == "enable" {
        shell.config.completion = true;
        shell.config.save()?;
        println!("Completion is on.");
        return Ok(());
    }
    if sub == "off" || sub == "disable" {
        shell.config.completion = false;
        shell.config.save()?;
        println!("Completion is off.");
        return Ok(());
    }
    let prefix = sub;
    let mut matches: Vec<String> = Vec::new();
    for c in registry() {
        if c.name.to_ascii_lowercase().starts_with(&prefix) {
            matches.push(c.name.to_string());
        }
        for a in c.aliases {
            if a.to_ascii_lowercase().starts_with(&prefix) {
                matches.push(format!("{} (alias)", a));
            }
        }
    }
    matches.sort();
    matches.dedup();
    if matches.is_empty() {
        println!("No completions for '{}'.", prefix);
    } else {
        println!("{}", matches.join("  "));
    }
    Ok(())
}

fn c_config(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    if args.is_empty() || args[0].eq_ignore_ascii_case("list") || args[0].eq_ignore_ascii_case("show") {
        println!("Settings:");
        for key in state::Config::keys() {
            println!("  {:<14} = {}", key, shell.config.get_value(key).unwrap_or_default());
        }
        println!("  {:<14} = {} entries", "aliases", shell.config.aliases.len());
        println!("Config file: {}", state::config_path().display());
        return Ok(());
    }
    let sub = args[0].to_ascii_lowercase();
    match sub.as_str() {
        "get" => {
            let key = args.get(1).ok_or_else(|| "Missing key. Usage: config get <key>".to_string())?;
            match shell.config.get_value(key) {
                Some(v) => println!("{} = {}", key, v),
                None => return Err(format!("Unknown config key '{}'. Valid keys: {}.", key, state::Config::keys().join(", "))),
            }
            Ok(())
        }
        "set" => {
            let key = args.get(1).ok_or_else(|| "Missing key. Usage: config set <key> <value>".to_string())?;
            let value = args[2..].join(" ");
            if value.trim().is_empty() {
                return Err("Missing value. Usage: config set <key> <value>".into());
            }
            shell.config.set_value(key, &value)?;
            shell.config.save()?;
            println!("{} = {}", key.to_ascii_lowercase(), shell.config.get_value(key).unwrap_or_default());
            Ok(())
        }
        "reset" => {
            let keep = shell.config.clone();
            let mut fresh = state::Config::default();
            fresh.last_workspace = keep.last_workspace;
            shell.config = fresh;
            shell.config.save()?;
            println!("Settings reset to defaults.");
            Ok(())
        }
        other => Err(format!("Unknown config option '{}'. Use list|get|set|reset.", other)),
    }
}

fn c_cd(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let target = if args.is_empty() {
        std::env::var("USERPROFILE").map_err(|_| "HOME is not set.".to_string())?
    } else {
        args[0].clone()
    };
    let path = util::resolve_path(&shell.cwd, &target);
    let path = util::normalize_path(&path);
    if !path.is_dir() {
        return Err(format!("Not a directory: {}", path.display()));
    }
    let canonical = util::strip_verbatim(&fs::canonicalize(&path).map_err(|e| format!("Cannot enter '{}': {}", path.display(), e))?);
    std::env::set_current_dir(&canonical).map_err(|e| format!("Cannot enter '{}': {}", canonical.display(), e))?;
    shell.cwd = canonical.clone();
    state::update_session(&shell.session_id, |s| s.cwd = canonical.to_string_lossy().into_owned());
    println!("{}", shell.cwd.display());
    Ok(())
}

fn c_pwd(shell: &mut Shell, _a: &[String]) -> Result<(), String> {
    println!("{}", shell.cwd.display());
    Ok(())
}

fn c_exit(shell: &mut Shell, _a: &[String]) -> Result<(), String> {
    shell.flow = Flow::Exit;
    Ok(())
}

fn c_logout(shell: &mut Shell, _a: &[String]) -> Result<(), String> {
    shell.flow = Flow::Logout;
    println!("Logged out.");
    Ok(())
}

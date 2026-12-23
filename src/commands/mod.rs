

pub mod apex;
pub mod dev;
pub mod devreport;
pub mod diagnostics;
pub mod files;
pub mod hardening;
pub mod mgmt;
pub mod network;
pub mod security;
pub mod system;
pub mod testing;
pub mod threat;
pub mod users;
pub mod websec;

use std::sync::OnceLock;

use crate::state::Access;
use crate::shell::{CommandSpec, Handler};

pub fn cmd(
    name: &'static str,
    usage: &'static str,
    description: &'static str,
    category: &'static str,
    access: Access,
    handler: Handler,
) -> CommandSpec {
    CommandSpec {
        name,
        aliases: &[],
        usage,
        description,
        category,
        access,
        handler,
    }
}

pub fn cmd_aliases(
    name: &'static str,
    aliases: &'static [&'static str],
    usage: &'static str,
    description: &'static str,
    category: &'static str,
    access: Access,
    handler: Handler,
) -> CommandSpec {
    CommandSpec {
        name,
        aliases,
        usage,
        description,
        category,
        access,
        handler,
    }
}

pub fn registry() -> &'static Vec<CommandSpec> {
    static REG: OnceLock<Vec<CommandSpec>> = OnceLock::new();
    REG.get_or_init(build_registry)
}

pub fn lookup(name: &str) -> Option<&'static CommandSpec> {
    registry().iter().find(|c| c.matches(name))
}

fn build_registry() -> Vec<CommandSpec> {
    let mut all: Vec<CommandSpec> = Vec::new();
    all.extend(system::commands());
    all.extend(network::commands());
    all.extend(security::commands());
    all.extend(hardening::commands());
    all.extend(threat::commands());
    all.extend(websec::commands());
    all.extend(apex::commands());
    all.extend(crate::remote::commands());
    all.extend(dev::commands());
    all.extend(files::commands());
    all.extend(diagnostics::commands());
    all.extend(devreport::commands());
    all.extend(testing::commands());
    all.extend(users::commands());
    all.extend(mgmt::commands());
    all.extend(crate::ports::commands());
    all.extend(crate::convert::commands());
    all.extend(crate::tools::commands());
    all
}





pub fn missing(usage: &str) -> String {
    format!("Missing argument. Usage: {}", usage)
}

pub fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a.eq_ignore_ascii_case(flag))
}


pub fn flag_value(args: &[String], flag: &str) -> Option<String> {
    let prefix = format!("{}=", flag);
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a.eq_ignore_ascii_case(flag) {
            return args.get(i + 1).cloned();
        }
        if a.len() > prefix.len()
            && a.get(..prefix.len())
                .map(|p| p.eq_ignore_ascii_case(&prefix))
                .unwrap_or(false)
        {
            return Some(a[prefix.len()..].to_string());
        }
        i += 1;
    }
    None
}


pub fn positional(args: &[String], value_flags: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a.starts_with('-') && a.len() > 1 {
            let is_value_flag = value_flags
                .iter()
                .any(|f| a.eq_ignore_ascii_case(f) || a.to_ascii_lowercase().starts_with(&format!("{}=", f.to_ascii_lowercase())));
            if is_value_flag && !a.contains('=') {
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        out.push(a.clone());
        i += 1;
    }
    out
}

pub fn first_positional(args: &[String], value_flags: &[&str]) -> Option<String> {
    positional(args, value_flags).into_iter().next()
}



pub fn fill_template(template: &str, values: &[(&str, &str)]) -> String {
    let mut out = template.to_string();
    for (key, value) in values {
        out = out.replace(key, value);
    }
    out
}

pub fn parse_usize(s: &str) -> Result<usize, String> {
    s.trim()
        .parse::<usize>()
        .map_err(|_| format!("Expected a number, got '{}'.", s))
}

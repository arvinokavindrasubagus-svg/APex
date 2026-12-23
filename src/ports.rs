

use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::commands::cmd;
use crate::json::Json;
use crate::shell::{CommandSpec, Shell};
use crate::state::Access;
use crate::util;

const MAGIC: &[u8; 4] = b"APX1";
const MAX_PAYLOAD: usize = 64 * 1024 * 1024;
const KIND_TEXT: u8 = 1;
const KIND_FILE: u8 = 2;
const KIND_COMMAND: u8 = 3;
const KIND_RESPONSE: u8 = 4;
const KIND_ACK: u8 = 5;
const KIND_ERROR: u8 = 6;

pub fn commands() -> Vec<CommandSpec> {
    vec![cmd(
        "Ports",
        "Ports --list --free | Ports setup <port> | Ports listen <ip> <port> | Ports Fire --string <msg> | -F <file> | -C <command>",
        "Port discovery, setup, listening and Fire messaging",
        "Ports",
        Access::User,
        c_ports,
    )]
}

fn c_ports(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    handle(shell, args)
}

pub fn handle(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return usage();
    }
    let first = args[0].to_ascii_lowercase();
    let rest = &args[1..];
    match first.as_str() {
        "--list" | "--free" | "list" => list_cmd(rest),
        "setup" => setup_cmd(shell, rest),
        "listen" => listen_cmd(shell, rest),
        "fire" => fire_cmd(shell, rest),
        "status" | "info" => status_cmd(shell),
        "reset" | "clear" | "stop" => {
            if shell.access < Access::Admin {
                return Err(format!(
                    "Access denied. 'Ports {}' requires admin access (current: {}).",
                    first, shell.access
                ));
            }
            let mut st = load_state();
            st.active_port = 0;
            st.last_listen_ip.clear();
            st.last_listen_port = 0;
            st.target_host.clear();
            st.save()?;
            println!("Ports state cleared.");
            Ok(())
        }
        "help" | "--help" | "-h" => usage(),
        other => Err(format!(
            "Unknown Ports option '{}'. Run 'Ports --help'.",
            other
        )),
    }
}

fn usage() -> Result<(), String> {
    println!("APex Ports");
    println!("  Ports --list --free                 Find free TCP ports");
    println!("  Ports --list                        List listening TCP ports");
    println!("  Ports setup \"<PORT>\"                Configure the active port");
    println!("  Ports listen \"<IP>\" \"<PORT>\"        Listen on a port for a peer (options: --once, --timeout <sec>)");
    println!("  Ports Fire --string \"<MESSAGE>\"     Send a text message");
    println!("  Ports Fire -F \"<PATH>\"              Send a file");
    println!("  Ports Fire -C \"<COMMAND>\"           Ask the listener to run a command");
    println!("  Ports status                        Show configured port state");
    println!();
    println!("Fire options: --to <IP> --port <PORT> --timeout <sec>");
    println!("Fire uses the last listen address/port, or the configured active port, when --to/--port are omitted.");
    println!("Authorized testing use only.");
    Ok(())
}





#[derive(Clone, Default)]
pub struct PortsState {
    pub active_port: u16,
    pub target_host: String,
    pub last_listen_ip: String,
    pub last_listen_port: u16,
}

fn state_path() -> PathBuf {
    util::data_dir().join("ports.json")
}

pub fn load_state() -> PortsState {
    let mut st = PortsState::default();
    let Ok(text) = fs::read_to_string(state_path()) else { return st };
    let Ok(json) = Json::parse(&text) else { return st };
    st.active_port = json.get("active_port").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
    st.target_host = json.get("target_host").and_then(|v| v.as_str()).unwrap_or("").to_string();
    st.last_listen_ip = json.get("last_listen_ip").and_then(|v| v.as_str()).unwrap_or("").to_string();
    st.last_listen_port = json.get("last_listen_port").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
    st
}

impl PortsState {
    pub fn save(&self) -> Result<(), String> {
        let root = Json::obj(vec![
            ("active_port", Json::Num(self.active_port.to_string())),
            ("target_host", Json::str(&self.target_host)),
            ("last_listen_ip", Json::str(&self.last_listen_ip)),
            ("last_listen_port", Json::Num(self.last_listen_port.to_string())),
        ]);
        util::write_atomic(&state_path(), &root.pretty())
    }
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

fn port_is_free(port: u16) -> bool {
    TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)).is_ok()
}





fn list_cmd(args: &[String]) -> Result<(), String> {
    let lower: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
    if lower.iter().any(|a| a == "--free") {
        return list_free(args);
    }
    util::ps_print(r##"
$t = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Sort-Object LocalPort
if ($t) {
  "Listening TCP ports: " + @($t).Count
  $t | Select-Object LocalAddress, LocalPort, OwningProcess, @{n='Process';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}} | Format-Table -AutoSize | Out-String -Width 160
} else {
  "No listening TCP ports reported."
}
"##)
}

fn list_free(args: &[String]) -> Result<(), String> {
    let count = crate::commands::flag_value(args, "--count")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(25)
        .clamp(1, 200);
    let (mut start, mut end) = (1024u32, 65535u32);
    if let Some(range) = crate::commands::flag_value(args, "--range") {
        let parts: Vec<&str> = range.split('-').collect();
        if parts.len() == 2 {
            start = parts[0].parse().map_err(|_| "Invalid --range start.".to_string())?;
            end = parts[1].parse().map_err(|_| "Invalid --range end.".to_string())?;
        } else if let Ok(p) = range.parse::<u32>() {
            start = p;
            end = p.saturating_add(1000).min(65535);
        }
        if start == 0 || end > 65535 || start > end {
            return Err("Invalid --range. Use --range <start>-<end> within 1-65535.".into());
        }
    }
    let mut free: Vec<u16> = Vec::new();
    for port in start..=end {
        if port == 0 {
            continue;
        }
        if port_is_free(port as u16) {
            free.push(port as u16);
            if free.len() >= count {
                break;
            }
        }
    }
    println!("Free TCP ports (range {}-{}):", start, end);
    if free.is_empty() {
        println!("  None found.");
    } else {
        for chunk in free.chunks(8) {
            let line: Vec<String> = chunk.iter().map(|p| format!("{:<6}", p)).collect();
            println!("  {}", line.join(" "));
        }
    }
    println!("Free ports listed: {}.", free.len());
    let st = load_state();
    if st.active_port > 0 {
        println!(
            "Active port {}: {}.",
            st.active_port,
            if port_is_free(st.active_port) { "free" } else { "in use" }
        );
    }
    Ok(())
}





fn setup_cmd(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    require_admin(shell, "Ports setup")?;
    let port_str = args
        .first()
        .ok_or_else(|| "Missing port. Usage: Ports setup \"<PORT>\"".to_string())?;
    let port: u16 = port_str
        .trim()
        .parse()
        .map_err(|_| format!("Invalid port '{}'. Use a number between 1 and 65535.", port_str))?;
    if port == 0 {
        return Err("Port must be between 1 and 65535.".into());
    }
    if !port_is_free(port) {
        return Err(format!("Port {} is already in use.", port));
    }
    let mut st = load_state();
    st.active_port = port;
    st.save()?;
    util::log_activity(&shell.user, shell.access.as_str(), &format!("Ports setup {}", port));
    println!("Port {} configured. Active port: {}.", port, port);
    println!("Open the port in Windows Firewall separately if remote peers must connect.");
    Ok(())
}

fn status_cmd(shell: &mut Shell) -> Result<(), String> {
    let st = load_state();
    println!("APex access: {}", shell.access);
    if st.active_port == 0 {
        println!("Active port: none");
    } else {
        println!(
            "Active port: {} ({})",
            st.active_port,
            if port_is_free(st.active_port) { "free" } else { "in use" }
        );
    }
    if st.last_listen_port > 0 {
        println!(
            "Last listen: {}:{}",
            if st.last_listen_ip.is_empty() { "0.0.0.0" } else { &st.last_listen_ip },
            st.last_listen_port
        );
    } else {
        println!("Last listen: none");
    }
    if st.target_host.is_empty() {
        println!("Fire target: (last listen address / 127.0.0.1)");
    } else {
        println!("Fire target: {}", st.target_host);
    }
    Ok(())
}





fn listen_cmd(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    require_admin(shell, "Ports listen")?;
    let pos = crate::commands::positional(args, &["--timeout"]);
    let ip_str = pos
        .first()
        .ok_or_else(|| "Missing IP. Usage: Ports listen \"<IP>\" \"<PORT>\"".to_string())?;
    let port_str = pos
        .get(1)
        .ok_or_else(|| "Missing port. Usage: Ports listen \"<IP>\" \"<PORT>\"".to_string())?;
    let ip: IpAddr = ip_str
        .parse()
        .map_err(|_| format!("Invalid IP address '{}'.", ip_str))?;
    let port: u16 = port_str
        .trim()
        .parse()
        .map_err(|_| format!("Invalid port '{}'.", port_str))?;
    if port == 0 {
        return Err("Port must be between 1 and 65535.".into());
    }
    let once = crate::commands::has_flag(args, "--once");
    let timeout: Option<u64> = crate::commands::flag_value(args, "--timeout")
        .and_then(|v| v.parse::<u64>().ok());

    let explicit_unspecified = ip.is_unspecified();
    let ip_is_local = if ip.is_loopback() {
        true
    } else {
        TcpListener::bind(SocketAddr::new(ip, 0)).is_ok()
    };
    let any_v4 = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    let any_v6 = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
    let (bind_ip, whitelist): (IpAddr, Option<IpAddr>) = if explicit_unspecified {
        (ip, None)
    } else if ip_is_local {
        (ip, None)
    } else {
        (if ip.is_ipv4() { any_v4 } else { any_v6 }, Some(ip))
    };

    let listener = TcpListener::bind(SocketAddr::new(bind_ip, port))
        .map_err(|e| format!("Failed to listen on {}:{}: {}", bind_ip, port, e))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("Failed to configure listener: {}", e))?;

    let mut st = load_state();
    st.last_listen_ip = ip.to_string();
    st.last_listen_port = port;
    st.save()?;

    println!("Listening on {}:{}.", bind_ip, port);
    match whitelist {
        Some(peer) => println!("Accepted peer: {} (other peers are rejected).", peer),
        None => println!("Accepted peers: any."),
    }
    println!("Authorized testing use only.");
    util::log_activity(
        &shell.user,
        shell.access.as_str(),
        &format!("Ports listen {}:{}", ip, port),
    );

    let deadline = timeout.map(|s| Instant::now() + Duration::from_secs(s.max(1)));
    loop {
        if let Some(d) = deadline {
            if Instant::now() >= d {
                println!("Listener finished (timeout).");
                break;
            }
        }
        match listener.accept() {
            Ok((mut stream, peer)) => {
                if let Some(expected) = whitelist {
                    if peer.ip() != expected {
                        println!("Rejected connection from {} (not the authorized peer).", peer.ip());
                        continue;
                    }
                }
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
                println!("Connection from {}.", peer);
                if let Err(e) = handle_connection(shell, &mut stream, peer) {
                    println!("Connection ended with error: {}", e);
                }
                if once {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                util::sleep_ms(50);
            }
            Err(e) => return Err(format!("Accept failed: {}", e)),
        }
    }
    Ok(())
}

fn sanitize_filename(name: &str) -> String {
    let base = name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("received.bin")
        .trim();
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let cleaned = cleaned.trim_matches(|c| c == '.' || c == ' ').to_string();
    if cleaned.is_empty() {
        "received.bin".to_string()
    } else {
        cleaned.chars().take(180).collect()
    }
}

fn handle_connection(shell: &mut Shell, stream: &mut TcpStream, peer: SocketAddr) -> io::Result<()> {
    let (kind, payload) = read_frame(stream)?;
    match kind {
        KIND_TEXT => {
            let text = String::from_utf8_lossy(&payload);
            println!("Message from {}: {}", peer, text);
            util::log_activity(
                &shell.user,
                shell.access.as_str(),
                &format!("Ports received message from {} ({} bytes)", peer, payload.len()),
            );
            let _ = write_frame(stream, KIND_RESPONSE, b"Received.");
        }
        KIND_COMMAND => {
            let command = String::from_utf8_lossy(&payload).to_string();
            println!("Command from {}: {}", peer, command);
            #[cfg(windows)]
            let mut child = {
                let mut c = Command::new("cmd");
                c.args(["/C", &command]);
                c
            };
            #[cfg(not(windows))]
            let mut child = {
                let mut c = Command::new("sh");
                c.args(["-c", &command]);
                c
            };
            child.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
            util::hide_window(&mut child);
            let out = child.output();
            let text = match out {
                Ok(o) => {
                    let mut t = String::from_utf8_lossy(&o.stdout).into_owned();
                    let err = String::from_utf8_lossy(&o.stderr);
                    if !err.trim().is_empty() {
                        if !t.is_empty() && !t.ends_with('\n') {
                            t.push('\n');
                        }
                        t.push_str(&err);
                    }
                    if t.trim().is_empty() {
                        t = "(no output)".to_string();
                    }
                    t
                }
                Err(e) => format!("Failed to execute command: {}", e),
            };
            let text_len = text.len();
            if text_len > MAX_PAYLOAD {
                let mut truncated = text.into_bytes();
                truncated.truncate(MAX_PAYLOAD);
                let _ = write_frame(stream, KIND_RESPONSE, &truncated);
            } else {
                let _ = write_frame(stream, KIND_RESPONSE, text.as_bytes());
            }
            println!("Command completed ({} bytes output).", text_len.min(MAX_PAYLOAD));
            util::log_activity(
                &shell.user,
                shell.access.as_str(),
                &format!("Ports executed command from {}", peer),
            );
        }
        KIND_FILE => {
            let (name, data) = decode_file_payload(&payload)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            let inbox = util::inbox_dir();
            fs::create_dir_all(&inbox)?;
            let mut target = inbox.join(sanitize_filename(&name));
            if target.exists() {
                let stem = target
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("file")
                    .to_string();
                let ext = target
                    .extension()
                    .and_then(|s| s.to_str())
                    .map(|e| format!(".{}", e))
                    .unwrap_or_default();
                target = inbox.join(format!("{}-{}{}", stem, util::compact_timestamp(), ext));
            }
            fs::write(&target, &data)?;
            println!("File received: {} ({} bytes) from {}.", target.display(), data.len(), peer);
            util::log_activity(
                &shell.user,
                shell.access.as_str(),
                &format!("Ports received file from {} ({} bytes)", peer, data.len()),
            );
            let _ = write_frame(stream, KIND_ACK, target.to_string_lossy().as_bytes());
        }
        other => {
            let msg = format!("Unsupported frame type {}.", other);
            let _ = write_frame(stream, KIND_ERROR, msg.as_bytes());
        }
    }
    Ok(())
}

fn encode_file_payload(name: &str, data: &[u8]) -> Vec<u8> {
    let name_bytes = name.as_bytes();
    let name_len = name_bytes.len().min(u16::MAX as usize);
    let mut out = Vec::with_capacity(2 + name_len + data.len());
    out.extend_from_slice(&(name_len as u16).to_be_bytes());
    out.extend_from_slice(&name_bytes[..name_len]);
    out.extend_from_slice(data);
    out
}

fn decode_file_payload(payload: &[u8]) -> Result<(String, Vec<u8>), String> {
    if payload.len() < 2 {
        return Err("Invalid file frame.".into());
    }
    let name_len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
    if payload.len() < 2 + name_len {
        return Err("Invalid file frame (truncated name).".into());
    }
    let name = String::from_utf8_lossy(&payload[2..2 + name_len]).into_owned();
    let data = payload[2 + name_len..].to_vec();
    Ok((name, data))
}

fn write_frame(stream: &mut TcpStream, kind: u8, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_PAYLOAD {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "payload too large"));
    }
    stream.write_all(MAGIC)?;
    stream.write_all(&[kind])?;
    stream.write_all(&(payload.len() as u32).to_be_bytes())?;
    stream.write_all(payload)?;
    stream.flush()
}

fn read_frame(stream: &mut TcpStream) -> io::Result<(u8, Vec<u8>)> {
    let mut header = [0u8; 9];
    stream.read_exact(&mut header)?;
    if &header[..4] != MAGIC {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid frame magic"));
    }
    let kind = header[4];
    let len = u32::from_be_bytes([header[5], header[6], header[7], header[8]]) as usize;
    if len > MAX_PAYLOAD {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "frame too large"));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload)?;
    Ok((kind, payload))
}





#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum FireKind {
    Text,
    File,
    Command,
}

fn fire_cmd(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    require_admin(shell, "Ports Fire")?;
    let mut kind: Option<(FireKind, String)> = None;
    let mut host_opt: Option<String> = None;
    let mut port_opt: Option<u16> = None;
    let mut timeout_secs: u64 = 10;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].to_ascii_lowercase();
        let next = |i: &mut usize, name: &str| -> Result<String, String> {
            *i += 1;
            args.get(*i)
                .cloned()
                .ok_or_else(|| format!("Missing value for {}.", name))
        };
        match flag.as_str() {
            "--string" | "-s" => {
                let v = next(&mut i, "--string")?;
                if kind.is_some() {
                    return Err("Use only one of --string, -F or -C.".into());
                }
                kind = Some((FireKind::Text, v));
            }
            "-f" | "--file" => {
                let v = next(&mut i, "-F")?;
                if kind.is_some() {
                    return Err("Use only one of --string, -F or -C.".into());
                }
                kind = Some((FireKind::File, v));
            }
            "-c" | "--command" => {
                let v = next(&mut i, "-C")?;
                if kind.is_some() {
                    return Err("Use only one of --string, -F or -C.".into());
                }
                kind = Some((FireKind::Command, v));
            }
            "--to" | "--host" => host_opt = Some(next(&mut i, "--to")?),
            "--port" | "-p" => {
                let v = next(&mut i, "--port")?;
                let p: u16 = v
                    .parse()
                    .map_err(|_| format!("Invalid port '{}'.", v))?;
                if p == 0 {
                    return Err("Port must be between 1 and 65535.".into());
                }
                port_opt = Some(p);
            }
            "--timeout" => {
                let v = next(&mut i, "--timeout")?;
                timeout_secs = v
                    .parse::<u64>()
                    .map_err(|_| "Invalid --timeout value.".to_string())?
                    .clamp(1, 300);
            }
            other => return Err(format!("Unknown Fire option '{}'.", other)),
        }
        i += 1;
    }

    let Some((kind, value)) = kind else {
        return Err("Missing Fire payload. Use --string, -F or -C.".into());
    };
    let st = load_state();
    let host = host_opt
        .filter(|h| !h.trim().is_empty())
        .or_else(|| (!st.target_host.is_empty()).then(|| st.target_host.clone()))
        .or_else(|| {
            (!st.last_listen_ip.is_empty()
                && st.last_listen_ip != "0.0.0.0"
                && st.last_listen_ip != "::")
                .then(|| st.last_listen_ip.clone())
        })
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let port = port_opt
        .or_else(|| (st.last_listen_port > 0).then_some(st.last_listen_port))
        .or_else(|| (st.active_port > 0).then_some(st.active_port))
        .unwrap_or(shell.config.default_port);
    if port == 0 {
        return Err("No port configured. Run 'Ports setup <PORT>' or pass --port <PORT>.".into());
    }

    let payload: Vec<u8> = match kind {
        FireKind::Text => value.into_bytes(),
        FireKind::Command => value.into_bytes(),
        FireKind::File => {
            let path = util::resolve_path(&shell.cwd, &value);
            if !path.is_file() {
                return Err(format!("File not found: {}", path.display()));
            }
            let meta = fs::metadata(&path)
                .map_err(|e| format!("Failed to inspect '{}': {}", path.display(), e))?;
            if meta.len() as usize > MAX_PAYLOAD - 512 {
                return Err("File is too large (limit 64 MB).".into());
            }
            let data = fs::read(&path)
                .map_err(|e| format!("Failed to read '{}': {}", path.display(), e))?;
            let name = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("file.bin");
            encode_file_payload(name, &data)
        }
    };

    let addrs: Vec<SocketAddr> = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| format!("Failed to resolve {}:{}: {}", host, port, e))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("No addresses found for {}:{}.", host, port));
    }
    let mut addrs = addrs;
    addrs.sort_by_key(|a| a.is_ipv6());
    let addr = addrs[0];
    let timeout = Duration::from_secs(timeout_secs);
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("Failed to connect to {}: {}", addr, e))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let wire_kind = match kind {
        FireKind::Text => KIND_TEXT,
        FireKind::File => KIND_FILE,
        FireKind::Command => KIND_COMMAND,
    };
    write_frame(&mut stream, wire_kind, &payload)
        .map_err(|e| format!("Failed to send to {}: {}", addr, e))?;
    let (reply_kind, reply) = read_frame(&mut stream)
        .map_err(|e| format!("No response from {}: {}", addr, e))?;
    if reply_kind == KIND_ERROR {
        return Err(format!("Listener error: {}", String::from_utf8_lossy(&reply)));
    }
    let reply_text = String::from_utf8_lossy(&reply).into_owned();
    match kind {
        FireKind::Text => {
            println!("Delivered to {}.", addr);
            if !reply_text.trim().is_empty() && reply_text.trim() != "Received." {
                println!("Listener: {}", reply_text.trim());
            }
        }
        FireKind::File => {
            println!("File sent to {}.", addr);
            if !reply_text.trim().is_empty() {
                println!("Remote path: {}", reply_text.trim());
            }
        }
        FireKind::Command => {
            util::print_block(&reply_text);
        }
    }
    util::log_activity(
        &shell.user,
        shell.access.as_str(),
        &format!("Ports Fire {:?} to {}", kind, addr),
    );
    Ok(())
}

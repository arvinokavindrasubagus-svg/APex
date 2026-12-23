

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

use crate::commands::{cmd_aliases, flag_value, first_positional, has_flag};
use crate::shell::{CommandSpec, Shell};
use crate::state::Access;
use crate::util;

pub fn commands() -> Vec<CommandSpec> {
    vec![
        cmd_aliases(
            "Brute-Force",
            &["hydra", "bruteforce"],
            "APex Brute-Force <url> [options] | --status",
            "Built-in login and code combination tester (authorized targets only)",
            "APex Extensions",
            Access::User,
            c_hydra,
        ),
        cmd_aliases(
            "Subdomain",
            &["gobuster", "gotbuster"],
            "APex Subdomain <domain> [options] | --status",
            "Built-in DNS subdomain discovery with wordlists and combinations",
            "APex Extensions",
            Access::User,
            c_gobuster,
        ),
        cmd_aliases(
            "seclists",
            &[],
            "seclists [status|path|list [category]|get <name> [dest]|search <term>|install|update]",
            "Use the SecLists wordlists (bundled + repository)",
            "External Tools",
            Access::User,
            c_seclists,
        ),
    ]
}





fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn read_wordlist(path: &Path) -> Result<Vec<String>, String> {
    if !path.is_file() {
        return Err(format!("Wordlist not found: {}", path.display()));
    }
    let meta = fs::metadata(path).map_err(|e| format!("Failed to stat '{}': {}", path.display(), e))?;
    if meta.len() > 100 * 1024 * 1024 {
        return Err("Wordlist exceeds 100 MB; split it into smaller lists.".into());
    }
    let text = util::read_text_lossy(path)?;
    Ok(text
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect())
}

fn append_combinations(charset: &[char], length: usize, out: &mut Vec<String>) {
    let mut level = vec![String::new()];
    for _ in 0..length {
        let mut next = Vec::with_capacity(level.len().saturating_mul(charset.len()));
        for prefix in &level {
            for &ch in charset {
                let mut s = String::with_capacity(prefix.len() + ch.len_utf8());
                s.push_str(prefix);
                s.push(ch);
                next.push(s);
            }
        }
        level = next;
    }
    out.extend(level);
}

fn parse_status_list(raw: &str) -> Result<Vec<u16>, String> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let t = part.trim();
        if t.is_empty() {
            continue;
        }
        let code: u16 = t
            .parse()
            .map_err(|_| format!("Invalid HTTP status code '{}' in list.", t))?;
        if !(100..=599).contains(&code) {
            return Err(format!("HTTP status code {} is outside 100-599.", code));
        }
        out.push(code);
    }
    if out.is_empty() {
        return Err("Status list is empty.".into());
    }
    Ok(out)
}

fn join_u16(list: &[u16]) -> String {
    list.iter().map(|c| c.to_string()).collect::<Vec<_>>().join(",")
}





#[derive(Clone)]
struct HttpTarget {
    scheme: String,
    host: String,
    port: u16,
    path: String,
}

impl HttpTarget {
    fn display_url(&self) -> String {
        format!("{}://{}:{}{}", self.scheme, self.host, self.port, self.path)
    }

    fn host_header(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if (self.scheme == "http" && self.port == 80) || (self.scheme == "https" && self.port == 443) {
            host
        } else {
            format!("{}:{}", host, self.port)
        }
    }
}

fn parse_http_target(raw: &str) -> Result<HttpTarget, String> {
    let t = raw.trim();
    if t.is_empty() {
        return Err("Target URL is empty.".into());
    }
    let (scheme, rest) = if let Some(r) = t.strip_prefix("http://") {
        ("http", r)
    } else if let Some(r) = t.strip_prefix("https://") {
        ("https", r)
    } else if t.contains("://") {
        return Err("Only http:// and https:// targets are supported.".into());
    } else {
        ("http", t)
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err(format!("Target '{}' has no host.", raw));
    }
    let (host, port) = if let Some(after) = authority.strip_prefix('[') {
        let end = after
            .find(']')
            .ok_or_else(|| "Invalid IPv6 host in target URL.".to_string())?;
        let host = after[..end].to_string();
        let rest = &after[end + 1..];
        let port = if let Some(p) = rest.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| "Invalid port in target URL.".to_string())?
        } else if rest.is_empty() {
            if scheme == "https" { 443 } else { 80 }
        } else {
            return Err("Invalid target URL authority.".into());
        };
        (host, port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.is_empty() {
            return Err("Invalid target URL host.".into());
        }
        let port: u16 = p
            .parse()
            .map_err(|_| "Invalid port in target URL.".to_string())?;
        (h.to_string(), port)
    } else {
        (
            authority.to_string(),
            if scheme == "https" { 443 } else { 80 },
        )
    };
    if port == 0 {
        return Err("Port must be between 1 and 65535.".into());
    }
    Ok(HttpTarget {
        scheme: scheme.to_string(),
        host,
        port,
        path: path.to_string(),
    })
}

fn decode_chunked(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let Some(rel) = data[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let line = String::from_utf8_lossy(&data[pos..pos + rel]);
        let size_str = line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_str, 16) else {
            break;
        };
        pos += rel + 2;
        if size == 0 {
            break;
        }
        if pos + size > data.len() {
            out.extend_from_slice(&data[pos..]);
            break;
        }
        out.extend_from_slice(&data[pos..pos + size]);
        pos += size;
        if data.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        }
    }
    out
}

fn parse_http_response(raw: &[u8]) -> Result<(u16, String), String> {
    if raw.is_empty() {
        return Err("Empty response from server.".to_string());
    }
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n");
    let (head, body) = match split {
        Some(i) => (&raw[..i], &raw[i + 4..]),
        None => (raw, &raw[raw.len()..]),
    };
    let head_text = String::from_utf8_lossy(head);
    let mut lines = head_text.lines();
    let status_line = lines.next().unwrap_or("");
    let mut parts = status_line.split_whitespace();
    let first = parts.next().unwrap_or("");
    if !first.starts_with("HTTP/") {
        return Err(format!("Unexpected response: {}", util::truncate_chars(status_line, 60)));
    }
    let code: u16 = parts
        .next()
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| format!("Unexpected HTTP status line: {}", status_line))?;
    let mut chunked = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }
    let body_bytes: Vec<u8> = if chunked {
        decode_chunked(body)
    } else {
        body.to_vec()
    };
    Ok((code, String::from_utf8_lossy(&body_bytes).into_owned()))
}

fn https_form_attempt(
    target: &HttpTarget,
    method: &str,
    field_user: &str,
    field_pass: &str,
    user: &str,
    pass: &str,
    timeout_ms: u64,
) -> Result<(u16, String), String> {
    let encoded = format!(
        "{}={}&{}={}",
        url_encode(field_user),
        url_encode(user),
        url_encode(field_pass),
        url_encode(pass)
    );
    let (url, body): (String, Option<String>) = if method == "GET" {
        let sep = if target.path.contains('?') { '&' } else { '?' };
        (
            format!(
                "{}://{}{}{}{}",
                target.scheme,
                target.host_header(),
                target.path,
                sep,
                encoded
            ),
            None,
        )
    } else {
        (
            format!("{}://{}{}", target.scheme, target.host_header(), target.path),
            Some(encoded),
        )
    };
    let body_init = match &body {
        Some(b) => format!("$body = {}", util::ps_quote(b)),
        None => "$body = $null".to_string(),
    };
    let script = format!(
        r##"
$url = {url}
$method = {method}
{body_init}
$timeout = {timeout}
$status = -1
$err = ''
$bodyOut = ''
try {{
  $req = [System.Net.HttpWebRequest]::Create($url)
  $req.Method = $method
  $req.Timeout = $timeout
  $req.ReadWriteTimeout = $timeout
  $req.AllowAutoRedirect = $false
  $req.UserAgent = 'APex/{ver}'
  if ($null -ne $body) {{
    $bytes = [System.Text.Encoding]::UTF8.GetBytes([string]$body)
    $req.ContentType = 'application/x-www-form-urlencoded'
    $req.ContentLength = $bytes.Length
    $rs = $req.GetRequestStream()
    $rs.Write($bytes, 0, $bytes.Length)
    $rs.Close()
  }}
  try {{ $resp = $req.GetResponse() }} catch [System.Net.WebException] {{ if ($_.Exception.Response) {{ $resp = $_.Exception.Response }} else {{ throw }} }}
  $status = [int]$resp.StatusCode
  $stream = $resp.GetResponseStream()
  if ($stream) {{
    $reader = New-Object System.IO.StreamReader($stream, [System.Text.Encoding]::UTF8)
    $bodyOut = $reader.ReadToEnd()
    $reader.Close()
  }}
  $resp.Close()
}} catch {{
  $err = $_.Exception.Message
}}
if ($bodyOut.Length -gt 65536) {{ $bodyOut = $bodyOut.Substring(0, 65536) }}
$b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($bodyOut))
"APEX_STATUS=" + $status
"APEX_ERROR=" + ($err -replace "`r|`n", ' ')
"APEX_BODY_B64=" + $b64
"##,
        url = util::ps_quote(&url),
        method = util::ps_quote(method),
        body_init = body_init,
        timeout = timeout_ms,
        ver = util::version()
    );
    let out = util::powershell(&script)?;
    let mut status = -1i64;
    let mut err = String::new();
    let mut b64 = String::new();
    for line in out.lines() {
        if let Some(v) = line.strip_prefix("APEX_STATUS=") {
            status = v.trim().parse().unwrap_or(-1);
        } else if let Some(v) = line.strip_prefix("APEX_ERROR=") {
            err = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("APEX_BODY_B64=") {
            b64 = v.trim().to_string();
        }
    }
    if status < 0 {
        return Err(if err.is_empty() {
            "HTTPS request failed.".to_string()
        } else {
            err
        });
    }
    let body_text = if b64.is_empty() {
        String::new()
    } else {
        crate::commands::dev::base64_decode(&b64)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default()
    };
    Ok((status as u16, body_text))
}

fn http_form_attempt(
    target: &HttpTarget,
    method: &str,
    field_user: &str,
    field_pass: &str,
    user: &str,
    pass: &str,
    timeout_ms: u64,
) -> Result<(u16, String), String> {
    if target.scheme == "https" {
        return https_form_attempt(target, method, field_user, field_pass, user, pass, timeout_ms);
    }
    let timeout = Duration::from_millis(timeout_ms);
    let encoded = format!(
        "{}={}&{}={}",
        url_encode(field_user),
        url_encode(user),
        url_encode(field_pass),
        url_encode(pass)
    );
    let (path, body) = if method == "GET" {
        let sep = if target.path.contains('?') { '&' } else { '?' };
        (format!("{}{}{}", target.path, sep, encoded), String::new())
    } else {
        (target.path.clone(), encoded)
    };
    let req = if method == "GET" {
        format!(
            "GET {} HTTP/1.0\r\nHost: {}\r\nUser-Agent: APex/{}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            path,
            target.host_header(),
            util::version()
        )
    } else {
        format!(
            "POST {} HTTP/1.0\r\nHost: {}\r\nUser-Agent: APex/{}\r\nAccept: */*\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            path,
            target.host_header(),
            util::version(),
            body.len(),
            body
        )
    };
    let addrs: Vec<_> = (target.host.as_str(), target.port)
        .to_socket_addrs()
        .map_err(|e| format!("Cannot resolve {}: {}", target.host, e))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("Cannot resolve {}.", target.host));
    }
    let mut stream = None;
    let mut last_err = String::new();
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last_err = format!("Connection failed: {}", e),
        }
    }
    let mut stream = stream.ok_or(last_err)?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("Failed to send request: {}", e))?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() >= 1_048_576 {
                    break;
                }
            }
            Err(e) => {
                if raw.is_empty() {
                    return Err(format!("Failed to read response: {}", e));
                }
                break;
            }
        }
    }
    parse_http_response(&raw)
}

fn looks_like_success_body(body: &str, code: u16) -> bool {
    if !(200..300).contains(&code) {
        return false;
    }
    let lower = body.to_ascii_lowercase();
    let fail_markers = [
        "invalid password",
        "invalid credentials",
        "incorrect password",
        "wrong password",
        "login failed",
        "authentication failed",
        "invalid username",
        "invalid login",
        "bad credentials",
        "access denied",
        "not authorized",
        "unauthorized",
        "try again",
        "login error",
        "sign in failed",
        "could not log in",
        "couldn't log in",
    ];
    if fail_markers.iter().any(|m| lower.contains(m)) {
        return false;
    }
    let success_markers = [
        "dashboard",
        "logout",
        "log out",
        "sign out",
        "welcome",
        "logged in",
        "login successful",
        "successfully logged in",
        "my account",
    ];
    success_markers.iter().any(|m| lower.contains(m))
}

#[derive(Clone)]
struct BruteJob {
    raw_user: String,
    raw_pass: String,
    try_user: String,
    try_pass: String,
}

fn describe_bruteforce(job: &BruteJob, pattern_custom: bool) -> String {
    if job.raw_user.is_empty() {
        if pattern_custom {
            format!("value='{}'", job.try_pass)
        } else {
            format!("code='{}'", job.raw_pass)
        }
    } else if pattern_custom {
        format!("user='{}' value='{}'", job.raw_user, job.try_pass)
    } else {
        format!("user='{}' pass='{}'", job.raw_user, job.raw_pass)
    }
}

fn print_bruteforce_help() {
    println!("APex Brute-Force - built-in login and code combination tester (alias: hydra)");
    println!();
    println!("Usage:");
    println!("  APex Brute-Force <url> [options]");
    println!("  hydra <url> [options]");
    println!();
    println!("Target:");
    println!("  <url>                   http:// or https:// endpoint (POST by default)");
    println!();
    println!("Options:");
    println!("  --user <name>           single username (optional; empty when omitted)");
    println!("  --userlist <file>       username wordlist (one per line)");
    println!("  --passlist <file>       password wordlist (one per line)");
    println!("  --password <text>       single password candidate");
    println!("  --code <text>           single code candidate (same as --password)");
    println!("  --generate              generate combinations from --charset");
    println!("  --charset <chars>       characters for --generate (default: 0123456789)");
    println!("  --length <n>            combination length 1-8 (default: 4)");
    println!("  --pattern <template>    password-field template using {{p}} and {{u}} (default: {{p}})");
    println!("  --method <GET|POST>     form submission method (default: POST)");
    println!("  --field-user <name>     username form field (default: username)");
    println!("  --field-pass <name>     password form field (default: password)");
    println!("  --threads <n>           worker threads 1-32 (default: 4)");
    println!("  --delay <ms>            pause between attempts per worker");
    println!("  --timeout <ms>          connect/read timeout (default: 5000)");
    println!("  --success <codes>       success status codes (default: 302,303)");
    println!("  --fail <codes>          failure status codes (default: 401,403)");
    println!("  --dry-run               print the plan and first attempts without sending");
    println!("  --status                show this help and engine status");
    println!();
    println!("Examples:");
    println!("  APex Brute-Force http://127.0.0.1:8080/login --user admin --generate --charset 0123456789 --length 4");
    println!("  APex Brute-Force http://127.0.0.1:8080/login --user admin --passlist passwords.txt --success 200 --fail 401");
    println!("  APex Brute-Force http://127.0.0.1:8080/login --user admin --generate --length 4 --dry-run");
    println!();
    println!("Status: built-in engine (no external Hydra binary required).");
    println!("Scope: authorized security testing only. Only test systems you own or have written permission to test.");
}

pub fn c_hydra(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    if args.is_empty()
        || args[0].eq_ignore_ascii_case("--status")
        || args[0].eq_ignore_ascii_case("status")
        || args[0].eq_ignore_ascii_case("--help")
        || args[0].eq_ignore_ascii_case("-h")
    {
        print_bruteforce_help();
        return Ok(());
    }
    let value_flags = [
        "--user",
        "--username",
        "--userlist",
        "--passlist",
        "--password",
        "--charset",
        "--length",
        "--pattern",
        "--code",
        "--field-user",
        "--field-pass",
        "--method",
        "--threads",
        "--delay",
        "--timeout",
        "--success",
        "--fail",
    ];
    let target_arg = first_positional(args, &value_flags)
        .ok_or_else(|| "Missing target URL. Usage: APex Brute-Force <url> [options]".to_string())?;
    let target = parse_http_target(&target_arg)?;
    let method = flag_value(args, "--method")
        .unwrap_or_else(|| "POST".into())
        .to_ascii_uppercase();
    if method != "GET" && method != "POST" {
        return Err("Unsupported --method. Use GET or POST.".into());
    }
    let field_user = flag_value(args, "--field-user").unwrap_or_else(|| "username".into());
    let field_pass = flag_value(args, "--field-pass").unwrap_or_else(|| "password".into());
    let single_user = flag_value(args, "--user").or_else(|| flag_value(args, "--username"));
    let userlist_path = flag_value(args, "--userlist");
    let passlist_path = flag_value(args, "--passlist");
    let single_pass = flag_value(args, "--password");
    let code = flag_value(args, "--code");
    let pattern = flag_value(args, "--pattern").unwrap_or_else(|| "{p}".into());
    let pattern_custom = pattern != "{p}";
    let charset = flag_value(args, "--charset").unwrap_or_else(|| "0123456789".into());
    if charset.is_empty() {
        return Err("--charset must not be empty.".into());
    }
    let charset_chars: Vec<char> = charset.chars().collect();
    let length: usize = flag_value(args, "--length")
        .map(|v| v.parse().map_err(|_| "Invalid --length value.".to_string()))
        .transpose()?
        .unwrap_or(4)
        .clamp(1, 8);
    let mut estimate: u128 = 1;
    for _ in 0..length {
        estimate = estimate.saturating_mul(charset_chars.len() as u128);
        if estimate > 1_000_000_000 {
            estimate = 1_000_000_000;
            break;
        }
    }
    if estimate > 2_000_000 {
        return Err(format!(
            "Combination space is too large ({} combinations). Reduce --length, use a smaller --charset, or provide --passlist.",
            estimate
        ));
    }
    let generate = has_flag(args, "--generate");
    let dry_run = has_flag(args, "--dry-run");
    let threads: usize = flag_value(args, "--threads")
        .map(|v| v.parse().map_err(|_| "Invalid --threads value.".to_string()))
        .transpose()?
        .unwrap_or(4)
        .clamp(1, 32);
    let delay: u64 = flag_value(args, "--delay")
        .map(|v| v.parse().map_err(|_| "Invalid --delay value.".to_string()))
        .transpose()?
        .unwrap_or(0)
        .clamp(0, 10_000);
    let timeout_ms: u64 = flag_value(args, "--timeout")
        .map(|v| v.parse().map_err(|_| "Invalid --timeout value.".to_string()))
        .transpose()?
        .unwrap_or(5000)
        .clamp(200, 60_000);
    let success_raw = flag_value(args, "--success");
    let success: Vec<u16> = match &success_raw {
        Some(v) => parse_status_list(v)?,
        None => vec![302, 303],
    };
    let fail: Vec<u16> = match flag_value(args, "--fail") {
        Some(v) => parse_status_list(&v)?,
        None => vec![401, 403],
    };
    if let Some(c) = &code {
        if c.is_empty() || c.chars().count() > 64 {
            return Err("--code must be between 1 and 64 characters.".into());
        }
    }
    
    let (users, user_source): (Vec<String>, String) = if let Some(u) = &single_user {
        (vec![u.clone()], format!("single user '{}'", u))
    } else if let Some(path) = &userlist_path {
        let p = util::resolve_path(&shell.cwd, path);
        let list = read_wordlist(&p)?;
        if list.is_empty() {
            return Err(format!("Username list is empty: {}", p.display()));
        }
        (list, p.display().to_string())
    } else {
        (vec![String::new()], "(none)".to_string())
    };
    
    let mut candidates: Vec<String> = Vec::new();
    let mut sources: Vec<String> = Vec::new();
    if let Some(pw) = &single_pass {
        candidates.push(pw.clone());
        sources.push("single password".into());
    }
    if let Some(path) = &passlist_path {
        let p = util::resolve_path(&shell.cwd, path);
        let list = read_wordlist(&p)?;
        if list.is_empty() {
            return Err(format!("Password list is empty: {}", p.display()));
        }
        sources.push(format!("wordlist {} ({} entries)", p.display(), list.len()));
        candidates.extend(list);
    }
    if let Some(c) = &code {
        candidates.push(c.clone());
        sources.push("code".into());
    }
    if generate {
        let before = candidates.len();
        let mut combos = Vec::new();
        append_combinations(&charset_chars, length, &mut combos);
        sources.push(format!(
            "combinations {}^{} from charset '{}' ({} generated)",
            charset_chars.len(),
            length,
            charset,
            combos.len()
        ));
        candidates.extend(combos);
        let _ = before;
    }
    candidates.retain(|c| !c.is_empty());
    if candidates.is_empty() {
        return Err("No password candidates. Provide --passlist, --password/--code, or --generate.".into());
    }
    if candidates.len() > 2_000_000 {
        return Err(format!(
            "Too many password candidates ({}). Limit lists to 2,000,000 entries.",
            candidates.len()
        ));
    }
    let mut jobs: Vec<BruteJob> = Vec::with_capacity(users.len().saturating_mul(candidates.len()));
    for u in &users {
        for p in &candidates {
            let try_pass = pattern.replace("{p}", p).replace("{u}", u);
            jobs.push(BruteJob {
                raw_user: u.clone(),
                raw_pass: p.clone(),
                try_user: u.clone(),
                try_pass,
            });
        }
    }
    let total = jobs.len();
    println!("APex Brute-Force");
    println!("----------------");
    println!("Target:      {} {}", method, target.display_url());
    println!("Candidates:  {} user(s) x {} password(s) = {}", users.len(), candidates.len(), total);
    println!("Sources:     users: {} | passwords: {}", user_source, sources.join(" + "));
    println!(
        "Detection:   success HTTP [{}] | failure HTTP [{}] | threads {} | delay {} ms | timeout {} ms",
        join_u16(&success),
        join_u16(&fail),
        threads,
        delay,
        timeout_ms
    );
    println!("Scope:       authorized testing only; use only on systems you own or have written permission to test.");
    if dry_run {
        println!();
        println!("Dry run: {} attempt(s) would be sent. First 12:", total);
        for (i, job) in jobs.iter().take(12).enumerate() {
            println!("  {:>4}. {}", i + 1, describe_bruteforce(job, pattern_custom));
        }
        if total > 12 {
            println!("  ... ({} more)", total - 12);
        }
        return Ok(());
    }
    let jobs = Arc::new(jobs);
    let next = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicUsize::new(0));
    let (tx, rx) = mpsc::channel::<(usize, Result<(u16, String), String>)>();
    let start = Instant::now();
    let mut handles = Vec::new();
    for _ in 0..threads.min(total) {
        let jobs = Arc::clone(&jobs);
        let next = Arc::clone(&next);
        let stop = Arc::clone(&stop);
        let tx = tx.clone();
        let target = target.clone();
        let method = method.clone();
        let field_user = field_user.clone();
        let field_pass = field_pass.clone();
        let success = success.clone();
        let fail = fail.clone();
        let success_raw = success_raw.clone();
        handles.push(thread::spawn(move || loop {
            if stop.load(Ordering::Relaxed) != 0 {
                break;
            }
            let idx = next.fetch_add(1, Ordering::Relaxed);
            if idx >= jobs.len() {
                break;
            }
            if delay > 0 && idx > 0 {
                thread::sleep(Duration::from_millis(delay));
            }
            let job = &jobs[idx];
            let result = http_form_attempt(
                &target,
                &method,
                &field_user,
                &field_pass,
                &job.try_user,
                &job.try_pass,
                timeout_ms,
            );
            let hit = match &result {
                Ok((code, body)) => {
                    if fail.contains(code) {
                        false
                    } else if success.contains(code) {
                        true
                    } else {
                        success_raw.is_none() && looks_like_success_body(body, *code)
                    }
                }
                Err(_) => false,
            };
            if hit {
                stop.store(1, Ordering::Relaxed);
            }
            let _ = tx.send((idx, result));
            if hit {
                break;
            }
        }));
    }
    drop(tx);
    let mut done = 0usize;
    let mut errors = 0usize;
    let mut error_sample = String::new();
    let mut hits: Vec<(usize, u16, String)> = Vec::new();
    let mut status_counts: BTreeMap<u16, usize> = BTreeMap::new();
    let mut last_report = Instant::now();
    for (idx, result) in rx {
        done += 1;
        match &result {
            Ok((code, body)) => {
                *status_counts.entry(*code).or_insert(0) += 1;
                let hit = if fail.contains(code) {
                    false
                } else if success.contains(code) {
                    true
                } else {
                    success_raw.is_none() && looks_like_success_body(body, *code)
                };
                if hit {
                    println!(
                        "  [HIT]  #{}  {} -> HTTP {}",
                        idx + 1,
                        describe_bruteforce(&jobs[idx], pattern_custom),
                        code
                    );
                    hits.push((idx, *code, body.clone()));
                }
            }
            Err(e) => {
                errors += 1;
                if error_sample.is_empty() {
                    error_sample = e.clone();
                }
            }
        }
        if last_report.elapsed() >= Duration::from_millis(400) && done < total {
            last_report = Instant::now();
            print!(
                "\r  Progress: {}/{} attempts | hits {} | errors {}   ",
                done,
                total,
                hits.len(),
                errors
            );
            let _ = std::io::stdout().flush();
        }
    }
    if done >= 400 {
        println!();
    }
    for h in handles {
        let _ = h.join();
    }
    let elapsed = start.elapsed().as_secs_f64();
    println!();
    println!(
        "Attempts: {} of {} completed | errors: {} | elapsed: {:.2} s",
        done, total, errors, elapsed
    );
    if !status_counts.is_empty() {
        let dist: Vec<String> = status_counts.iter().map(|(c, n)| format!("{} x{}", c, n)).collect();
        println!("Status codes: {}", dist.join(", "));
    }
    if errors > 0 && done == errors {
        println!("Note: every attempt failed at the transport level: {}", error_sample);
    } else if errors > 0 && !error_sample.is_empty() {
        println!("First transport error: {}", error_sample);
    }
    if hits.is_empty() {
        println!("Result: no matching credentials found.");
    } else {
        println!("Result: {} match(es) found.", hits.len());
        for (idx, code, body) in &hits {
            let flat: String = body
                .chars()
                .take(120)
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect();
            let preview = flat.trim();
            println!(
                "  {} (HTTP {}){}",
                describe_bruteforce(&jobs[*idx], pattern_custom),
                code,
                if preview.is_empty() {
                    String::new()
                } else {
                    format!(" | body: {}", preview)
                }
            );
        }
    }
    Ok(())
}





fn normalize_domain(raw: &str) -> Result<String, String> {
    let mut d = raw.trim().to_ascii_lowercase();
    for prefix in ["http://", "https://"] {
        if let Some(rest) = d.strip_prefix(prefix) {
            d = rest.to_string();
        }
    }
    if let Some(i) = d.find('/') {
        d.truncate(i);
    }
    if !d.contains(']') {
        if let Some(i) = d.rfind(':') {
            if !d[i + 1..].is_empty() && d[i + 1..].chars().all(|c| c.is_ascii_digit()) {
                d.truncate(i);
            }
        }
    }
    let d = d.trim_matches('.').to_string();
    if d.is_empty() || d.len() > 253 {
        return Err(format!("Invalid domain '{}'.", raw));
    }
    let valid = d.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
    if !valid || !d.contains('.') || d.starts_with('-') || d.ends_with('-') || d.contains("..") {
        return Err(format!("Invalid domain '{}'. Use a name such as example.com.", raw));
    }
    Ok(d)
}

fn normalize_labels(domain: &str, labels: Vec<String>, include_numeric: bool) -> Vec<String> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    let suffix = format!(".{}", domain);
    for raw in labels {
        let mut l = raw.trim().to_ascii_lowercase();
        if l.is_empty() || l.len() > 63 {
            continue;
        }
        if l.ends_with(&suffix) {
            l.truncate(l.len() - suffix.len());
        } else if l == domain {
            continue;
        }
        let l = l.trim_matches('.').trim_matches('-').to_string();
        if l.is_empty() || l.len() > 63 {
            continue;
        }
        if !l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.') || l.contains("..") {
            continue;
        }
        if !include_numeric && l.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if seen.insert(l.clone()) {
            out.push(l);
        }
    }
    out
}

fn resolve_host(fqdn: &str, timeout_ms: u64) -> Result<Vec<String>, String> {
    let (tx, rx) = mpsc::channel::<Result<Vec<String>, String>>();
    let host = fqdn.to_string();
    thread::spawn(move || {
        let result = match (host.as_str(), 80u16).to_socket_addrs() {
            Ok(addrs) => {
                let mut ips: Vec<String> = addrs.map(|a| a.ip().to_string()).collect();
                ips.sort();
                ips.dedup();
                if ips.is_empty() {
                    Err("no addresses".to_string())
                } else {
                    Ok(ips)
                }
            }
            Err(e) => Err(e.to_string()),
        };
        let _ = tx.send(result);
    });
    match rx.recv_timeout(Duration::from_millis(timeout_ms)) {
        Ok(r) => r,
        Err(_) => Err("DNS timeout".to_string()),
    }
}

fn optional_flag_value(args: &[String], flag: &str) -> Option<String> {
    let prefix = format!("{}=", flag);
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a.eq_ignore_ascii_case(flag) {
            return match args.get(i + 1) {
                Some(v) if !v.starts_with('-') => Some(v.clone()),
                _ => Some(String::new()),
            };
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

fn print_subdomain_help() {
    println!("APex Subdomain - built-in DNS subdomain discovery (aliases: gobuster, gotbuster)");
    println!();
    println!("Usage:");
    println!("  APex Subdomain <domain> [options]");
    println!("  gobuster <domain> [options]");
    println!();
    println!("Options:");
    println!("  --wordlist <file>       label wordlist (default: bundled SecLists subdomains.txt)");
    println!("  --generate [set]        generate combinations: alnum (default), alpha, digits, hex, all, or custom chars");
    println!("  --charset <chars>       custom character set for generated labels (implies --generate)");
    println!("  --min-length <n>        minimum label length 1-4 for --generate (default: 1)");
    println!("  --max-length <n>        maximum label length 1-4 for --generate (default: 3)");
    println!("  --length <n>            fixed label length for --generate (sets min and max)");
    println!("  --combine <a,b,...>     add prefix/suffix combinations such as dev-api, api-dev, api1");
    println!("  --threads <n>           worker threads 1-64 (default: 16)");
    println!("  --timeout <ms>          per-lookup timeout (default: 1500)");
    println!("  --dry-run               print candidates without querying DNS");
    println!("  --status                show this help and engine status");
    println!();
    println!("Examples:");
    println!("  APex Subdomain example.com");
    println!("  APex Subdomain example.com --generate alnum --max-length 2 --dry-run");
    println!("  APex Subdomain example.com --wordlist subdomains.txt --combine dev,test,staging");
    println!();
    println!("Status: built-in resolver engine (no external Gobuster binary required).");
    println!("Scope: authorized DNS discovery only. Only test domains you are authorized to test.");
}

pub fn c_gobuster(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    if args.is_empty()
        || args[0].eq_ignore_ascii_case("--status")
        || args[0].eq_ignore_ascii_case("status")
        || args[0].eq_ignore_ascii_case("--help")
        || args[0].eq_ignore_ascii_case("-h")
    {
        print_subdomain_help();
        return Ok(());
    }
    let value_flags = [
        "--wordlist",
        "--charset",
        "--length",
        "--min-length",
        "--max-length",
        "--combine",
        "--threads",
        "--timeout",
        "--domain",
    ];
    let domain_raw = first_positional(args, &value_flags)
        .or_else(|| flag_value(args, "--domain"))
        .ok_or_else(|| "Missing domain. Usage: APex Subdomain <domain> [options]".to_string())?;
    let domain = normalize_domain(&domain_raw)?;
    let mut labels: Vec<String> = Vec::new();
    let mut sources: Vec<String> = Vec::new();
    let wordlist_path = flag_value(args, "--wordlist");
    let wordlist_file = wordlist_path
        .as_ref()
        .map(|p| util::resolve_path(&shell.cwd, p));
    if let Some(p) = &wordlist_file {
        let words = read_wordlist(p)?;
        if words.is_empty() {
            return Err(format!("Wordlist is empty: {}", p.display()));
        }
        sources.push(format!("wordlist {} ({} entries)", p.display(), words.len()));
        labels.extend(words);
    } else {
        let bundled = crate::tools::ensure_bundled_public()?.join("subdomains.txt");
        let words = read_wordlist(&bundled)?;
        sources.push(format!("bundled subdomains.txt ({} entries)", words.len()));
        labels.extend(words);
    }
    let generate_val = optional_flag_value(args, "--generate");
    let charset = flag_value(args, "--charset");
    let mut generate_mode = false;
    if generate_val.is_some() || charset.is_some() {
        generate_mode = true;
        let mut g = generate_val.clone().unwrap_or_default();
        if g.is_empty() || g.eq_ignore_ascii_case(&domain) {
            g = "alnum".to_string();
        }
        let default_chars: Vec<char> = match g.to_ascii_lowercase().as_str() {
            "alpha" | "letters" => "abcdefghijklmnopqrstuvwxyz".chars().collect(),
            "alnum" | "alphanumeric" => "abcdefghijklmnopqrstuvwxyz0123456789".chars().collect(),
            "hex" => "0123456789abcdef".chars().collect(),
            "digit" | "digits" | "numeric" | "numbers" => "0123456789".chars().collect(),
            "all" => "abcdefghijklmnopqrstuvwxyz0123456789-".chars().collect(),
            custom => custom.chars().collect(),
        };
        let chars: Vec<char> = match &charset {
            Some(c) => {
                let c = c.trim().to_ascii_lowercase();
                if c.is_empty() {
                    return Err("--charset must not be empty.".into());
                }
                c.chars().collect()
            }
            None => default_chars,
        };
        let min_len: usize = flag_value(args, "--min-length")
            .or_else(|| flag_value(args, "--length"))
            .map(|v| v.parse().map_err(|_| "Invalid --min-length value.".to_string()))
            .transpose()?
            .unwrap_or(1)
            .clamp(1, 4);
        let max_len: usize = flag_value(args, "--max-length")
            .or_else(|| flag_value(args, "--length"))
            .map(|v| v.parse().map_err(|_| "Invalid --max-length value.".to_string()))
            .transpose()?
            .unwrap_or(3)
            .clamp(1, 4);
        if max_len < min_len {
            return Err("--max-length must be greater than or equal to --min-length.".into());
        }
        let mut estimate: u128 = 0;
        for len in min_len..=max_len {
            let mut n: u128 = 1;
            for _ in 0..len {
                n = n.saturating_mul(chars.len() as u128);
                if n > 5_000_000 {
                    n = 5_000_000;
                    break;
                }
            }
            estimate = estimate.saturating_add(n);
            if estimate > 5_000_000 {
                estimate = 5_000_000;
                break;
            }
        }
        if estimate > 50_000 {
            return Err(format!(
                "Generated combination space is too large ({} combinations). Lower --max-length or use a smaller --charset.",
                estimate
            ));
        }
        let mut combos = Vec::new();
        for len in min_len..=max_len {
            append_combinations(&chars, len, &mut combos);
        }
        sources.push(format!(
            "generated {} combination(s) from {} char(s), length {}-{}",
            combos.len(),
            chars.len(),
            min_len,
            max_len
        ));
        labels.extend(combos);
    }
    let combine_raw = flag_value(args, "--combine");
    if let Some(raw) = &combine_raw {
        let affixes: Vec<String> = raw
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if affixes.is_empty() {
            return Err("--combine requires at least one prefix or suffix.".into());
        }
        let base: Vec<String> = labels
            .iter()
            .map(|l| l.trim().to_ascii_lowercase())
            .filter(|l| !l.is_empty() && l.len() <= 40)
            .collect();
        let mut extra: Vec<String> = Vec::new();
        for a in &affixes {
            for b in &base {
                extra.push(format!("{}-{}", a, b));
                extra.push(format!("{}-{}", b, a));
                extra.push(format!("{}{}", a, b));
                extra.push(format!("{}{}", b, a));
            }
        }
        sources.push(format!(
            "combinations with {} ({} prefix/suffix)",
            affixes.join(","),
            affixes.len()
        ));
        labels.extend(extra);
    }
    let labels = normalize_labels(&domain, labels, generate_mode || combine_raw.is_some());
    if labels.is_empty() {
        return Err("No valid subdomain labels to try.".into());
    }
    let threads: usize = flag_value(args, "--threads")
        .map(|v| v.parse().map_err(|_| "Invalid --threads value.".to_string()))
        .transpose()?
        .unwrap_or(16)
        .clamp(1, 64);
    let timeout_ms: u64 = flag_value(args, "--timeout")
        .map(|v| v.parse().map_err(|_| "Invalid --timeout value.".to_string()))
        .transpose()?
        .unwrap_or(1500)
        .clamp(200, 30_000);
    let dry_run = has_flag(args, "--dry-run");
    println!("APex Subdomain");
    println!("--------------");
    println!("Domain:     {}", domain);
    println!("Candidates: {} unique subdomain(s)", labels.len());
    println!("Sources:    {}", sources.join(" + "));
    println!("Threads:    {} | timeout {} ms", threads, timeout_ms);
    println!("Scope:      authorized DNS discovery only; use only on domains you are authorized to test.");
    if dry_run {
        println!();
        println!("Dry run: first 20 candidates:");
        for (i, l) in labels.iter().take(20).enumerate() {
            println!("  {:>4}. {}.{}", i + 1, l, domain);
        }
        if labels.len() > 20 {
            println!("  ... ({} more)", labels.len() - 20);
        }
        return Ok(());
    }
    let labels = Arc::new(labels);
    let next = Arc::new(AtomicUsize::new(0));
    let (tx, rx) = mpsc::channel::<(usize, Result<Vec<String>, String>)>();
    let start = Instant::now();
    let mut handles = Vec::new();
    for _ in 0..threads.min(labels.len()) {
        let labels = Arc::clone(&labels);
        let next = Arc::clone(&next);
        let tx = tx.clone();
        let domain = domain.clone();
        handles.push(thread::spawn(move || loop {
            let idx = next.fetch_add(1, Ordering::Relaxed);
            if idx >= labels.len() {
                break;
            }
            let fqdn = format!("{}.{}", labels[idx], domain);
            let result = resolve_host(&fqdn, timeout_ms);
            if tx.send((idx, result)).is_err() {
                break;
            }
        }));
    }
    drop(tx);
    let mut done = 0usize;
    let mut resolved: Vec<(String, Vec<String>)> = Vec::new();
    let mut errors = 0usize;
    let mut last_report = Instant::now();
    for (idx, result) in rx {
        done += 1;
        match result {
            Ok(ips) => {
                let fqdn = format!("{}.{}", labels[idx], domain);
                println!("  [FOUND] {:<40} {}", fqdn, ips.join(", "));
                resolved.push((fqdn, ips));
            }
            Err(_) => errors += 1,
        }
        if last_report.elapsed() >= Duration::from_millis(500) && done < labels.len() {
            last_report = Instant::now();
            print!(
                "\r  Progress: {}/{} checked | found {}   ",
                done,
                labels.len(),
                resolved.len()
            );
            let _ = std::io::stdout().flush();
        }
    }
    if done >= 500 {
        println!();
    }
    for h in handles {
        let _ = h.join();
    }
    let elapsed = start.elapsed().as_secs_f64();
    println!();
    println!("Checked: {} candidate(s) in {:.2} s", done, elapsed);
    if resolved.is_empty() {
        if errors > 0 && errors == done {
            println!(
                "No subdomains resolved. All {} lookup(s) failed; check DNS/network connectivity.",
                errors
            );
        } else {
            println!("No subdomains resolved.");
        }
    } else {
        resolved.sort_by(|a, b| a.0.cmp(&b.0));
        println!("Found {} subdomain(s):", resolved.len());
        for (fqdn, ips) in &resolved {
            println!("  {:<40} {}", fqdn, ips.join(", "));
        }
    }
    Ok(())
}





const DIRECTORIES: &str = "\
admin
administrator
login
logout
register
signup
api
api/v1
api/v2
backup
backups
config
.git
.env
robots.txt
sitemap.xml
uploads
upload
images
img
css
js
assets
static
media
files
download
downloads
docs
documentation
help
support
test
tests
testing
dev
development
staging
stage
prod
production
old
new
temp
tmp
private
internal
hidden
secret
secrets
db
database
sql
phpmyadmin
phpinfo.php
server-status
actuator
health
status
metrics
graphql
swagger
swagger-ui
openapi.json
wp-admin
wp-login.php
wp-content
cgi-bin
console
portal
dashboard
auth
oauth
user
users
account
accounts
settings
mail
webmail
";

const USERNAMES: &str = "\
admin
administrator
root
user
test
guest
operator
support
sysadmin
webmaster
info
sales
marketing
dev
developer
tester
qa
deploy
service
backup
oracle
postgres
mysql
ubuntu
windows
apache
nginx
jenkins
git
docker
manager
supervisor
staff
demo
student
teacher
employee
hr
finance
api
bot
";

const PASSWORDS: &str = "\
password
Password1
password123
123456
123456789
12345678
qwerty
abc123
letmein
welcome
admin
admin123
administrator
root
passw0rd
p@ssw0rd
changeme
default
guest
test
test123
user
user123
login
secret
iloveyou
monkey
dragon
master
sunshine
football
shadow
superman
trustno1
111111
000000
qwerty123
welcome1
Password123
Summer2024
Winter2025
";

const SUBDOMAINS: &str = "\
www
mail
webmail
smtp
pop
imap
ns1
ns2
dns
vpn
remote
ftp
sftp
ssh
git
gitlab
github
jenkins
ci
cd
staging
stage
dev
development
test
testing
qa
uat
prod
api
api-dev
api-staging
app
portal
admin
dashboard
cdn
static
assets
media
blog
shop
store
mx
autodiscover
cpanel
webdisk
status
monitor
grafana
kibana
elastic
db
sql
backup
files
docs
";

const BUNDLED_FILES: &[(&str, &str)] = &[
    ("directories.txt", DIRECTORIES),
    ("usernames.txt", USERNAMES),
    ("passwords.txt", PASSWORDS),
    ("subdomains.txt", SUBDOMAINS),
];

fn bundled_dir() -> PathBuf {
    util::data_dir().join("seclists").join("bundled")
}

fn ensure_bundled() -> Result<PathBuf, String> {
    let dir = bundled_dir();
    util::ensure_dir(&dir)?;
    for (name, content) in BUNDLED_FILES {
        let path = dir.join(name);
        if !path.exists() {
            fs::write(&path, content).map_err(|e| format!("Failed to write '{}': {}", path.display(), e))?;
        }
    }
    Ok(dir)
}


pub fn ensure_bundled_public() -> Result<PathBuf, String> {
    ensure_bundled()
}

fn is_repo_dir(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    ["Discovery", "Passwords", "Usernames", "Fuzzing", "Miscellaneous"]
        .iter()
        .any(|sub| dir.join(sub).is_dir())
        || dir.join(".git").exists()
}

fn repo_candidates(cfg_dir: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if !cfg_dir.trim().is_empty() {
        let p = PathBuf::from(cfg_dir.trim());
        out.push(p.clone());
        out.push(p.join("SecLists"));
    }
    out.push(util::data_dir().join("seclists").join("SecLists"));
    out.push(util::data_dir().join("seclists"));
    out.push(PathBuf::from(r"C:\SecLists"));
    out.push(PathBuf::from(r"C:\seclists"));
    if let Some(profile) = std::env::var_os("USERPROFILE") {
        out.push(PathBuf::from(&profile).join("SecLists"));
        out.push(PathBuf::from(&profile).join("seclists"));
    }
    if let Some(profile) = std::env::var_os("USERPROFILE") {
        out.push(PathBuf::from(&profile).join("tools").join("SecLists"));
    }
    out
}

pub fn find_repo(cfg_dir: &str) -> Option<PathBuf> {
    repo_candidates(cfg_dir).into_iter().find(|p| is_repo_dir(p))
}

fn c_seclists(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let bundled = ensure_bundled()?;
    let repo = find_repo(&shell.config.seclists_dir);
    let sub = args.first().map(|s| s.to_ascii_lowercase()).unwrap_or_else(|| "status".to_string());
    match sub.as_str() {
        "status" | "info" => {
            match &repo {
                Some(p) => println!("SecLists repository: {}", p.display()),
                None => println!("SecLists repository: not installed (run 'seclists install' to clone it)"),
            }
            println!("Bundled wordlists: {}", bundled.display());
            let mut total = 0u64;
            for (name, _) in BUNDLED_FILES {
                let lines = util::count_lines(&bundled.join(name));
                total += lines;
                println!("  {:<18} {} lines", name, lines);
            }
            println!("Bundled entries: {} lines across {} lists.", total, BUNDLED_FILES.len());
            Ok(())
        }
        "path" | "where" => {
            println!("Bundled: {}", bundled.display());
            match &repo {
                Some(p) => println!("Repository: {}", p.display()),
                None => println!("Repository: not installed"),
            }
            Ok(())
        }
        "list" | "ls" => {
            if let Some(cat) = args.get(1) {
                if cat.eq_ignore_ascii_case("bundled") {
                    return list_bundled(&bundled);
                }
                let Some(repo) = &repo else {
                    return Err(format!(
                        "Category '{}' needs the full SecLists repository. Run 'seclists install'.",
                        cat
                    ));
                };
                let base = repo.join(cat);
                if !base.is_dir() {
                    return Err(format!("Category '{}' was not found in {}.", cat, repo.display()));
                }
                let files = util::walk_files(&base, 5000);
                println!("Files in {} ({}):", cat, files.len().min(80));
                for f in files.iter().take(80) {
                    let rel = f.strip_prefix(repo).unwrap_or(f);
                    println!(
                        "  {:<70} {:>8} lines",
                        rel.display(),
                        util::count_lines(f)
                    );
                }
                if files.len() > 80 {
                    println!("  ... ({} more; use 'seclists search <term>' to narrow down)", files.len() - 80);
                }
                return Ok(());
            }
            list_bundled(&bundled)?;
            if let Some(repo) = &repo {
                println!();
                println!("Repository categories in {}:", repo.display());
                if let Ok(rd) = fs::read_dir(repo) {
                    let mut dirs: Vec<String> = rd
                        .flatten()
                        .filter(|e| e.path().is_dir())
                        .filter_map(|e| e.file_name().to_str().map(|s| s.to_string()))
                        .filter(|n| !n.starts_with('.'))
                        .collect();
                    dirs.sort();
                    for d in dirs.iter().take(40) {
                        println!("  {}", d);
                    }
                }
            } else {
                println!();
                println!("Full SecLists repository is not installed. Run 'seclists install' to clone it.");
            }
            Ok(())
        }
        "get" | "copy" => {
            let name = args
                .get(1)
                .ok_or_else(|| "Missing wordlist name. Usage: seclists get <name> [dest]".to_string())?;
            let dest_arg = args.get(2).cloned().unwrap_or_else(|| name.clone());
            let needle = name.to_ascii_lowercase();
            let mut chosen: Option<PathBuf> = None;
            for (fname, _) in BUNDLED_FILES {
                if fname.to_ascii_lowercase().contains(&needle) || needle.contains(&fname.trim_end_matches(".txt").to_ascii_lowercase()) {
                    let p = bundled.join(fname);
                    if p.is_file() {
                        chosen = Some(p);
                        break;
                    }
                }
            }
            if chosen.is_none() {
                if let Some(repo) = &repo {
                    let files = util::walk_files(repo, 20000);
                    let mut best: Option<(u8, PathBuf)> = None;
                    for f in files {
                        let fname = f.file_name().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
                        if fname == needle || fname == format!("{}.txt", needle) {
                            best = Some((0, f));
                            break;
                        }
                        if fname.contains(&needle) {
                            let score = if best.is_none() { 1 } else { 2 };
                            if score == 1 {
                                best = Some((1, f));
                            }
                        }
                    }
                    chosen = best.map(|(_, p)| p);
                }
            }
            let Some(src) = chosen else {
                return Err(format!(
                    "Wordlist '{}' was not found in bundled lists or the SecLists repository.",
                    name
                ));
            };
            let mut dest = util::resolve_path(&shell.cwd, &dest_arg);
            if dest.is_dir() {
                dest = dest.join(src.file_name().unwrap_or_default());
            }
            if let Some(parent) = dest.parent() {
                util::ensure_dir(parent)?;
            }
            fs::copy(&src, &dest).map_err(|e| format!("Failed to copy wordlist: {}", e))?;
            println!(
                "Copied: {} -> {} ({} lines, {}).",
                src.display(),
                dest.display(),
                util::count_lines(&dest),
                util::human_size(fs::metadata(&dest).map(|m| m.len()).unwrap_or(0))
            );
            Ok(())
        }
        "search" | "find" => {
            let term = args
                .get(1)
                .ok_or_else(|| "Missing search term. Usage: seclists search <term>".to_string())?
                .to_ascii_lowercase();
            let mut matches: Vec<String> = Vec::new();
            for (fname, _) in BUNDLED_FILES {
                if fname.to_ascii_lowercase().contains(&term) {
                    matches.push(format!("[bundled] {}", bundled.join(fname).display()));
                }
            }
            if let Some(repo) = &repo {
                let files = util::walk_files(repo, 20000);
                for f in files {
                    let rel = f.strip_prefix(repo).unwrap_or(&f);
                    if rel.to_string_lossy().to_ascii_lowercase().contains(&term) {
                        matches.push(format!("[repo]    {}", rel.display()));
                        if matches.len() >= 60 {
                            break;
                        }
                    }
                }
            }
            if matches.is_empty() {
                println!("No wordlists matched '{}'.", term);
            } else {
                for m in &matches {
                    println!("{}", m);
                }
                println!("Matches: {}{}", matches.len(), if matches.len() >= 60 { " (limited)" } else { "" });
            }
            Ok(())
        }
        "install" => {
            let git = util::which("git").ok_or_else(|| "git is required to install SecLists.".to_string())?;
            let dest = util::data_dir().join("seclists").join("SecLists");
            if dest.exists() && !has_flag(args, "--force") {
                return Err(format!(
                    "SecLists already exists at {}. Use 'seclists update' or add --force.",
                    dest.display()
                ));
            }
            if dest.exists() && has_flag(args, "--force") {
                fs::remove_dir_all(&dest).map_err(|e| format!("Failed to remove existing copy: {}", e))?;
            }
            if let Some(parent) = dest.parent() {
                util::ensure_dir(parent)?;
            }
            println!("Cloning SecLists (shallow) into {} ...", dest.display());
            let out = util::run_tool(
                &git.to_string_lossy(),
                &[
                    "clone",
                    "--depth",
                    "1",
                    "https://github.com/danielmiessler/SecLists.git",
                    &dest.to_string_lossy(),
                ],
            )?;
            if out.success {
                println!("Success. SecLists installed at {}.", dest.display());
                Ok(())
            } else {
                Err(format!(
                    "git clone failed: {}",
                    util::truncate_chars(&out.combined(), 500)
                ))
            }
        }
        "update" => {
            let Some(repo) = &repo else {
                return Err("SecLists repository is not installed. Run 'seclists install' first.".into());
            };
            let git = util::which("git").ok_or_else(|| "git is required to update SecLists.".to_string())?;
            let out = util::run_tool(
                &git.to_string_lossy(),
                &["-C", &repo.to_string_lossy(), "pull", "--ff-only"],
            )?;
            util::print_block(&out.combined());
            if out.success {
                Ok(())
            } else {
                Err("git pull failed.".into())
            }
        }
        "help" | "--help" | "-h" => {
            println!("Usage: seclists [status|path|list [category]|get <name> [dest]|search <term>|install|update]");
            Ok(())
        }
        other => Err(format!("Unknown seclists option '{}'. Run 'seclists help'.", other)),
    }
}

fn list_bundled(bundled: &Path) -> Result<(), String> {
    println!("Bundled wordlists ({}):", bundled.display());
    for (name, _) in BUNDLED_FILES {
        let path = bundled.join(name);
        println!(
            "  {:<18} {:>8} lines  {:>8}",
            name,
            util::count_lines(&path),
            util::human_size(fs::metadata(&path).map(|m| m.len()).unwrap_or(0))
        );
    }
    Ok(())
}

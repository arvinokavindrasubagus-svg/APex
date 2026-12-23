

use std::collections::hash_map::RandomState;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::commands::{cmd, flag_value, first_positional, has_flag, positional};
use crate::crypto;
use crate::json::Json;
use crate::shell::{CommandSpec, Shell};
use crate::state::Access;
use crate::util;

pub fn commands() -> Vec<CommandSpec> {
    vec![
        cmd("encode", "encode [--base64|--hex|--url] <text...>", "Encode text", "Developer Tools", Access::User, c_encode),
        cmd("decode", "decode [--base64|--hex|--url] <text...>", "Decode text", "Developer Tools", Access::User, c_decode),
        cmd("hashcrack", "hashcrack <hash> [--wordlist <path>]", "Compare a hash against wordlists", "Developer Tools", Access::User, c_hashcrack),
        cmd("jwtview", "jwtview <token>", "Inspect a JWT header and payload", "Developer Tools", Access::User, c_jwtview),
        cmd("uuid", "uuid [count]", "Generate random UUIDs", "Developer Tools", Access::User, c_uuid),
        cmd("genpass", "genpass [length]", "Generate a random password", "Developer Tools", Access::User, c_genpass),
        cmd("timestamp", "timestamp [value | now] [--ms]", "Convert Unix timestamps", "Developer Tools", Access::User, c_timestamp),
        cmd("cronparse", "cronparse \"<minute hour day month weekday>\"", "Explain a cron expression", "Developer Tools", Access::User, c_cronparse),
        cmd("regex", "regex <pattern> [--test <text>]", "Validate or test a regular expression", "Developer Tools", Access::User, c_regex),
        cmd("jsonfmt", "jsonfmt [--compact] <json>", "Format JSON", "Developer Tools", Access::User, c_jsonfmt),
        
        cmd("hexview", "hexview <file> [--offset N] [--length N]", "View hexadecimal data", "Developer Tools", Access::User, c_hexview),
        cmd("hexdiff", "hexdiff <file1> <file2>", "Compare binary files", "Developer Tools", Access::User, c_hexdiff),
        cmd("jsoncheck", "jsoncheck <json | --file <path>>", "Validate JSON", "Developer Tools", Access::User, c_jsoncheck),
        cmd("bench", "bench [iterations]", "Run benchmarks", "Developer Tools", Access::User, c_bench_cmd),
        cmd("traceview", "traceview [N]", "Inspect diagnostic traces", "Developer Tools", Access::User, c_traceview),
        cmd("fileinspect", "fileinspect <path>", "Inspect file metadata", "Developer Tools", Access::User, crate::commands::files::c_fileinfo),
        cmd("bininspect", "bininspect <file>", "Inspect binary metadata", "Developer Tools", Access::User, crate::commands::files::c_filetype),
        cmd("strview", "strview <file> [--min N]", "Extract readable strings", "Developer Tools", Access::User, c_strview),
        cmd("logparse", "logparse <file> [--filter term] [--count N] [--errors]", "Parse log files", "Developer Tools", Access::User, c_logparse),
    ]
}

fn join_args(args: &[String]) -> String {
    positional(args, &[]).join(" ")
}





#[derive(Clone, Copy, PartialEq)]
enum Codec {
    Base64,
    Hex,
    Url,
}

fn codec_from(args: &[String]) -> Codec {
    if has_flag(args, "--hex") {
        Codec::Hex
    } else if has_flag(args, "--url") {
        Codec::Url
    } else {
        Codec::Base64
    }
}

fn url_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for &b in data {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn url_decode(s: &str) -> Result<Vec<u8>, String> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err("Invalid URL encoding: truncated escape.".into());
                }
                let hi = (bytes[i + 1] as char).to_digit(16).ok_or("Invalid URL escape.")?;
                let lo = (bytes[i + 2] as char).to_digit(16).ok_or("Invalid URL escape.")?;
                out.push(((hi << 4) | lo) as u8);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Ok(out)
}

pub(crate) fn base64_decode(s: &str) -> Result<Vec<u8>, String> {
    let clean: Vec<u8> = s
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .map(|b| match b {
            b'-' => b'+',
            b'_' => b'/',
            other => other,
        })
        .collect();
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut vals: Vec<u8> = Vec::new();
    let mut padding = 0usize;
    for &b in &clean {
        if b == b'=' {
            padding += 1;
            continue;
        }
        if padding > 0 {
            return Err("Invalid base64: data after padding.".into());
        }
        vals.push(val(b).ok_or_else(|| format!("Invalid base64 character '{}'.", b as char))?);
    }
    if vals.len() % 4 == 1 {
        return Err("Invalid base64 length.".into());
    }
    let mut out = Vec::new();
    for chunk in vals.chunks(4) {
        let mut n: u32 = 0;
        for (i, &v) in chunk.iter().enumerate() {
            n |= (v as u32) << (18 - 6 * i);
        }
        out.push(((n >> 16) & 0xff) as u8);
        if chunk.len() >= 3 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if chunk.len() == 4 {
            out.push((n & 0xff) as u8);
        }
    }
    Ok(out)
}

fn print_bytes(bytes: &[u8]) {
    match std::str::from_utf8(bytes) {
        Ok(s) if !s.chars().any(|c| c.is_control() && c != '\n' && c != '\t') => println!("{}", s),
        _ => println!("hex: {}", crypto::hex_encode(bytes)),
    }
}

fn c_encode(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let text = join_args(args);
    if text.is_empty() {
        return Err("Missing text. Usage: encode [--base64|--hex|--url] <text...>".into());
    }
    match codec_from(args) {
        Codec::Base64 => println!("{}", crypto::base64_encode(text.as_bytes())),
        Codec::Hex => println!("{}", crypto::hex_encode(text.as_bytes())),
        Codec::Url => println!("{}", url_encode(text.as_bytes())),
    }
    Ok(())
}

fn c_decode(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let text = join_args(args);
    if text.is_empty() {
        return Err("Missing text. Usage: decode [--base64|--hex|--url] <text...>".into());
    }
    let bytes = match codec_from(args) {
        Codec::Base64 => base64_decode(&text)?,
        Codec::Hex => crypto::hex_decode(&text.replace(' ', "")).ok_or("Invalid hex input.")?,
        Codec::Url => url_decode(&text)?,
    };
    print_bytes(&bytes);
    Ok(())
}





fn c_hashcrack(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let hash = first_positional(args, &["--wordlist", "-w"])
        .ok_or_else(|| "Missing hash. Usage: hashcrack <hash> [--wordlist <path>]".to_string())?
        .trim()
        .to_ascii_lowercase();
    if !hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("Hash must be hexadecimal.".into());
    }
    let (algo, expected_len) = match hash.len() {
        32 => ("md5", 32),
        40 => ("sha1", 40),
        64 => ("sha256", 64),
        n => return Err(format!("Unsupported hash length {} (expected 32, 40 or 64 hex characters).", n)),
    };
    let wordlist = match flag_value(args, "--wordlist").or_else(|| flag_value(args, "-w")) {
        Some(p) => {
            let p = util::resolve_path(&shell.cwd, &p);
            if !p.is_file() {
                return Err(format!("Wordlist not found: {}", p.display()));
            }
            p
        }
        None => {
            crate::tools::ensure_bundled_public()?.join("passwords.txt")
        }
    };
    let content = std::fs::read_to_string(&wordlist)
        .map_err(|e| format!("Failed to read wordlist '{}': {}", wordlist.display(), e))?;
    let mut candidates = 0u64;
    let mut found: Option<String> = None;
    for line in content.lines() {
        let word = line.trim_end_matches(['\r', '\n']);
        if word.is_empty() {
            continue;
        }
        candidates += 1;
        let digest = match algo {
            "md5" => crypto::md5_hex(word.as_bytes()),
            "sha1" => crypto::sha1_hex(word.as_bytes()),
            _ => crypto::sha256_hex(word.as_bytes()),
        };
        if digest.len() == expected_len && digest == hash {
            found = Some(word.to_string());
            break;
        }
    }
    println!("Algorithm: {} | Wordlist: {}", algo, wordlist.display());
    match found {
        Some(word) => println!("Match found: {} = {} (after {} candidates).", hash, word, candidates),
        None => println!("No match in {} candidates.", candidates),
    }
    Ok(())
}





fn c_jwtview(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let token = positional(args, &[])
        .into_iter()
        .next()
        .ok_or_else(|| "Missing token. Usage: jwtview <token>".to_string())?;
    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() < 2 || parts.len() > 3 {
        return Err("Invalid JWT: expected header.payload.signature.".into());
    }
    let header_bytes = base64_decode(parts[0]).map_err(|e| format!("Header: {}", e))?;
    let payload_bytes = base64_decode(parts[1]).map_err(|e| format!("Payload: {}", e))?;
    let header = Json::parse(&String::from_utf8_lossy(&header_bytes))
        .map_err(|e| format!("Header is not valid JSON: {}", e))?;
    let payload = Json::parse(&String::from_utf8_lossy(&payload_bytes))
        .map_err(|e| format!("Payload is not valid JSON: {}", e))?;
    println!("Header:");
    println!("{}", header.pretty_indent(2));
    println!("Payload:");
    println!("{}", payload.pretty_indent(2));
    if let Some(alg) = header.get("alg").and_then(|v| v.as_str()) {
        if alg.eq_ignore_ascii_case("none") {
            println!("Warning: alg is 'none' (unsigned token).");
        } else {
            println!("Algorithm: {}", alg);
        }
    }
    let now = util::now_unix();
    for (key, label) in [("exp", "Expired"), ("nbf", "Not before"), ("iat", "Issued at")] {
        if let Some(ts) = payload.get(key).and_then(|v| v.as_u64()) {
            let status = match key {
                "exp" => {
                    if ts < now {
                        "expired"
                    } else {
                        "valid"
                    }
                }
                "nbf" => {
                    if ts > now {
                        "not yet valid"
                    } else {
                        "valid"
                    }
                }
                _ => "",
            };
            println!("{}: {} ({})", label, util::format_time(ts), status);
        }
    }
    println!(
        "Signature: {}",
        if parts.len() == 3 && !parts[2].is_empty() {
            "present (signature not verified)"
        } else {
            "absent"
        }
    );
    Ok(())
}





fn random_bytes(n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n);
    let mut counter: u64 = 0;
    while out.len() < n {
        let rs = RandomState::new();
        let mut h = rs.build_hasher();
        h.write_u128(util::now_unix_ms());
        h.write_u64(std::process::id() as u64);
        h.write_u64(counter);
        counter += 1;
        let seed = h.finish();
        let digest = crypto::sha256(&seed.to_le_bytes());
        out.extend_from_slice(&digest);
    }
    out.truncate(n);
    out
}

fn c_uuid(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let count: usize = args
        .first()
        .map(|v| v.parse().map_err(|_| "Expected a number of UUIDs.".to_string()))
        .transpose()?
        .unwrap_or(1)
        .clamp(1, 100);
    for _ in 0..count {
        let mut b = random_bytes(16);
        b[6] = (b[6] & 0x0f) | 0x40;
        b[8] = (b[8] & 0x3f) | 0x80;
        println!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
        );
    }
    Ok(())
}

fn c_genpass(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let length: usize = args
        .first()
        .map(|v| v.parse().map_err(|_| "Expected a password length.".to_string()))
        .transpose()?
        .unwrap_or(20)
        .clamp(8, 128);
    const SETS: [&[u8]; 4] = [
        b"ABCDEFGHJKLMNPQRSTUVWXYZ",
        b"abcdefghijkmnopqrstuvwxyz",
        b"23456789",
        b"!@#$%^&*-_=+?",
    ];
    let all: Vec<u8> = SETS.concat();
    let mut password: Vec<u8> = Vec::with_capacity(length);
    for set in &SETS {
        let idx = random_bytes(1)[0] as usize % set.len();
        password.push(set[idx]);
    }
    while password.len() < length {
        let idx = random_bytes(1)[0] as usize % all.len();
        password.push(all[idx]);
    }
    for i in (1..password.len()).rev() {
        let j = random_bytes(1)[0] as usize % (i + 1);
        password.swap(i, j);
    }
    let pw: String = password.iter().map(|&b| b as char).collect();
    let entropy = (length as f64) * (all.len() as f64).log2();
    let strength = if entropy >= 90.0 {
        "very strong"
    } else if entropy >= 60.0 {
        "strong"
    } else if entropy >= 40.0 {
        "moderate"
    } else {
        "weak"
    };
    println!("{}", pw);
    println!("Length: {} | Estimated entropy: {:.1} bits ({})", length, entropy, strength);
    Ok(())
}





fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn parse_datetime(s: &str) -> Option<i64> {
    let s = s.trim().trim_end_matches('Z').replace('T', " ");
    let mut parts = s.split_whitespace();
    let date = parts.next()?;
    let time = parts.next().unwrap_or("00:00:00");
    let d: Vec<i64> = date.split('-').collect::<Vec<_>>().iter().filter_map(|x| x.parse().ok()).collect();
    if d.len() != 3 {
        return None;
    }
    let t: Vec<i64> = time.split(':').filter_map(|x| x.split('.').next().and_then(|v| v.parse().ok())).collect();
    if t.is_empty() || t.len() > 3 {
        return None;
    }
    let (hh, mm, ss) = (t[0], *t.get(1).unwrap_or(&0), *t.get(2).unwrap_or(&0));
    if !(1..=12).contains(&d[1]) || !(1..=31).contains(&d[2]) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    Some(days_from_civil(d[0], d[1], d[2]) * 86_400 + hh * 3600 + mm * 60 + ss)
}

fn c_timestamp(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let ms = has_flag(args, "--ms");
    let val = positional(args, &[]).into_iter().next();
    match val.as_deref() {
        None | Some("now") => {
            let secs = util::now_unix();
            let millis = util::now_unix_ms();
            println!("Unix seconds: {}", secs);
            println!("Unix millis:  {}", millis);
            println!("UTC:          {}", util::format_time(secs));
            println!("Date:         {}", util::format_time(secs).trim_end_matches(" UTC"));
            Ok(())
        }
        Some(text) => {
            if let Ok(n) = text.parse::<i64>() {
                let secs = if ms {
                    n.div_euclid(1000)
                } else if n > 100_000_000_000 {
                    n / 1000
                } else {
                    n
                };
                let secs_u = secs.max(0) as u64;
                println!("Input: {}", text);
                println!("Unix seconds: {}", secs);
                println!("UTC: {}", util::format_time(secs_u));
            } else if let Some(secs) = parse_datetime(text) {
                println!("Input: {}", text);
                println!("Unix seconds: {}", secs);
                println!("Unix millis:  {}", secs * 1000);
            } else {
                return Err("Could not parse value. Use a Unix timestamp, 'now', or 'YYYY-MM-DD HH:MM:SS'.".into());
            }
            Ok(())
        }
    }
}





#[derive(Clone, Debug)]
struct CronField {
    allowed: Vec<u32>,
    all: bool,
}

fn parse_cron_field(spec: &str, min: u32, max: u32) -> Result<CronField, String> {
    let mut vals = Vec::new();
    let mut all = spec == "*";
    for part in spec.split(',') {
        if part.is_empty() {
            return Err("Empty list item in cron field.".into());
        }
        let (range_part, step) = match part.split_once('/') {
            Some((r, s)) => {
                let step: u32 = s.parse().map_err(|_| format!("Invalid step '{}'.", s))?;
                if step == 0 {
                    return Err("Step must be greater than zero.".into());
                }
                (r, step)
            }
            None => (part, 1),
        };
        let (start, end) = if range_part == "*" {
            (min, max)
        } else if let Some((a, b)) = range_part.split_once('-') {
            let a: u32 = a.parse().map_err(|_| format!("Invalid range start '{}'.", a))?;
            let b: u32 = b.parse().map_err(|_| format!("Invalid range end '{}'.", b))?;
            if a < min || b > max || a > b {
                return Err(format!("Range {}-{} is outside {}-{}.", a, b, min, max));
            }
            (a, b)
        } else {
            let v: u32 = range_part.parse().map_err(|_| format!("Invalid value '{}'.", range_part))?;
            if v < min || v > max {
                return Err(format!("Value {} is outside {}-{}.", v, min, max));
            }
            if step > 1 {
                (v, max)
            } else {
                (v, v)
            }
        };
        if range_part != "*" {
            all = false;
        }
        let mut v = start;
        while v <= end {
            vals.push(v);
            v += step;
        }
    }
    vals.sort_unstable();
    vals.dedup();
    if vals.is_empty() {
        return Err("Cron field matches no values.".into());
    }
    Ok(CronField { allowed: vals, all })
}

fn cron_matches(fields: &[CronField; 5], secs: u64) -> bool {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (_, month, day) = {
        let z = days + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = (z - era * 146_097) as u64;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
        let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
        (0, m, d)
    };
    let dow = ((days + 4).rem_euclid(7)) as u32; 
    let minute = ((rem % 3600) / 60) as u32;
    let hour = (rem / 3600) as u32;
    let dom_ok = fields[2].allowed.binary_search(&day).is_ok();
    let dow_ok = fields[4].allowed.iter().any(|&v| v % 7 == dow);
    let day_ok = match (fields[2].all, fields[4].all) {
        (true, true) => true,
        (true, false) => dow_ok,
        (false, true) => dom_ok,
        (false, false) => dom_ok || dow_ok,
    };
    fields[0].allowed.binary_search(&minute).is_ok()
        && fields[1].allowed.binary_search(&hour).is_ok()
        && fields[3].allowed.binary_search(&month).is_ok()
        && day_ok
}

fn c_cronparse(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let text = positional(args, &[]).join(" ");
    let parts: Vec<&str> = text.split_whitespace().collect();
    if parts.len() != 5 {
        return Err("Cron expression must have 5 fields: minute hour day month weekday.".into());
    }
    let fields = [
        parse_cron_field(parts[0], 0, 59).map_err(|e| format!("Minute: {}", e))?,
        parse_cron_field(parts[1], 0, 23).map_err(|e| format!("Hour: {}", e))?,
        parse_cron_field(parts[2], 1, 31).map_err(|e| format!("Day of month: {}", e))?,
        parse_cron_field(parts[3], 1, 12).map_err(|e| format!("Month: {}", e))?,
        parse_cron_field(parts[4], 0, 7).map_err(|e| format!("Weekday: {}", e))?,
    ];
    let fmt = |f: &CronField| {
        if f.all {
            "*".to_string()
        } else {
            f.allowed.iter().map(|v| v.to_string()).collect::<Vec<_>>().join(",")
        }
    };
    println!("Expression: {}", parts.join(" "));
    println!("Minute:     {}", fmt(&fields[0]));
    println!("Hour:       {}", fmt(&fields[1]));
    println!("Day:        {}", fmt(&fields[2]));
    println!("Month:      {}", fmt(&fields[3]));
    println!("Weekday:    {} (0=Sunday)", fmt(&fields[4]));
    let mut upcomings: Vec<String> = Vec::new();
    let mut t = (util::now_unix() / 60 + 1) * 60;
    let limit = t + 366 * 86_400 * 4;
    while t < limit && upcomings.len() < 5 {
        if cron_matches(&fields, t) {
            upcomings.push(util::format_time(t));
        }
        t += 60;
    }
    if upcomings.is_empty() {
        println!("Next runs: none within 4 years.");
    } else {
        println!("Next runs (UTC):");
        for u in upcomings {
            println!("  {}", u);
        }
    }
    Ok(())
}





fn c_regex(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let pattern = first_positional(args, &["--test", "-t"])
        .ok_or_else(|| "Missing pattern. Usage: regex <pattern> [--test <text>]".to_string())?;
    let re = crate::regex::Regex::new(&pattern).map_err(|e| format!("Invalid regex: {}", e))?;
    println!("Regex is valid: {}", re.as_str());
    if let Some(text) = flag_value(args, "--test").or_else(|| flag_value(args, "-t")) {
        if let Some(m) = re.find(&text) {
            let matched: String = text.chars().skip(m.start).take(m.end - m.start).collect();
            println!("Match at chars {}..{}: '{}'", m.start, m.end, matched);
        } else {
            println!("No match.");
        }
    }
    Ok(())
}

fn c_jsonfmt(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let compact = has_flag(args, "--compact");
    let text = positional(args, &["--compact"]).join(" ");
    if text.trim().is_empty() {
        return Err("Missing JSON. Usage: jsonfmt [--compact] <json>".into());
    }
    let value = Json::parse(&text)?;
    if compact {
        println!("{}", value.compact());
    } else {
        println!("{}", value.pretty());
    }
    Ok(())
}

#[allow(dead_code)]
fn _unused(_: &Path) {}





fn resolve_file(shell: &Shell, raw: &str, what: &str) -> Result<PathBuf, String> {
    let path = util::resolve_path(&shell.cwd, raw);
    if !path.is_file() {
        return Err(format!("{} not found: {}", what, path.display()));
    }
    Ok(path)
}

fn c_hexview(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let raw = first_positional(args, &["--offset", "--length"])
        .ok_or_else(|| "Missing file. Usage: hexview <file> [--offset N] [--length N]".to_string())?;
    let path = resolve_file(shell, &raw, "File")?;
    let offset = flag_value(args, "--offset")
        .map(|v| util::parse_u64_flex(&v).ok_or_else(|| format!("Invalid --offset '{}'.", v)))
        .transpose()?
        .unwrap_or(0);
    let length = flag_value(args, "--length")
        .map(|v| util::parse_u64_flex(&v).ok_or_else(|| format!("Invalid --length '{}'.", v)))
        .transpose()?
        .unwrap_or(256)
        .clamp(1, 8192) as usize;
    let file_len = fs::metadata(&path).map_err(|e| format!("Failed to stat file: {}", e))?.len();
    if offset >= file_len {
        return Err(format!("Offset {} is beyond end of file ({} bytes).", offset, file_len));
    }
    let mut file = fs::File::open(&path).map_err(|e| format!("Failed to open '{}': {}", path.display(), e))?;
    file.seek(SeekFrom::Start(offset)).map_err(|e| format!("Seek failed: {}", e))?;
    let mut buf = vec![0u8; length];
    let mut got = 0usize;
    while got < buf.len() {
        let n = file.read(&mut buf[got..]).map_err(|e| format!("Read failed: {}", e))?;
        if n == 0 {
            break;
        }
        got += n;
    }
    buf.truncate(got);
    println!("File: {}", path.display());
    println!("Offset: {} | Length: {} of {} bytes", offset, got, file_len);
    for (row, chunk) in buf.chunks(16).enumerate() {
        let base = offset as usize + row * 16;
        let mut hex = String::with_capacity(48);
        for i in 0..16 {
            if i == 8 {
                hex.push(' ');
            }
            match chunk.get(i) {
                Some(b) => hex.push_str(&format!("{:02x} ", b)),
                None => hex.push_str("   "),
            }
        }
        let ascii: String = chunk
            .iter()
            .map(|&b| if (0x20..=0x7e).contains(&b) { b as char } else { '.' })
            .collect();
        println!("{:08x}  {:<49} |{:<16}|", base, hex.trim_end(), ascii);
    }
    Ok(())
}

fn c_hexdiff(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let pos = positional(args, &[]);
    if pos.len() < 2 {
        return Err("Missing files. Usage: hexdiff <file1> <file2>".into());
    }
    let a = resolve_file(shell, &pos[0], "File 1")?;
    let b = resolve_file(shell, &pos[1], "File 2")?;
    let ma = fs::metadata(&a).map_err(|e| format!("Failed to stat file 1: {}", e))?;
    let mb = fs::metadata(&b).map_err(|e| format!("Failed to stat file 2: {}", e))?;
    if ma.len() > 64 * 1024 * 1024 || mb.len() > 64 * 1024 * 1024 {
        return Err("hexdiff supports files up to 64 MB.".into());
    }
    let da = fs::read(&a).map_err(|e| format!("Failed to read '{}': {}", a.display(), e))?;
    let db = fs::read(&b).map_err(|e| format!("Failed to read '{}': {}", b.display(), e))?;
    let min_len = da.len().min(db.len());
    let mut diffs: Vec<(usize, u8, u8)> = Vec::new();
    let mut total_diffs = 0usize;
    for i in 0..min_len {
        if da[i] != db[i] {
            total_diffs += 1;
            if diffs.len() < 20 {
                diffs.push((i, da[i], db[i]));
            }
        }
    }
    let tail_diff = da.len().abs_diff(db.len());
    println!("File 1: {} ({} bytes)", a.display(), da.len());
    println!("File 2: {} ({} bytes)", b.display(), db.len());
    if total_diffs == 0 && tail_diff == 0 {
        println!("Result: files are identical.");
        return Ok(());
    }
    if !diffs.is_empty() {
        println!("First differing bytes:");
        for (off, x, y) in &diffs {
            println!("  {:08x}: file1={:02x} file2={:02x}", off, x, y);
        }
        if total_diffs > diffs.len() {
            println!("  ... ({} more differing offsets)", total_diffs - diffs.len());
        }
    }
    if tail_diff > 0 {
        println!("Length difference: {} bytes (file 1: {}, file 2: {})", tail_diff, da.len(), db.len());
    }
    let common_pct = if min_len == 0 {
        100.0
    } else {
        (min_len - total_diffs) as f64 * 100.0 / min_len as f64
    };
    let overall_pct = if da.len().max(db.len()) == 0 {
        100.0
    } else {
        (min_len - total_diffs) as f64 * 100.0 / da.len().max(db.len()) as f64
    };
    println!(
        "Differing bytes in common range: {} of {} ({:.1}% of the common range identical; {:.1}% overall).",
        total_diffs, min_len, common_pct, overall_pct
    );
    println!("Result: files differ.");
    Ok(())
}

fn c_jsoncheck(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let text = if let Some(file) = flag_value(args, "--file") {
        let path = util::resolve_path(&shell.cwd, &file);
        if !path.is_file() {
            return Err(format!("File not found: {}", path.display()));
        }
        println!("Source: {}", path.display());
        fs::read_to_string(&path).map_err(|e| format!("Failed to read '{}': {}", path.display(), e))?
    } else {
        let t = positional(args, &[]).join(" ");
        if t.trim().is_empty() {
            return Err("Missing JSON. Usage: jsoncheck <json | --file <path>>".into());
        }
        t
    };
    let value = Json::parse(&text).map_err(|e| format!("Invalid JSON: {}", e))?;
    let detail = match &value {
        Json::Obj(entries) => format!("object with {} top-level key(s)", entries.len()),
        Json::Arr(items) => format!("array with {} item(s)", items.len()),
        Json::Str(s) => format!("string ({} chars)", s.chars().count()),
        other => other.type_name().to_string(),
    };
    println!("Result: valid JSON ({}, {} chars).", detail, text.chars().count());
    Ok(())
}

fn c_bench(args: &[String]) -> Result<(), String> {
    let iterations: usize = args
        .first()
        .map(|v| v.parse().map_err(|_| "Expected an iteration count.".to_string()))
        .transpose()?
        .unwrap_or(20_000)
        .clamp(100, 2_000_000);
    let bench_ms = |f: &mut dyn FnMut()| -> (f64, f64) {
        let t = Instant::now();
        f();
        let elapsed = t.elapsed();
        let ms = elapsed.as_secs_f64() * 1000.0;
        let ops = iterations as f64 / elapsed.as_secs_f64().max(1e-9);
        (ms, ops)
    };
    println!("Benchmarks ({} iterations unless noted):", iterations);
    let data = vec![0x5au8; 1024];
    let (ms, ops) = bench_ms(&mut || {
        for _ in 0..iterations {
            std::hint::black_box(crypto::sha256(&data));
        }
    });
    println!(
        "  {:<26} {:>9.2} ms  {:>12.0} ops/s",
        format!("sha256 1 KB x{}", iterations),
        ms,
        ops
    );
    let (ms, ops) = bench_ms(&mut || {
        for _ in 0..iterations {
            std::hint::black_box(crypto::md5(&data));
        }
    });
    println!(
        "  {:<26} {:>9.2} ms  {:>12.0} ops/s",
        format!("md5 1 KB x{}", iterations),
        ms,
        ops
    );
    let (ms, ops) = bench_ms(&mut || {
        for _ in 0..iterations {
            std::hint::black_box(crypto::base64_encode(&data));
        }
    });
    println!(
        "  {:<26} {:>9.2} ms  {:>12.0} ops/s",
        format!("base64 encode 1 KB x{}", iterations),
        ms,
        ops
    );
    let json_sample = r#"{"host":"example.com","ports":[80,443,8080],"enabled":true,"tags":["web","tls"]}"#;
    let json_iters = (iterations / 4).max(10);
    let (ms, _) = bench_ms(&mut || {
        for _ in 0..json_iters {
            std::hint::black_box(Json::parse(json_sample).ok());
        }
    });
    let ops = json_iters as f64 / (ms / 1000.0).max(1e-9);
    println!(
        "  {:<26} {:>9.2} ms  {:>12.0} ops/s",
        format!("json parse x{}", json_iters),
        ms,
        ops
    );
    let re = crate::regex::Regex::new(r"^[a-z0-9._-]+@[a-z0-9.-]+\.[a-z]{2,}$").map_err(|e| e.to_string())?;
    let re_iters = (iterations / 4).max(10);
    let (ms, _) = bench_ms(&mut || {
        for _ in 0..re_iters {
            std::hint::black_box(re.find("analyst@example.com"));
        }
    });
    let ops = re_iters as f64 / (ms / 1000.0).max(1e-9);
    println!(
        "  {:<26} {:>9.2} ms  {:>12.0} ops/s",
        format!("regex match x{}", re_iters),
        ms,
        ops
    );
    println!("Note: short timings are noisy; larger iteration counts are steadier.");
    Ok(())
}

fn c_bench_cmd(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    c_bench(args)
}

fn c_traceview(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let n: usize = args
        .first()
        .map(|v| v.parse().map_err(|_| "Expected a number of trace lines.".to_string()))
        .transpose()?
        .unwrap_or(20)
        .clamp(1, 1000);
    let path = util::logs_dir().join("trace.log");
    if !path.is_file() {
        println!("No trace log found at {}.", path.display());
        return Ok(());
    }
    let total = util::count_lines(&path);
    let lines = util::tail_lines(&path, n);
    if lines.is_empty() {
        println!("Trace log is empty.");
    } else {
        println!("Trace log: {}", path.display());
        for l in &lines {
            println!("{}", l);
        }
        println!();
        println!("Showing {} of {} trace entries.", lines.len(), total);
    }
    Ok(())
}

fn c_strview(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let raw = first_positional(args, &["--min"])
        .ok_or_else(|| "Missing file. Usage: strview <file> [--min N]".to_string())?;
    let path = resolve_file(shell, &raw, "File")?;
    let min_len: usize = flag_value(args, "--min")
        .map(|v| v.parse().map_err(|_| "Invalid --min value.".to_string()))
        .transpose()?
        .unwrap_or(4)
        .clamp(2, 64);
    let meta = fs::metadata(&path).map_err(|e| format!("Failed to stat file: {}", e))?;
    if meta.len() > 64 * 1024 * 1024 {
        return Err("strview supports files up to 64 MB.".into());
    }
    let data = fs::read(&path).map_err(|e| format!("Failed to read '{}': {}", path.display(), e))?;
    let mut found: Vec<(usize, String)> = Vec::new();
    
    let mut start: Option<usize> = None;
    for (i, &b) in data.iter().enumerate() {
        let printable = (0x20..=0x7e).contains(&b) || b == b'\t';
        if printable {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take() {
            if i - s >= min_len {
                found.push((s, String::from_utf8_lossy(&data[s..i]).into_owned()));
            }
        }
    }
    if let Some(s) = start {
        if data.len() - s >= min_len {
            found.push((s, String::from_utf8_lossy(&data[s..]).into_owned()));
        }
    }
    
    let mut ustart: Option<usize> = None;
    let mut i = 0usize;
    while i + 1 < data.len() {
        let ok = (0x20..=0x7e).contains(&data[i]) && data[i + 1] == 0;
        if ok {
            if ustart.is_none() {
                ustart = Some(i);
            }
        } else if let Some(s) = ustart.take() {
            let count = (i - s) / 2;
            if count >= min_len {
                let text: String = data[s..i].chunks_exact(2).map(|c| c[0] as char).collect();
                found.push((s, text));
            }
        }
        i += 2;
    }
    if let Some(s) = ustart {
        let count = (data.len() - s) / 2;
        if count >= min_len {
            let text: String = data[s..s + count * 2].chunks_exact(2).map(|c| c[0] as char).collect();
            found.push((s, text));
        }
    }
    found.sort_by_key(|(off, _)| *off);
    println!("File: {} ({} bytes) | Minimum string length: {}", path.display(), data.len(), min_len);
    if found.is_empty() {
        println!("No readable strings found.");
        return Ok(());
    }
    let limit = 500usize;
    for (off, text) in found.iter().take(limit) {
        println!("{:08x}  {}", off, util::truncate_chars(text, 220));
    }
    if found.len() > limit {
        println!("... ({} more strings not shown)", found.len() - limit);
    }
    println!();
    println!("Strings found: {}{}", found.len(), if found.len() > limit { " (output limited)" } else { "" });
    Ok(())
}

fn log_level(line: &str) -> Option<&'static str> {
    for level in ["CRITICAL", "FATAL", "ERROR", "WARN", "WARNING", "INFO", "DEBUG", "TRACE"] {
        if line.contains(&format!("[{}]", level))
            || line.contains(&format!(" {} ", level))
            || line.to_ascii_uppercase().contains(&format!("[{}]", level))
        {
            return Some(match level {
                "WARNING" => "WARN",
                "FATAL" => "CRITICAL",
                other => other,
            });
        }
    }
    if line.starts_with('[') && line.contains("] [") {
        return Some("INFO");
    }
    None
}

fn c_logparse(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let raw = first_positional(args, &["--filter", "--count"])
        .ok_or_else(|| "Missing log file. Usage: logparse <file> [--filter term] [--count N] [--errors]".to_string())?;
    let path = resolve_file(shell, &raw, "Log file")?;
    let filter = flag_value(args, "--filter").unwrap_or_default().to_ascii_lowercase();
    let errors_only = has_flag(args, "--errors");
    let count: usize = flag_value(args, "--count")
        .map(|v| v.parse().map_err(|_| "Invalid --count value.".to_string()))
        .transpose()?
        .unwrap_or(20)
        .clamp(1, 500);
    let meta = fs::metadata(&path).map_err(|e| format!("Failed to stat log: {}", e))?;
    if meta.len() > 100 * 1024 * 1024 {
        return Err("logparse supports logs up to 100 MB.".into());
    }
    let text = util::read_text_lossy(&path)?;
    let mut total = 0usize;
    let mut blank = 0usize;
    let mut counts: std::collections::BTreeMap<&'static str, usize> = std::collections::BTreeMap::new();
    let mut unclassified = 0usize;
    let mut shown = 0usize;
    let mut matched = 0usize;
    let mut out_lines: Vec<String> = Vec::new();
    for line in text.lines() {
        total += 1;
        if line.trim().is_empty() {
            blank += 1;
            continue;
        }
        let level = log_level(line);
        match level {
            Some(l) => *counts.entry(l).or_insert(0) += 1,
            None => unclassified += 1,
        }
        if errors_only && !matches!(level, Some("ERROR" | "CRITICAL")) {
            continue;
        }
        if !filter.is_empty() && !line.to_ascii_lowercase().contains(&filter) {
            continue;
        }
        matched += 1;
        if shown < count {
            out_lines.push(util::truncate_chars(line, 240));
            shown += 1;
        }
    }
    println!("Log: {}", path.display());
    println!("Lines: {} | Blank: {} | Classified: {} | Unclassified: {}", total, blank, total - blank - unclassified, unclassified);
    println!("Levels:");
    if counts.is_empty() {
        println!("  (none detected)");
    } else {
        for (level, n) in &counts {
            println!("  {:<9} {}", level, n);
        }
    }
    println!();
    println!("Matching lines: {}{}{}", matched, if errors_only { " (errors only)" } else { "" }, if filter.is_empty() { String::new() } else { format!(" (filter: {})", filter) });
    for l in &out_lines {
        println!("  {}", l);
    }
    if matched > shown {
        println!("  ... ({} more matching lines)", matched - shown);
    }
    Ok(())
}

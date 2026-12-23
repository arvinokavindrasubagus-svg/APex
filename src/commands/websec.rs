


use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};

use crate::commands::{cmd, fill_template, first_positional, flag_value, has_flag};
use crate::json::Json;
use crate::shell::{CommandSpec, Shell};
use crate::state::Access;
use crate::util;

pub fn commands() -> Vec<CommandSpec> {
    vec![
        cmd("secheaders", "secheaders <url>", "Audit HTTP security response headers", "Web Security", Access::User, c_secheaders),
        cmd("cspaudit", "cspaudit <url>", "Review Content-Security-Policy directives", "Web Security", Access::User, c_cspaudit),
        cmd("cookieaudit", "cookieaudit <url>", "Audit cookie security attributes", "Web Security", Access::User, c_cookieaudit),
        cmd("corscheck", "corscheck <url> [--origin <origin>]", "Test CORS policy for permissive settings", "Web Security", Access::User, c_corscheck),
        cmd("httpmethods", "httpmethods <url>", "Check allowed HTTP methods and TRACE support", "Web Security", Access::User, c_httpmethods),
        cmd("robotsaudit", "robotsaudit <url>", "Review robots.txt for sensitive path disclosures", "Web Security", Access::User, c_robotsaudit),
        cmd("jsaudit", "jsaudit <url>", "Review page scripts for secrets and risky sinks", "Web Security", Access::User, c_jsaudit),
        cmd("mixedcontent", "mixedcontent <url>", "Find insecure HTTP resources referenced by an HTTPS page", "Web Security", Access::User, c_mixedcontent),
        cmd("authscan", "authscan <origin-url> --authorized <host> [--paths <file>] [--max <n>] [--delay <ms>] [--all-status] [--json] [--out <file>] [--allow-local]", "Scan one authorized host for exposed paths", "Web Security", Access::User, c_authscan),
    ]
}





struct HttpResponse {
    status: i64,
    headers: Vec<(String, String)>,
    body: String,
    error: String,
}

impl HttpResponse {
    fn header_values(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    fn header_first(&self, name: &str) -> Option<&str> {
        self.header_values(name).into_iter().next()
    }
}

fn ensure_scheme(raw: &str) -> String {
    let t = raw.trim();
    if t.contains("://") {
        t.to_string()
    } else {
        format!("http://{}", t)
    }
}

fn fetch(url: &str, method: &str, extra_headers: &[(&str, &str)], timeout_ms: u64) -> Result<HttpResponse, String> {
    let mut header_lines = String::new();
    for (name, value) in extra_headers {
        header_lines.push_str(&format!(
            "  $req.Headers.Add({}, {})\n",
            util::ps_quote(name),
            util::ps_quote(value)
        ));
    }
    let script = fill_template(
        r##"
$url = __URL__
$method = __METHOD__
$timeout = __TIMEOUT__
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$status = -1
$err = ''
$body = ''
try {
  $req = [System.Net.HttpWebRequest]::Create($url)
  $req.Method = $method
  $req.Timeout = $timeout
  $req.ReadWriteTimeout = $timeout
  $req.AllowAutoRedirect = $true
  $req.UserAgent = 'APex/0.0.1'
__HEADERS__
  try { $resp = $req.GetResponse() } catch [System.Net.WebException] { if ($_.Exception.Response) { $resp = $_.Exception.Response } else { throw } }
  $status = [int]$resp.StatusCode
  foreach ($k in $resp.Headers.AllKeys) {
    $vals = @()
    try { $vals = @($resp.Headers.GetValues($k)) } catch { $vals = @([string]$resp.Headers[$k]) }
    foreach ($v in $vals) {
      if ($null -ne $v) {
        "APEX_HEADER=" + [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes(([string]$k + ": " + [string]$v)))
      }
    }
  }
  if ($method -ne 'HEAD') {
    $stream = $resp.GetResponseStream()
    if ($stream) {
      $reader = New-Object System.IO.StreamReader($stream, [System.Text.Encoding]::UTF8)
      $body = $reader.ReadToEnd()
      $reader.Close()
    }
  }
  $resp.Close()
} catch {
  $err = $_.Exception.Message
}
if ($body.Length -gt 262144) { $body = $body.Substring(0, 262144) }
"APEX_STATUS=" + $status
"APEX_ERROR=" + ($err -replace "`r|`n", ' ')
"APEX_BODY=" + [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($body))
"##,
        &[
            ("__URL__", &util::ps_quote(url)),
            ("__METHOD__", &util::ps_quote(method)),
            ("__TIMEOUT__", &timeout_ms.to_string()),
            ("__HEADERS__", &header_lines),
        ],
    );
    let out = util::powershell(&script)?;
    let mut resp = HttpResponse {
        status: -1,
        headers: Vec::new(),
        body: String::new(),
        error: String::new(),
    };
    for line in out.lines() {
        if let Some(v) = line.strip_prefix("APEX_STATUS=") {
            resp.status = v.trim().parse().unwrap_or(-1);
        } else if let Some(v) = line.strip_prefix("APEX_ERROR=") {
            resp.error = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("APEX_HEADER=") {
            if let Ok(bytes) = crate::commands::dev::base64_decode(v.trim()) {
                let text = String::from_utf8_lossy(&bytes).into_owned();
                if let Some((k, val)) = text.split_once(':') {
                    resp.headers.push((k.trim().to_string(), val.trim().to_string()));
                }
            }
        } else if let Some(v) = line.strip_prefix("APEX_BODY=") {
            if let Ok(bytes) = crate::commands::dev::base64_decode(v.trim()) {
                resp.body = String::from_utf8_lossy(&bytes).into_owned();
            }
        }
    }
    Ok(resp)
}

fn report_fetch_error(resp: &HttpResponse) -> bool {
    if resp.status < 0 {
        println!("Request failed: {}", if resp.error.is_empty() { "no response" } else { &resp.error });
        true
    } else {
        false
    }
}

fn origin_of(url: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap_or(("http", url));
    let host = rest.split('/').next().unwrap_or(rest);
    format!("{}://{}", scheme, host)
}

fn base_dir_of(url: &str) -> String {
    let no_frag = url.split('#').next().unwrap_or(url);
    let no_query = no_frag.split('?').next().unwrap_or(no_frag);
    match no_query.rfind('/') {
        Some(pos) if pos > no_query.find("://").map(|p| p + 2).unwrap_or(0) => no_query[..=pos].to_string(),
        _ => format!("{}/", origin_of(url)),
    }
}

fn join_url(base_url: &str, link: &str) -> String {
    let l = link.trim();
    if l.starts_with("http://") || l.starts_with("https://") {
        return l.to_string();
    }
    if let Some(rest) = l.strip_prefix("//") {
        let scheme = base_url.split("://").next().unwrap_or("https");
        return format!("{}://{}", scheme, rest);
    }
    if l.starts_with('/') {
        return format!("{}{}", origin_of(base_url), l);
    }
    if l.starts_with("?") || l.starts_with('#') {
        let base = base_url.split('#').next().unwrap_or(base_url).split('?').next().unwrap_or(base_url);
        return format!("{}{}", base, l);
    }
    format!("{}{}", base_dir_of(base_url), l)
}

fn cookie_lines(resp: &HttpResponse) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for value in resp.header_values("Set-Cookie") {
        
        let mut parts: Vec<String> = Vec::new();
        let mut current = String::new();
        let chars: Vec<char> = value.chars().collect();
        for i in 0..chars.len() {
            let c = chars[i];
            if c == ',' {
                
                
                
                let rest = &chars[i + 1..];
                let mut start = 0usize;
                while start < rest.len() && rest[start].is_whitespace() {
                    start += 1;
                }
                let mut j = start;
                while j < rest.len() && !rest[j].is_whitespace() && rest[j] != '=' && rest[j] != ';' && rest[j] != ',' {
                    j += 1;
                }
                let name_ok = j > start
                    && j < rest.len()
                    && rest[j] == '='
                    && rest[start..j]
                        .iter()
                        .all(|ch| ch.is_ascii_alphanumeric() || "_-".contains(*ch));
                if name_ok {
                    parts.push(current.trim().to_string());
                    current.clear();
                    continue;
                }
            }
            current.push(c);
        }
        if !current.trim().is_empty() {
            parts.push(current.trim().to_string());
        }
        out.extend(parts);
    }
    out
}





fn c_secheaders(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let raw = first_positional(args, &[]).ok_or_else(|| "Missing URL. Usage: secheaders <url>".to_string())?;
    let url = ensure_scheme(&raw);
    let resp = fetch(&url, "GET", &[], 15000)?;
    if report_fetch_error(&resp) {
        return Ok(());
    }
    let https = url.to_ascii_lowercase().starts_with("https://");
    println!("URL: {}", url);
    println!("Status: {} | TLS: {}", resp.status, if https { "yes" } else { "no (cleartext)" });
    let mut ok = 0usize;
    let mut total = 0usize;
    let mut check = |name: &str, pass: bool, detail: &str, counted: bool| {
        if counted {
            total += 1;
            if pass {
                ok += 1;
            }
        }
        println!("  [{}] {:<26} {}", if pass { "OK" } else { "MISSING/WEAK" }, name, detail);
    };

    
    if https {
        match resp.header_first("Strict-Transport-Security") {
            Some(v) => {
                let lower = v.to_ascii_lowercase();
                let max_age = lower
                    .split(';')
                    .find_map(|p| p.trim().strip_prefix("max-age=").and_then(|n| n.trim().parse::<u64>().ok()))
                    .unwrap_or(0);
                let strong = max_age >= 15_552_000;
                check("Strict-Transport-Security", strong, &format!("{} (max-age={})", v, max_age), true);
            }
            None => check("Strict-Transport-Security", false, "missing (add max-age=31536000; includeSubDomains)", true),
        }
    } else {
        check("Strict-Transport-Security", false, "not applicable over HTTP; serve the site over HTTPS", false);
    }

    match resp.header_first("Content-Security-Policy") {
        Some(v) => check("Content-Security-Policy", true, &util::truncate_chars(v, 90), true),
        None => check("Content-Security-Policy", false, "missing (run 'cspaudit' for guidance)", true),
    }
    match resp.header_first("X-Content-Type-Options") {
        Some(v) => check("X-Content-Type-Options", v.eq_ignore_ascii_case("nosniff"), v, true),
        None => check("X-Content-Type-Options", false, "missing (expected: nosniff)", true),
    }
    let xfo = resp.header_first("X-Frame-Options").unwrap_or("");
    let csp_frame = resp
        .header_values("Content-Security-Policy")
        .iter()
        .any(|v| v.to_ascii_lowercase().contains("frame-ancestors"));
    let frame_ok = xfo.eq_ignore_ascii_case("deny")
        || xfo.eq_ignore_ascii_case("sameorigin")
        || csp_frame;
    check("Clickjacking protection", frame_ok, if !xfo.is_empty() { xfo } else if csp_frame { "CSP frame-ancestors" } else { "missing X-Frame-Options / frame-ancestors" }, true);
    match resp.header_first("Referrer-Policy") {
        Some(v) => check("Referrer-Policy", !v.eq_ignore_ascii_case("unsafe-url"), v, true),
        None => check("Referrer-Policy", false, "missing (e.g. strict-origin-when-cross-origin)", true),
    }
    match resp.header_first("Permissions-Policy") {
        Some(v) => check("Permissions-Policy", true, &util::truncate_chars(v, 80), true),
        None => check("Permissions-Policy", false, "missing (restrict camera, microphone, geolocation)", true),
    }
    match resp.header_first("Cross-Origin-Opener-Policy") {
        Some(v) => check("Cross-Origin-Opener-Policy", true, v, true),
        None => check("Cross-Origin-Opener-Policy", false, "missing (recommended: same-origin)", true),
    }

    
    for name in ["Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"] {
        if let Some(v) = resp.header_first(name) {
            println!("  [WARN] {:<26} discloses: {}", name, util::truncate_chars(v, 80));
        }
    }

    
    let cookies = cookie_lines(&resp);
    if !cookies.is_empty() {
        let insecure = cookies
            .iter()
            .filter(|c| {
                let lower = c.to_ascii_lowercase();
                !lower.contains("; secure") || !lower.contains("httponly") || !lower.contains("samesite=")
            })
            .count();
        println!("  [INFO] Set-Cookie headers: {} ({} without full Secure/HttpOnly/SameSite flags; see 'cookieaudit')", cookies.len(), insecure);
    }

    let grade = if total == 0 {
        "N/A".to_string()
    } else {
        let pct = ok * 100 / total;
        let g = match pct {
            90..=100 => "A",
            75..=89 => "B",
            55..=74 => "C",
            35..=54 => "D",
            _ => "F",
        };
        format!("{} ({}/{} checks passed, {}%)", g, ok, total, pct)
    };
    println!("Security header grade: {}", grade);
    if !https {
        println!("Finding: the page is served over HTTP; traffic can be read or modified in transit.");
    }
    Ok(())
}





fn c_cspaudit(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let raw = first_positional(args, &[]).ok_or_else(|| "Missing URL. Usage: cspaudit <url>".to_string())?;
    let url = ensure_scheme(&raw);
    let resp = fetch(&url, "GET", &[], 15000)?;
    if report_fetch_error(&resp) {
        return Ok(());
    }
    println!("URL: {}", url);
    println!("Status: {}", resp.status);
    let policies = resp.header_values("Content-Security-Policy");
    let report_only = resp.header_values("Content-Security-Policy-Report-Only");
    if policies.is_empty() {
        println!("Content-Security-Policy: not set");
        if !report_only.is_empty() {
            println!("Finding: only a report-only policy is present; it does not block content.");
        } else {
            println!("Finding: no Content-Security-Policy header; the site is exposed to script injection and data exfiltration.");
        }
        println!("Recommended baseline: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'");
        return Ok(());
    }
    let csp = policies.join(" ; ");
    println!("Content-Security-Policy: {}", util::truncate_chars(&csp, 300));
    let mut directives: Vec<(String, Vec<String>)> = Vec::new();
    for part in csp.split(';') {
        let mut it = part.split_whitespace();
        let Some(name) = it.next() else { continue };
        let name_l = name.to_ascii_lowercase();
        if directives.iter().any(|(n, _)| *n == name_l) {
            continue;
        }
        directives.push((name_l, it.map(|v| v.to_string()).collect()));
    }
    println!("Directives ({}):", directives.len());
    for (name, values) in &directives {
        println!("  {} {}", name, if values.is_empty() { "(none)".to_string() } else { values.join(" ") });
    }
    let get = |name: &str| directives.iter().find(|(n, _)| n == name).map(|(_, v)| v.clone());
    let mut issues: Vec<String> = Vec::new();
    if get("default-src").is_none() {
        issues.push("default-src is missing (no fallback for unspecified fetch directives)".into());
    }
    let effective_script = get("script-src").or_else(|| get("default-src")).unwrap_or_default();
    if effective_script.iter().any(|v| v.eq_ignore_ascii_case("'unsafe-inline'")) {
        issues.push("script-src allows 'unsafe-inline'".into());
    }
    if effective_script.iter().any(|v| v.eq_ignore_ascii_case("'unsafe-eval'")) {
        issues.push("script-src allows 'unsafe-eval'".into());
    }
    for (name, values) in &directives {
        if values.iter().any(|v| v == "*") {
            issues.push(format!("{} allows wildcard *", name));
        }
        if values.iter().any(|v| v.eq_ignore_ascii_case("http:")) {
            issues.push(format!("{} allows cleartext http:", name));
        }
    }
    if effective_script.iter().any(|v| v.eq_ignore_ascii_case("data:")) {
        issues.push("script-src allows data: URIs".into());
    }
    match get("object-src") {
        Some(v) if v.iter().any(|x| x.eq_ignore_ascii_case("'none'")) => {}
        _ => issues.push("object-src 'none' is not set".into()),
    }
    if get("base-uri").is_none() {
        issues.push("base-uri is not restricted".into());
    }
    if get("frame-ancestors").is_none() {
        issues.push("frame-ancestors is missing (clickjacking protection relies on X-Frame-Options)".into());
    }
    println!("Findings: {}", issues.len());
    for issue in &issues {
        println!("  - {}", issue);
    }
    if issues.is_empty() {
        println!("Result: CSP has no obvious weaknesses.");
    } else {
        println!("Note: tighten the policy and test in report-only mode before enforcing.");
    }
    Ok(())
}





fn c_cookieaudit(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let raw = first_positional(args, &[]).ok_or_else(|| "Missing URL. Usage: cookieaudit <url>".to_string())?;
    let url = ensure_scheme(&raw);
    let https = url.to_ascii_lowercase().starts_with("https://");
    let resp = fetch(&url, "GET", &[], 15000)?;
    if report_fetch_error(&resp) {
        return Ok(());
    }
    println!("URL: {}", url);
    println!("Status: {} | HTTPS: {}", resp.status, https);
    let cookies = cookie_lines(&resp);
    if cookies.is_empty() {
        println!("No Set-Cookie headers in the response.");
        return Ok(());
    }
    let mut flagged = 0usize;
    let mut flagged_cookies = 0usize;
    for cookie in &cookies {
        let parts: Vec<&str> = cookie.split(';').map(|p| p.trim()).filter(|p| !p.is_empty()).collect();
        let Some(pair) = parts.first() else { continue };
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let attr = |key: &str| -> Option<String> {
            parts.iter().skip(1).find_map(|p| {
                let (k, v) = p.split_once('=').unwrap_or((p, ""));
                if k.trim().eq_ignore_ascii_case(key) {
                    Some(v.trim().to_string())
                } else {
                    None
                }
            })
        };
        let has_secure = parts.iter().skip(1).any(|p| p.eq_ignore_ascii_case("secure"));
        let has_httponly = parts.iter().skip(1).any(|p| p.eq_ignore_ascii_case("httponly"));
        let samesite = attr("samesite");
        let domain = attr("domain");
        let path = attr("path");
        let max_age = attr("max-age");
        let expires = attr("expires");
        let persistent = max_age.is_some() || expires.is_some();
        let mut problems: Vec<String> = Vec::new();
        if !has_secure {
            problems.push("missing Secure".into());
        }
        if !has_httponly {
            problems.push("missing HttpOnly".into());
        }
        match &samesite {
            None => problems.push("missing SameSite".into()),
            Some(v) if v.eq_ignore_ascii_case("none") && !has_secure => problems.push("SameSite=None without Secure".into()),
            Some(v) if v.eq_ignore_ascii_case("none") => problems.push("SameSite=None allows cross-site sending".into()),
            _ => {}
        }
        if let Some(d) = &domain {
            if d.starts_with('.') {
                problems.push(format!("broad Domain={}", d));
            }
        }
        if max_age.as_deref() == Some("0") || expires.as_deref().map(|e| e.contains("1970")).unwrap_or(false) {
            
            problems.retain(|p| !p.starts_with("SameSite=None"));
        }
        let masked = if value.len() > 8 { format!("{}...({} chars)", util::truncate_chars(value, 4), value.len()) } else { "***".into() };
        println!("Cookie: {}={} | path={} | domain={} | {} | secure={} | httponly={} | samesite={}",
            name,
            masked,
            path.as_deref().unwrap_or("(default)"),
            domain.as_deref().unwrap_or("(host-only)"),
            if persistent { format!("persistent (max-age={}, expires={})", max_age.as_deref().unwrap_or("-"), expires.as_deref().unwrap_or("-")) } else { "session".to_string() },
            has_secure,
            has_httponly,
            samesite.as_deref().unwrap_or("(none)")
        );
        if problems.is_empty() {
            println!("  flags: ok");
        } else {
            flagged_cookies += 1;
            flagged += problems.len();
            println!("  findings: {}", problems.join("; "));
        }
    }
    println!("Cookies reviewed: {} | cookies with findings: {} | total findings: {}", cookies.len(), flagged_cookies, flagged);
    if flagged == 0 {
        println!("Result: all cookies carry Secure, HttpOnly and SameSite flags.");
    }
    Ok(())
}





fn c_corscheck(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let raw = first_positional(args, &["--origin"]).ok_or_else(|| "Missing URL. Usage: corscheck <url> [--origin <origin>]".to_string())?;
    let url = ensure_scheme(&raw);
    let origin = flag_value(args, "--origin").unwrap_or_else(|| "https://example.com".to_string());
    println!("URL: {}", url);
    println!("Test origin: {}", origin);

    let resp = fetch(&url, "GET", &[("Origin", &origin)], 15000)?;
    if report_fetch_error(&resp) {
        return Ok(());
    }
    let acao = resp.header_first("Access-Control-Allow-Origin").map(|s| s.to_string());
    let acac = resp.header_first("Access-Control-Allow-Credentials").map(|s| s.to_string());
    let expose = resp.header_first("Access-Control-Expose-Headers").map(|s| s.to_string());
    println!("GET with Origin -> status {}", resp.status);
    println!("  Access-Control-Allow-Origin: {}", acao.as_deref().unwrap_or("(none)"));
    println!("  Access-Control-Allow-Credentials: {}", acac.as_deref().unwrap_or("(none)"));
    if let Some(e) = &expose {
        println!("  Access-Control-Expose-Headers: {}", util::truncate_chars(e, 100));
    }
    let creds = acac.as_deref().map(|v| v.eq_ignore_ascii_case("true")).unwrap_or(false);
    let mut findings: Vec<String> = Vec::new();
    match acao.as_deref() {
        None => println!("  Result: no CORS headers on a simple GET; cross-origin reads are not granted by this response."),
        Some("*") if creds => findings.push("Access-Control-Allow-Origin: * together with Allow-Credentials: true is invalid/dangerous".into()),
        Some("*") => findings.push("wildcard Access-Control-Allow-Origin allows any website to read responses (without credentials)".into()),
        Some(v) if v.eq_ignore_ascii_case(&origin) && creds => findings.push("origin is reflected with credentials allowed; any listed origin can read authenticated responses".into()),
        Some(v) if v.eq_ignore_ascii_case(&origin) => println!("  Note: the test origin is explicitly allowed (without credentials)."),
        Some(v) => println!("  Note: allowed origin is {} (not the test origin).", v),
    }

    let pre = fetch(
        &url,
        "OPTIONS",
        &[
            ("Origin", &origin),
            ("Access-Control-Request-Method", "GET"),
            ("Access-Control-Request-Headers", "content-type"),
        ],
        15000,
    )?;
    if pre.status >= 0 {
        let p_acao = pre.header_first("Access-Control-Allow-Origin");
        let p_acac = pre.header_first("Access-Control-Allow-Credentials");
        let p_methods = pre.header_first("Access-Control-Allow-Methods");
        let p_headers = pre.header_first("Access-Control-Allow-Headers");
        println!("OPTIONS preflight -> status {}", pre.status);
        println!("  Access-Control-Allow-Origin: {}", p_acao.unwrap_or("(none)"));
        println!("  Access-Control-Allow-Credentials: {}", p_acac.unwrap_or("(none)"));
        println!("  Access-Control-Allow-Methods: {}", p_methods.unwrap_or("(none)"));
        println!("  Access-Control-Allow-Headers: {}", p_headers.map(|v| util::truncate_chars(v, 100)).unwrap_or_else(|| "(none)".into()));
        if let Some(m) = p_methods {
            let upper = m.to_ascii_uppercase();
            if upper.contains("DELETE") || upper.contains("PUT") || upper.contains("*") {
                findings.push(format!("preflight allows state-changing or wildcard methods: {}", m));
            }
        }
        if p_acao == Some("*") && p_acac.map(|v| v.eq_ignore_ascii_case("true")).unwrap_or(false) {
            findings.push("preflight combines wildcard origin with credentials".into());
        }
    } else {
        println!("OPTIONS preflight failed: {}", if pre.error.is_empty() { "no response" } else { &pre.error });
    }
    println!("Findings: {}", findings.len());
    for f in &findings {
        println!("  - {}", f);
    }
    if findings.is_empty() {
        println!("Result: no permissive CORS configuration observed.");
    }
    Ok(())
}





fn c_httpmethods(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let raw = first_positional(args, &[]).ok_or_else(|| "Missing URL. Usage: httpmethods <url>".to_string())?;
    let url = ensure_scheme(&raw);
    println!("URL: {}", url);
    let opt = fetch(&url, "OPTIONS", &[], 15000)?;
    let mut findings: Vec<String> = Vec::new();
    if opt.status >= 0 {
        let allow_vals = opt.header_values("Allow");
        let allow = if allow_vals.is_empty() {
            None
        } else {
            Some(allow_vals.join(", "))
        };
        println!("OPTIONS -> status {}", opt.status);
        match &allow {
            Some(a) => {
                println!("  Allow: {}", a);
                let upper = a.to_ascii_uppercase();
                let risky: Vec<&str> = ["TRACE", "TRACK", "CONNECT", "PUT", "DELETE"]
                    .iter()
                    .copied()
                    .filter(|m| upper.split(',').any(|p| p.trim() == *m) || upper.split_whitespace().any(|p| p == *m))
                    .collect();
                if risky.contains(&"TRACE") {
                    findings.push("TRACE is advertised; consider disabling it".into());
                }
                if risky.iter().any(|m| *m == "PUT" || *m == "DELETE") {
                    findings.push(format!("state-changing methods advertised: {}", risky.join(", ")));
                }
            }
            None => println!("  Allow: (not provided)"),
        }
    } else {
        println!("OPTIONS failed: {}", if opt.error.is_empty() { "no response" } else { &opt.error });
    }
    let trace = fetch(&url, "TRACE", &[], 15000)?;
    if trace.status >= 0 {
        println!("TRACE -> status {}", trace.status);
        if trace.status == 200 && !trace.body.to_ascii_lowercase().contains("<html") {
            findings.push("TRACE returned 200; the server may be vulnerable to Cross-Site Tracing (XST)".into());
        } else if trace.status == 200 {
            println!("  Note: TRACE returned 200 with an HTML body; verify manually whether the request is echoed.");
        } else if trace.status == 405 || trace.status == 501 || trace.status == 403 {
            println!("  Result: TRACE is rejected (status {}).", trace.status);
        }
    } else {
        println!("TRACE failed: {}", if trace.error.is_empty() { "no response" } else { &trace.error });
    }
    println!("Findings: {}", findings.len());
    for f in &findings {
        println!("  - {}", f);
    }
    if findings.is_empty() {
        println!("Result: no risky HTTP method exposure observed.");
    }
    Ok(())
}





fn c_robotsaudit(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let raw = first_positional(args, &[]).ok_or_else(|| "Missing URL. Usage: robotsaudit <url>".to_string())?;
    let url = ensure_scheme(&raw);
    let robots_url = format!("{}/robots.txt", origin_of(&url));
    println!("Fetching: {}", robots_url);
    let resp = fetch(&robots_url, "GET", &[], 15000)?;
    if report_fetch_error(&resp) {
        return Ok(());
    }
    println!("Status: {} | Content-Type: {}", resp.status, resp.header_first("Content-Type").unwrap_or("(none)"));
    if resp.status == 404 || resp.status == 410 {
        println!("Result: no robots.txt is published.");
        return Ok(());
    }
    let keywords = [
        "admin", "login", "backup", "config", ".git", ".env", "secret", "private", "password",
        "db", "sql", "api", "internal", "staging", "test", "upload", "debug", "console", "manage",
    ];
    let mut disallow = 0usize;
    let mut allow = 0usize;
    let mut sitemaps: Vec<String> = Vec::new();
    let mut flagged: Vec<(String, String)> = Vec::new();
    let mut agents = 0usize;
    for raw_line in resp.body.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let Some((field, value)) = line.split_once(':') else { continue };
        let field_l = field.trim().to_ascii_lowercase();
        let value = value.trim();
        match field_l.as_str() {
            "user-agent" => agents += 1,
            "disallow" => {
                if value.is_empty() {
                    continue;
                }
                disallow += 1;
                let lower = value.to_ascii_lowercase();
                let matched: Vec<&str> = keywords.iter().copied().filter(|k| lower.contains(k)).collect();
                if !matched.is_empty() {
                    flagged.push((value.to_string(), matched.join(", ")));
                }
            }
            "allow" => {
                if !value.is_empty() {
                    allow += 1;
                }
            }
            "sitemap" => sitemaps.push(value.to_string()),
            _ => {}
        }
    }
    println!("User-agent groups: {} | Disallow rules: {} | Allow rules: {} | Sitemaps: {}", agents, disallow, allow, sitemaps.len());
    if !sitemaps.is_empty() {
        println!("Sitemaps:");
        for s in sitemaps.iter().take(10) {
            println!("  {}", util::truncate_chars(s, 120));
        }
    }
    if flagged.is_empty() {
        println!("Result: no obviously sensitive paths disclosed in robots.txt.");
    } else {
        println!("Sensitive-looking Disallow entries: {}", flagged.len());
        for (path, matched) in flagged.iter().take(40) {
            println!("  {}  [matches: {}]", util::truncate_chars(path, 90), matched);
        }
        println!("Finding: robots.txt discloses paths that may be sensitive; remember robots.txt is public and not an access control.");
    }
    Ok(())
}





fn extract_script_srcs(html: &str) -> Vec<String> {
    let lower = html.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut srcs: Vec<String> = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find("<script") {
        let start = pos + rel;
        let Some(gt_rel) = lower[start..].find('>') else { break };
        let tag_end = start + gt_rel;
        let tag = &html[start..tag_end];
        let tag_lower = &lower[start..tag_end];
        if let Some(src_rel) = tag_lower.find("src=") {
            let after = &tag[src_rel + 4..];
            let after = after.trim_start();
            let quote = after.chars().next();
            let value: String = match quote {
                Some(q) if q == '"' || q == '\'' => after[1..].split(q).next().unwrap_or("").to_string(),
                _ => after.split(|c: char| c.is_whitespace() || c == '>').next().unwrap_or("").to_string(),
            };
            if !value.is_empty() && !srcs.contains(&value) {
                srcs.push(value);
            }
        }
        pos = tag_end + 1;
        if srcs.len() >= 30 {
            break;
        }
        let _ = bytes;
    }
    srcs
}

fn c_jsaudit(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let raw = first_positional(args, &[]).ok_or_else(|| "Missing URL. Usage: jsaudit <url>".to_string())?;
    let url = ensure_scheme(&raw);
    let resp = fetch(&url, "GET", &[], 15000)?;
    if report_fetch_error(&resp) {
        return Ok(());
    }
    println!("URL: {}", url);
    println!("Page status: {} | body: {} bytes", resp.status, resp.body.len());
    let lower = resp.body.to_ascii_lowercase();
    let inline_count = lower.matches("<script").count();
    let srcs = extract_script_srcs(&resp.body);
    println!("Script tags: {} | external scripts: {}", inline_count, srcs.len());
    let keywords: &[(&str, &str)] = &[
        ("eval(", "eval("),
        ("document.write", "document.write"),
        ("innerHTML", "innerhtml"),
        ("outerHTML", "outerhtml"),
        ("atob(", "atob("),
        ("dangerouslySetInnerHTML", "dangerouslysetinnerhtml"),
        ("apiKey", "apikey"),
        ("api_key", "api_key"),
        ("secret", "secret"),
        ("token", "token"),
        ("password", "password"),
        ("localStorage", "localstorage"),
        ("sessionStorage", "sessionstorage"),
        ("postMessage", "postmessage"),
        ("XMLHttpRequest", "xmlhttprequest"),
        ("http://", "http://"),
        ("ws://", "ws://"),
        ("AKIA access key", "akia"),
        ("Stripe live key", "sk_live_"),
        ("Private key block", "private key-----"),
    ];
    let mut inline_hits: Vec<&str> = Vec::new();
    for (label, needle) in keywords {
        if lower.contains(needle) {
            inline_hits.push(label);
        }
    }
    if !inline_hits.is_empty() {
        println!("Inline/HTML keyword hits: {}", inline_hits.join(", "));
    }
    let mut all_hits: BTreeMap<String, usize> = BTreeMap::new();
    let mut endpoints: BTreeSet<String> = BTreeSet::new();
    let mut script_findings: Vec<(String, String)> = Vec::new();
    let mut fetched = 0usize;
    for src in srcs.iter().take(10) {
        let full = join_url(&url, src);
        if !(full.starts_with("http://") || full.starts_with("https://")) {
            continue;
        }
        let js = match fetch(&full, "GET", &[], 15000) {
            Ok(r) if r.status >= 0 && r.status < 400 => r,
            _ => {
                script_findings.push((full.clone(), "fetch failed".into()));
                continue;
            }
        };
        fetched += 1;
        let jl = js.body.to_ascii_lowercase();
        let mut hits: Vec<String> = Vec::new();
        for (label, needle) in keywords {
            if jl.contains(needle) {
                *all_hits.entry(label.to_string()).or_insert(0) += 1;
                hits.push(label.to_string());
            }
        }
        
        let mut token = String::new();
        for ch in js.body.chars() {
            if ch == '"' || ch == '\'' || ch == '`' {
                if token.len() >= 4 && token.len() <= 80 && token.starts_with('/') && !token.starts_with("//")
                    && token.chars().all(|c| c.is_ascii_alphanumeric() || "/._-{}:?".contains(c))
                {
                    endpoints.insert(token.clone());
                }
                token.clear();
            } else {
                token.push(ch);
                if token.len() > 80 {
                    token.clear();
                }
            }
        }
        let name = full.rsplit('/').next().unwrap_or(&full).to_string();
        println!("Script: {} | status {} | {} bytes", util::truncate_chars(&full, 100), js.status, js.body.len());
        if hits.is_empty() {
            println!("  keywords: none");
        } else {
            println!("  keywords: {}", hits.join(", "));
        }
        if hits.iter().any(|h| matches!(h.as_str(), "apiKey" | "api_key" | "secret" | "password" | "AKIA access key" | "Stripe live key" | "Private key block")) {
            let cred_hits: Vec<String> = hits
                .iter()
                .filter(|h| matches!(h.as_str(), "apiKey" | "api_key" | "secret" | "password" | "AKIA access key" | "Stripe live key" | "Private key block"))
                .cloned()
                .collect();
            script_findings.push((name, format!("hard-coded credential keyword present ({})", cred_hits.join(", "))));
        }
    }
    println!("External scripts fetched: {} of {}", fetched, srcs.len().min(10));
    if !all_hits.is_empty() {
        println!("External script keyword summary:");
        for (label, count) in &all_hits {
            println!("  {}: in {} script(s)", label, count);
        }
    }
    if !endpoints.is_empty() {
        println!("API-like paths found ({}):", endpoints.len());
        for e in endpoints.iter().take(25) {
            println!("  {}", e);
        }
    }
    println!("Findings: {}", script_findings.len());
    for (where_, what) in &script_findings {
        println!("  [{}] {}", where_, what);
    }
    println!("Note: client-side scripts are public; never embed secrets in them.");
    Ok(())
}





fn c_mixedcontent(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let raw = first_positional(args, &[]).ok_or_else(|| "Missing URL. Usage: mixedcontent <url>".to_string())?;
    let url = ensure_scheme(&raw);
    let https = url.to_ascii_lowercase().starts_with("https://");
    let resp = fetch(&url, "GET", &[], 15000)?;
    if report_fetch_error(&resp) {
        return Ok(());
    }
    println!("URL: {}", url);
    println!("Status: {} | HTTPS: {}", resp.status, https);
    if !https {
        println!("Finding: the page itself is served over cleartext HTTP; all content can be read or modified in transit.");
    }
    let lower = resp.body.to_ascii_lowercase();
    let mut refs: Vec<(String, String)> = Vec::new();
    let patterns = [
        ("script src", "src=\"http://", '"'),
        ("script src", "src='http://", '\''),
        ("stylesheet/icon", "href=\"http://", '"'),
        ("stylesheet/icon", "href='http://", '\''),
        ("css url()", "url(http://", ')'),
        ("form action", "action=\"http://", '"'),
        ("form action", "action='http://", '\''),
    ];
    for (kind, pat, quote) in patterns {
        let mut pos = 0usize;
        while let Some(rel) = lower[pos..].find(pat) {
            let start = pos + rel + pat.len();
            let end = lower[start..].find(quote).map(|e| start + e).unwrap_or(lower.len());
            let found = format!("http://{}", &resp.body[start..end.min(start + 200)]);
            if !refs.iter().any(|(_, u)| *u == found) {
                refs.push((kind.to_string(), found));
            }
            pos = end.max(start);
            if refs.len() >= 60 {
                break;
            }
        }
    }
    if refs.is_empty() {
        if https {
            println!("Result: no insecure http:// resource references found in the page markup.");
        }
        return Ok(());
    }
    println!("Insecure http:// references: {}", refs.len());
    for (kind, u) in refs.iter().take(40) {
        println!("  [{}] {}", kind, util::truncate_chars(u, 110));
    }
    if refs.len() > 40 {
        println!("  ... ({} more not shown)", refs.len() - 40);
    }
    println!("Finding: active or mixed content loaded over HTTP on an HTTPS page can be blocked or tampered with.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_and_base_dir() {
        assert_eq!(origin_of("https://example.com/a/b?x=1"), "https://example.com");
        assert_eq!(origin_of("http://127.0.0.1:8080/x"), "http://127.0.0.1:8080");
        assert_eq!(base_dir_of("https://example.com/a/b/index.html?q=1"), "https://example.com/a/b/");
        assert_eq!(base_dir_of("https://example.com"), "https://example.com/");
        assert_eq!(base_dir_of("https://example.com/"), "https://example.com/");
    }

    #[test]
    fn join_url_handles_relative_forms() {
        let base = "https://example.com/app/index.html";
        assert_eq!(join_url(base, "https://cdn.example.net/x.js"), "https://cdn.example.net/x.js");
        assert_eq!(join_url(base, "//cdn.example.net/x.js"), "https://cdn.example.net/x.js");
        assert_eq!(join_url(base, "/static/a.js"), "https://example.com/static/a.js");
        assert_eq!(join_url(base, "js/a.js"), "https://example.com/app/js/a.js");
        assert_eq!(join_url(base, "?page=2"), "https://example.com/app/index.html?page=2");
    }

    #[test]
    fn ensure_scheme_adds_http() {
        assert_eq!(ensure_scheme("example.com"), "http://example.com");
        assert_eq!(ensure_scheme("https://example.com"), "https://example.com");
    }

    #[test]
    fn cookie_lines_splits_merged_set_cookie() {
        let resp = HttpResponse {
            status: 200,
            headers: vec![(
                "Set-Cookie".to_string(),
                "a=1; Path=/, b=2; Path=/; Expires=Wed, 21 Oct 2015 07:28:00 GMT, c=3; Secure".to_string(),
            )],
            body: String::new(),
            error: String::new(),
        };
        let lines = cookie_lines(&resp);
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with("a=1"));
        assert!(lines[1].starts_with("b=2"));
        assert!(lines[2].starts_with("c=3"));
    }
}





#[derive(Clone, Debug)]
struct ScanTarget {
    origin: String,
    host: String,
    port: u16,
}

#[derive(Clone, Debug)]
struct ScanHit {
    status: i64,
    length: i64,
    ms: i64,
    path: String,
    location: String,
    server: String,
}

pub fn c_authscan(_shell: &mut Shell, args: &[String]) -> Result<(), String> {
    if has_flag(args, "--help") || has_flag(args, "-h") {
        print_authscan_usage();
        return Ok(());
    }
    let raw = first_positional(
        args,
        &["--authorized", "--paths", "--max", "--delay", "--out"],
    )
    .ok_or_else(|| {
        "Missing URL. Usage: authscan <origin-url> --authorized <host>".to_string()
    })?;
    let target = parse_scan_target(&raw)?;
    let authorized = flag_value(args, "--authorized").ok_or_else(|| {
        "Missing --authorized <host>. This flag confirms you are allowed to test the exact host."
            .to_string()
    })?;
    let authorized = authorized.trim().trim_end_matches('.').to_ascii_lowercase();
    let host = target.host.trim_end_matches('.').to_ascii_lowercase();
    if authorized.is_empty()
        || authorized.contains('/')
        || authorized.contains('@')
        || (authorized.contains(':') && !host.contains(':'))
    {
        return Err(
            "--authorized takes a bare hostname, not a URL, port, or email address.".into(),
        );
    }
    if authorized != host {
        return Err(format!(
            "Authorization mismatch: the URL host is '{}' but --authorized is '{}'. They must match exactly.",
            target.host, authorized
        ));
    }

    let addresses: Vec<SocketAddr> = (target.host.as_str(), target.port)
        .to_socket_addrs()
        .map_err(|e| format!("Could not resolve '{}': {}", target.host, e))?
        .collect();
    if addresses.is_empty() {
        return Err(format!("'{}' did not resolve to an address.", target.host));
    }
    let private: Vec<IpAddr> = addresses
        .iter()
        .map(|addr| addr.ip())
        .filter(|ip| is_private_ip(*ip))
        .collect();
    if !private.is_empty() && !has_flag(args, "--allow-local") {
        return Err(format!(
            "Refusing to scan a private, loopback, or link-local address ({}). Use --allow-local only for a host you own.",
            private
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    let paths = load_scan_paths(args)?;
    let delay = flag_value(args, "--delay")
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(100)
        .min(5000);
    let all_status = has_flag(args, "--all-status");
    let json = has_flag(args, "--json");

    println!("Preparing an authorized scan of {}.", target.origin);
    println!("Authorization: exact host match ({})", target.host);
    println!(
        "Resolved:      {}",
        addresses
            .iter()
            .take(4)
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("Paths:         {}", paths.len());
    println!("Method:        GET only; no payloads; redirects are not followed");
    println!();
    println!("Scanning...");

    let script = fill_template(
        r##"
$ErrorActionPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Add-Type -AssemblyName System.Net.Http
$base = __BASE__
$delay = __DELAY__
$paths = @([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__PATHS__')).Split("`n") | Where-Object { $_ -ne '' })
$handler = New-Object System.Net.Http.HttpClientHandler
$handler.AllowAutoRedirect = $false
$handler.UseCookies = $false
$client = New-Object System.Net.Http.HttpClient($handler)
$client.Timeout = [TimeSpan]::FromSeconds(12)
$client.DefaultRequestHeaders.UserAgent.ParseAdd('APex/0.0.1')
foreach ($p in $paths) {
  $url = $base.TrimEnd([char]'/') + $p
  $status = -1
  $length = -1
  $location = ''
  $server = ''
  $sw = [Diagnostics.Stopwatch]::StartNew()
  try {
    $cts = New-Object System.Threading.CancellationTokenSource
    $cts.CancelAfter(8000)
    $resp = $client.GetAsync($url, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead, $cts.Token).GetAwaiter().GetResult()
    $status = [int]$resp.StatusCode
    if ($resp.Content.Headers.ContentLength -ne $null) { $length = [long]$resp.Content.Headers.ContentLength }
    if ($resp.Headers.Location -ne $null) { $location = $resp.Headers.Location.ToString() }
    if ($resp.Headers.Server -ne $null) { $server = $resp.Headers.Server.ToString() }
    $resp.Dispose()
    $cts.Dispose()
  } catch {
    $status = -2
    $location = $_.Exception.Message
  }
  $sw.Stop()
  $ms = [int]$sw.ElapsedMilliseconds
  $lp = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($p))
  $ll = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($location))
  $ls = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($server))
  "APEX_HIT=$status|$length|$ms|$lp|$ll|$ls"
  if ($delay -gt 0) { Start-Sleep -Milliseconds $delay }
}
"##,
        &[
            ("__BASE__", &util::ps_quote(&target.origin)),
            ("__DELAY__", &delay.to_string()),
            (
                "__PATHS__",
                &crate::crypto::base64_encode(paths.join("\n").as_bytes()),
            ),
        ],
    );
    let output = util::powershell(&script)?;
    let (hits, errors) = parse_scan_output(&output);
    let content = if json {
        scan_json(&target, &hits, &errors, paths.len())
    } else {
        render_scan(&target, &hits, &errors, paths.len(), all_status)
    };
    let out_path = flag_value(args, "--out").map(|out| scan_out_path(&out, json));
    if let Some(path) = &out_path {
        if let Some(parent) = path.parent() {
            util::ensure_dir(parent)?;
        }
        util::write_atomic(path, &content)?;
    }
    println!();
    println!("{}", content);
    if let Some(path) = out_path {
        println!("Report written: {}", path.display());
    }
    Ok(())
}

fn print_authscan_usage() {
    println!("Usage: authscan <origin-url> --authorized <host> [options]");
    println!();
    println!("  --authorized <host>  Required. Must exactly match the URL host.");
    println!("  --paths <file>       One path per line (default: built-in safe list)");
    println!("  --max <n>            Maximum paths (1-200, default 60)");
    println!("  --delay <ms>         Delay between requests (0-5000, default 100)");
    println!("  --all-status         Include 404 and 410 responses in the report");
    println!("  --json               Print JSON instead of the readable report");
    println!("  --out <file>         Write the report to a file");
    println!("  --allow-local        Permit a private, loopback, or link-local target");
    println!();
    println!("Only GET requests are sent. Redirects are reported, not followed.");
    println!("Use only on a host you own or have written permission to test.");
}

fn parse_scan_target(raw: &str) -> Result<ScanTarget, String> {
    let url = ensure_scheme(raw);
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| "The URL must include http:// or https://.".to_string())?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err("Only http:// and https:// URLs are supported.".into());
    }
    let authority_end = rest
        .find(|c| c == '/' || c == '?' || c == '#')
        .unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let tail = &rest[authority_end..];
    if !tail.is_empty() && tail != "/" {
        return Err("Use only the origin (scheme, host, optional port), without a path or query.".into());
    }
    if authority.is_empty() {
        return Err("The URL has no host.".into());
    }
    if authority.contains('@') {
        return Err("Credentials in the URL are not supported.".into());
    }
    let (host, port) = split_scan_authority(authority, &scheme)?;
    Ok(ScanTarget {
        origin: format!("{}://{}", scheme, authority),
        host,
        port,
    })
}

fn split_scan_authority(authority: &str, scheme: &str) -> Result<(String, u16), String> {
    let default_port = if scheme == "https" { 443 } else { 80 };
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| "Invalid IPv6 address.".to_string())?;
        let port = if tail.is_empty() {
            default_port
        } else if let Some(port) = tail.strip_prefix(':') {
            port.parse::<u16>()
                .map_err(|_| "Invalid port.".to_string())?
        } else {
            return Err("Invalid IPv6 authority.".into());
        };
        if host.is_empty() {
            return Err("The URL has no host.".into());
        }
        return Ok((host.to_string(), port));
    }
    if let Some((host, port)) = authority.rsplit_once(':') {
        if !host.contains(':') {
            if port.is_empty() {
                return Err("The URL has an empty port.".into());
            }
            let port = port
                .parse::<u16>()
                .map_err(|_| "Invalid port.".to_string())?;
            if host.is_empty() {
                return Err("The URL has no host.".into());
            }
            return Ok((host.to_string(), port));
        }
    }
    if authority.contains(':') {
        return Err("IPv6 addresses must be wrapped in brackets.".into());
    }
    Ok((authority.to_string(), default_port))
}

fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            let segments = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || (segments[0] & 0xfe00) == 0xfc00
                || (segments[0] & 0xffc0) == 0xfe80
        }
    }
}

fn default_scan_paths() -> Vec<&'static str> {
    vec![
        "/",
        "/robots.txt",
        "/sitemap.xml",
        "/.well-known/security.txt",
        "/.git/HEAD",
        "/.env",
        "/server-status",
        "/actuator/health",
        "/swagger-ui.html",
        "/openapi.json",
        "/api",
        "/api/health",
        "/admin",
        "/login",
        "/backup.zip",
        "/config.json",
        "/phpinfo.php",
        "/wp-login.php",
        "/.DS_Store",
        "/crossdomain.xml",
    ]
}

fn load_scan_paths(args: &[String]) -> Result<Vec<String>, String> {
    let mut paths: Vec<String> = if let Some(file) = flag_value(args, "--paths") {
        let cwd = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
        let path = util::resolve_path(&cwd, &file);
        util::read_text_lossy(&path)?
            .lines()
            .filter_map(normalize_scan_path)
            .collect()
    } else {
        default_scan_paths().into_iter().map(str::to_string).collect()
    };
    let mut seen = BTreeSet::new();
    paths.retain(|path| seen.insert(path.clone()));
    if paths.is_empty() {
        return Err("No valid paths to scan. Provide one path per line in --paths.".into());
    }
    let max = flag_value(args, "--max")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(60)
        .clamp(1, 200);
    paths.truncate(max);
    Ok(paths)
}

fn normalize_scan_path(raw: &str) -> Option<String> {
    let mut path = raw.trim().to_string();
    if path.is_empty() || path.starts_with('#') {
        return None;
    }
    if path.starts_with("http://") || path.starts_with("https://") {
        return None;
    }
    if !path.starts_with('/') {
        path.insert(0, '/');
    }
    if path.starts_with("//")
        || path.contains("..")
        || path.contains('\\')
        || path.contains('#')
        || path
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    Some(path)
}

fn decode_scan_b64(value: &str) -> String {
    crate::commands::dev::base64_decode(value)
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_else(|_| format!("<invalid base64: {}>", value))
}

fn parse_scan_output(output: &str) -> (Vec<ScanHit>, Vec<String>) {
    let mut hits = Vec::new();
    let mut errors = Vec::new();
    for line in output.lines() {
        let Some(rest) = line.trim().strip_prefix("APEX_HIT=") else {
            continue;
        };
        let parts: Vec<&str> = rest.split('|').collect();
        if parts.len() != 6 {
            errors.push(format!(
                "Malformed scan row: {}",
                util::truncate_chars(line, 120)
            ));
            continue;
        }
        let status = parts[0].parse::<i64>().unwrap_or(-1);
        let length = parts[1].parse::<i64>().unwrap_or(-1);
        let ms = parts[2].parse::<i64>().unwrap_or(0);
        let path = decode_scan_b64(parts[3]);
        let location = decode_scan_b64(parts[4]);
        let server = decode_scan_b64(parts[5]);
        if status < 0 {
            errors.push(format!("{}: {}", path, location));
        } else {
            hits.push(ScanHit {
                status,
                length,
                ms,
                path,
                location,
                server,
            });
        }
    }
    (hits, errors)
}

fn scan_status_note(hit: &ScanHit) -> String {
    match hit.status {
        200..=299 => "Exposed".into(),
        301 | 302 | 303 | 307 | 308 => {
            if hit.location.is_empty() {
                "Redirect".into()
            } else {
                format!("Redirect -> {}", hit.location)
            }
        }
        401 | 403 => "Protected".into(),
        405 => "Method not allowed".into(),
        429 => "Rate limited".into(),
        500..=599 => "Server error".into(),
        _ => String::new(),
    }
}

fn scan_size_text(length: i64) -> String {
    if length < 0 {
        "-".into()
    } else {
        length.to_string()
    }
}

fn render_scan(
    target: &ScanTarget,
    hits: &[ScanHit],
    errors: &[String],
    scanned: usize,
    all_status: bool,
) -> String {
    let mut out = String::new();
    out.push_str("Authorized URL scan\n");
    out.push_str(&format!("Target:        {}\n", target.origin));
    out.push_str(&format!(
        "Authorization: exact host match ({})\n",
        target.host
    ));
    out.push_str("Method:        GET only; no payloads; redirects are not followed\n");
    out.push_str(&format!("Paths scanned: {}\n", scanned));
    out.push_str(&format!(
        "Requests:      {} completed, {} failed\n",
        hits.len(),
        errors.len()
    ));
    out.push_str("\nSTATUS  SIZE      MS  PATH\n");
    let mut rows: Vec<&ScanHit> = hits.iter().collect();
    rows.sort_by_key(|hit| (hit.status, hit.path.clone()));
    let mut shown = 0usize;
    for hit in rows {
        if !all_status && matches!(hit.status, 404 | 410) {
            continue;
        }
        let mut note = scan_status_note(hit);
        if !hit.server.is_empty() {
            note = if note.is_empty() {
                format!("[{}]", hit.server)
            } else {
                format!("{} [{}]", note, hit.server)
            };
        }
        let path = util::truncate_chars(&hit.path, 90);
        let suffix = if note.is_empty() {
            String::new()
        } else {
            format!("  {}", note)
        };
        out.push_str(&format!(
            "{:<7} {:<9} {:<4} {}{}\n",
            hit.status,
            scan_size_text(hit.length),
            hit.ms,
            path,
            suffix
        ));
        shown += 1;
    }
    if shown == 0 {
        out.push_str("No non-404 responses. Use --all-status to include not-found results.\n");
    }
    if !errors.is_empty() {
        out.push_str("\nErrors\n");
        for error in errors.iter().take(10) {
            out.push_str(&format!("  {}\n", util::truncate_chars(error, 160)));
        }
        if errors.len() > 10 {
            out.push_str(&format!("  ... {} more not shown.\n", errors.len() - 10));
        }
    }
    out.push_str("\nNotes\n");
    out.push_str("  - Only the exact host in --authorized was contacted.\n");
    out.push_str("  - Redirects are reported, not followed.\n");
    out.push_str("  - A 200 does not prove a path is sensitive; review each result.\n");
    out
}

fn scan_json(target: &ScanTarget, hits: &[ScanHit], errors: &[String], scanned: usize) -> String {
    let hits = hits
        .iter()
        .map(|hit| {
            Json::obj(vec![
                ("path", Json::str(hit.path.as_str())),
                ("status", Json::Num(hit.status.to_string())),
                ("length", Json::Num(hit.length.to_string())),
                ("ms", Json::Num(hit.ms.to_string())),
                ("location", Json::str(hit.location.as_str())),
                ("server", Json::str(hit.server.as_str())),
            ])
        })
        .collect();
    let errors = errors
        .iter()
        .map(|error| Json::str(error.as_str()))
        .collect();
    Json::obj(vec![
        ("schema", Json::str("apex.authscan/1")),
        ("generated", Json::str(util::format_time(util::now_unix()))),
        ("target", Json::str(target.origin.as_str())),
        ("authorized", Json::str(target.host.as_str())),
        ("scanned", Json::Num(scanned.to_string())),
        ("hits", Json::Arr(hits)),
        ("errors", Json::Arr(errors)),
    ])
    .pretty()
}

fn scan_out_path(out: &str, json: bool) -> std::path::PathBuf {
    let cwd = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
    let path = util::resolve_path(&cwd, out);
    if path.is_dir() {
        return path.join(format!(
            "authscan-{}.{}",
            util::compact_timestamp(),
            if json { "json" } else { "txt" }
        ));
    }
    path
}

#[cfg(test)]
mod authscan_tests {
    use super::*;

    #[test]
    fn parses_origin_only() {
        let target = parse_scan_target("https://example.com").unwrap();
        assert_eq!(target.origin, "https://example.com");
        assert_eq!(target.host, "example.com");
        assert_eq!(target.port, 443);
        let target = parse_scan_target("http://example.com:8080").unwrap();
        assert_eq!(target.port, 8080);
        assert!(parse_scan_target("https://example.com/admin").is_err());
        assert!(parse_scan_target("https://user@example.com").is_err());
        assert!(parse_scan_target("ftp://example.com").is_err());
    }

    #[test]
    fn normalizes_and_rejects_paths() {
        assert_eq!(normalize_scan_path("admin"), Some("/admin".into()));
        assert_eq!(normalize_scan_path("/a?b=1"), Some("/a?b=1".into()));
        assert_eq!(normalize_scan_path("../etc"), None);
        assert_eq!(normalize_scan_path("//evil.example"), None);
        assert_eq!(normalize_scan_path("https://evil.example"), None);
        assert_eq!(normalize_scan_path("a b"), None);
        assert_eq!(normalize_scan_path("# comment"), None);
    }

    #[test]
    fn parses_scan_rows() {
        let path = crate::crypto::base64_encode(b"/admin");
        let location = crate::crypto::base64_encode(b"https://example.com/login");
        let server = crate::crypto::base64_encode(b"nginx");
        let output = format!("noise\nAPEX_HIT=302|-1|12|{}|{}|{}\n", path, location, server);
        let (hits, errors) = parse_scan_output(&output);
        assert!(errors.is_empty());
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].status, 302);
        assert_eq!(hits[0].path, "/admin");
        assert_eq!(hits[0].location, "https://example.com/login");
        assert_eq!(hits[0].server, "nginx");
    }

    #[test]
    fn private_addresses_are_recognized() {
        assert!(is_private_ip("127.0.0.1".parse().unwrap()));
        assert!(is_private_ip("10.0.0.5".parse().unwrap()));
        assert!(is_private_ip("192.168.1.10".parse().unwrap()));
        assert!(is_private_ip("::1".parse().unwrap()));
        assert!(!is_private_ip("8.8.8.8".parse().unwrap()));
        assert!(!is_private_ip("1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn status_notes_are_plain() {
        let hit = ScanHit {
            status: 200,
            length: 12,
            ms: 1,
            path: "/".into(),
            location: String::new(),
            server: String::new(),
        };
        assert_eq!(scan_status_note(&hit), "Exposed");
        let hit = ScanHit { status: 404, ..hit };
        assert!(scan_status_note(&hit).is_empty());
    }
}

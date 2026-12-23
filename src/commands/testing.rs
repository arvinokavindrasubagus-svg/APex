

use std::collections::VecDeque;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use crate::commands::{cmd, first_positional, flag_value, has_flag, positional};
use crate::shell::{CommandSpec, Shell};
use crate::state::{self, Access};
use crate::util;

pub fn commands() -> Vec<CommandSpec> {
    vec![
        cmd("scanports", "scanports <host> [--ports <list|range> | --all] [--timeout <ms>]", "Scan TCP ports on an authorized host", "Network Testing", Access::User, c_scanports),
        cmd("bannergrab", "bannergrab <host> <port> [--send <text>] [--timeout <ms>]", "Grab a service banner over TCP", "Network Testing", Access::User, c_bannergrab),
        cmd("headercheck", "headercheck <url>", "Inspect HTTP response headers", "Network Testing", Access::User, c_headercheck),
        cmd("robotsview", "robotsview <url>", "Download and summarize robots.txt", "Network Testing", Access::User, c_robotsview),
        cmd("dirb", "dirb <url> [--wordlist <path>] [--ext <exts>] [--status <codes>]", "Probe web paths from a wordlist", "Network Testing", Access::User, c_dirb),
        cmd("dnsrecon", "dnsrecon <domain>", "Enumerate DNS records for a domain", "Network Testing", Access::User, c_dnsrecon),
        cmd("subdomains", "subdomains <domain> [--wordlist <path>]", "Probe common subdomains via DNS", "Network Testing", Access::User, c_subdomains),
        cmd("whoislookup", "whoislookup <domain>", "Look up WHOIS registration data", "Network Testing", Access::User, c_whoislookup),
        cmd("sslscan", "sslscan <host[:port]>", "Inspect a TLS endpoint and certificate", "Network Testing", Access::User, c_sslscan),
        cmd("urlparse", "urlparse <url>", "Break a URL into its components", "Network Testing", Access::User, c_urlparse),
        
        cmd("testenv", "testenv", "Validate testing environments", "Testing & Validation", Access::User, c_testenv),
        cmd("sandboxcheck", "sandboxcheck", "Verify sandbox isolation", "Testing & Validation", Access::User, c_sandboxcheck),
        cmd("configtest", "configtest", "Validate configurations", "Testing & Validation", Access::User, c_configtest),
        cmd("apitest", "apitest <url> [--method GET|POST|HEAD] [--body <text>] [--expect <status>] [--timeout ms]", "Test authorized API endpoints", "Testing & Validation", Access::User, c_apitest),
        cmd("loadtest", "loadtest <url> [--requests N] [--delay ms] [--timeout ms]", "Run controlled load tests", "Testing & Validation", Access::User, c_loadtest),
        cmd("responsetest", "responsetest <url> [--expect-status N] [--expect-body <text>] [--method GET|POST] [--body <text>] [--timeout ms]", "Test application responses", "Testing & Validation", Access::User, c_responsetest),
        cmd("inputcheck", "inputcheck <text...>", "Validate input handling", "Testing & Validation", Access::User, c_inputcheck),
        cmd("outputcheck", "outputcheck [file] [--max-line N]", "Validate output handling", "Testing & Validation", Access::User, c_outputcheck),
        cmd("depcheck", "depcheck", "Inspect dependencies", "Testing & Validation", Access::User, c_depcheck),
        cmd("compatcheck", "compatcheck", "Check compatibility", "Testing & Validation", Access::User, c_compatcheck),
    ]
}

const COMMON_PORTS: &[u16] = &[
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1433, 1521, 1723, 2049, 2375,
    2376, 3000, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 8000, 8008, 8080, 8443, 8888, 9000, 9090,
    9200, 11211, 27017,
];

fn service_name(port: u16) -> &'static str {
    match port {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "dns",
        80 => "http",
        110 => "pop3",
        111 => "rpcbind",
        135 => "msrpc",
        139 => "netbios-ssn",
        143 => "imap",
        443 => "https",
        445 => "microsoft-ds",
        993 => "imaps",
        995 => "pop3s",
        1433 => "mssql",
        1521 => "oracle",
        1723 => "pptp",
        2049 => "nfs",
        2375 => "docker",
        2376 => "docker-tls",
        3000 => "http-alt",
        3306 => "mysql",
        3389 => "rdp",
        5432 => "postgresql",
        5900 => "vnc",
        5985 => "winrm",
        5986 => "winrm-tls",
        6379 => "redis",
        8000 => "http-alt",
        8008 => "http-alt",
        8080 => "http-proxy",
        8443 => "https-alt",
        8888 => "http-alt",
        9000 => "http-alt",
        9090 => "http-alt",
        9200 => "elasticsearch",
        11211 => "memcached",
        27017 => "mongodb",
        _ => "unknown",
    }
}

fn parse_port_spec(spec: &str) -> Result<Vec<u16>, String> {
    let mut ports: Vec<u16> = Vec::new();
    for part in spec.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((a, b)) = p.split_once('-') {
            let a: u32 = a.trim().parse().map_err(|_| format!("Invalid port range '{}'.", p))?;
            let b: u32 = b.trim().parse().map_err(|_| format!("Invalid port range '{}'.", p))?;
            if a == 0 || b == 0 || a > 65535 || b > 65535 || a > b {
                return Err(format!("Invalid port range '{}'. Use 1-65535.", p));
            }
            for port in a..=b {
                ports.push(port as u16);
            }
        } else {
            let port: u32 = p.parse().map_err(|_| format!("Invalid port '{}'.", p))?;
            if port == 0 || port > 65535 {
                return Err(format!("Invalid port '{}'. Use 1-65535.", p));
            }
            ports.push(port as u16);
        }
    }
    ports.sort_unstable();
    ports.dedup();
    if ports.is_empty() {
        return Err("No valid ports in the list.".into());
    }
    Ok(ports)
}

fn c_scanports(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let host = positional(args, &["--ports", "--timeout"])
        .into_iter()
        .next()
        .ok_or_else(|| "Missing host. Usage: scanports <host> [--ports <list|range> | --all] [--timeout <ms>]".to_string())?;
    let ports: Vec<u16> = if has_flag(args, "--all") {
        (1..=65535).collect()
    } else if let Some(spec) = flag_value(args, "--ports") {
        parse_port_spec(&spec)?
    } else {
        COMMON_PORTS.to_vec()
    };
    let timeout_ms: u64 = flag_value(args, "--timeout")
        .map(|v| v.parse().map_err(|_| "Invalid --timeout value.".to_string()))
        .transpose()?
        .unwrap_or(300)
        .clamp(50, 3000);
    let addrs: Vec<SocketAddr> = (host.as_str(), 1u16)
        .to_socket_addrs()
        .map_err(|e| format!("Failed to resolve '{}': {}", host, e))?
        .collect();
    let Some(addr) = addrs.iter().find(|a| a.is_ipv4()).or(addrs.first()).copied() else {
        return Err(format!("No addresses found for '{}'.", host));
    };
    let ip = addr.ip();
    let timeout = Duration::from_millis(timeout_ms);
    println!(
        "Target: {} ({}) | Ports: {} | Connect timeout: {} ms",
        host,
        ip,
        ports.len(),
        timeout_ms
    );
    println!("Authorized targets only. Scanning...");
    let started = Instant::now();
    let ports = Arc::new(ports);
    let next = Arc::new(AtomicUsize::new(0));
    let threads = 128usize.min(ports.len().max(1));
    let (tx, rx) = mpsc::channel::<(u16, u128)>();
    let mut handles = Vec::new();
    for _ in 0..threads {
        let ports = Arc::clone(&ports);
        let next = Arc::clone(&next);
        let tx = tx.clone();
        handles.push(std::thread::spawn(move || loop {
            let idx = next.fetch_add(1, Ordering::Relaxed);
            if idx >= ports.len() {
                break;
            }
            let port = ports[idx];
            let t0 = Instant::now();
            if TcpStream::connect_timeout(&SocketAddr::new(ip, port), timeout).is_ok() {
                let _ = tx.send((port, t0.elapsed().as_millis()));
            }
        }));
    }
    drop(tx);
    let mut open: Vec<(u16, u128)> = rx.iter().collect();
    for h in handles {
        let _ = h.join();
    }
    open.sort_by_key(|x| x.0);
    let elapsed = started.elapsed();
    println!();
    if open.is_empty() {
        println!("Open TCP ports: 0 ({} ports scanned in {:.2}s).", ports.len(), elapsed.as_secs_f64());
    } else {
        println!("Open TCP ports: {} ({} ports scanned in {:.2}s).", open.len(), ports.len(), elapsed.as_secs_f64());
        for (port, ms) in open {
            println!("  {:<6} open  {:<16} {} ms", port, service_name(port), ms);
        }
    }
    Ok(())
}

fn c_bannergrab(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let pos = positional(args, &["--send", "--timeout"]);
    let host = pos.first().ok_or_else(|| "Missing host. Usage: bannergrab <host> <port> [--send <text>] [--timeout <ms>]".to_string())?;
    let port: u16 = pos
        .get(1)
        .ok_or_else(|| "Missing port.".to_string())?
        .parse()
        .map_err(|_| "Invalid port.".to_string())?;
    if port == 0 {
        return Err("Invalid port.".into());
    }
    let timeout_ms: u64 = flag_value(args, "--timeout")
        .map(|v| v.parse().map_err(|_| "Invalid --timeout value.".to_string()))
        .transpose()?
        .unwrap_or(3000)
        .clamp(200, 15000);
    let addr: SocketAddr = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| format!("Failed to resolve '{}': {}", host, e))?
        .find(|a| a.is_ipv4())
        .ok_or_else(|| format!("No IPv4 address found for '{}'.", host))?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(timeout_ms))
        .map_err(|e| format!("Connect to {}:{} failed: {}", host, port, e))?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(timeout_ms.min(2500))));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(timeout_ms)));
    let send = flag_value(args, "--send").unwrap_or_else(|| {
        if matches!(port, 80 | 8000 | 8008 | 8080 | 8888) {
            format!("HEAD / HTTP/1.0\r\nHost: {}\r\nUser-Agent: APex/{}\r\n\r\n", host, util::version())
        } else {
            String::new()
        }
    });
    if !send.is_empty() {
        let _ = stream.write_all(send.as_bytes());
        let _ = stream.flush();
    }
    let mut data = Vec::new();
    let mut buf = [0u8; 1024];
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(1500));
    loop {
        if data.len() >= 8192 || Instant::now() >= deadline {
            break;
        }
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => data.extend_from_slice(&buf[..n]),
            Err(_) => break,
        }
    }
    println!("Banner from {} ({}:{}):", addr.ip(), host, port);
    if data.is_empty() {
        println!("  (no banner received)");
    } else {
        let printable: String = data
            .iter()
            .map(|&b| match b {
                b'\n' | b'\r' | b'\t' => b as char,
                0x20..=0x7e => b as char,
                _ => '.',
            })
            .collect();
        print!("{}", printable.trim_end());
        println!();
        println!("({} bytes received)", data.len());
    }
    Ok(())
}

fn ensure_scheme(url: &str) -> String {
    let t = url.trim();
    if t.contains("://") {
        t.to_string()
    } else {
        format!("http://{}", t)
    }
}

fn c_headercheck(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let url = positional(args, &[]).into_iter().next().ok_or_else(|| "Missing URL. Usage: headercheck <url>".to_string())?;
    let url = ensure_scheme(&url);
    let script = format!(
        r##"
$url = {}
try {{
  $req = [System.Net.HttpWebRequest]::Create($url)
  $req.Method = 'GET'
  $req.AllowAutoRedirect = $false
  $req.Timeout = 12000
  $req.ReadWriteTimeout = 12000
  $req.UserAgent = 'APex/{}'
  try {{ $resp = $req.GetResponse() }} catch [System.Net.WebException] {{ if ($_.Exception.Response) {{ $resp = $_.Exception.Response }} else {{ throw }} }}
  "URL: " + $url
  "Status: " + [int]$resp.StatusCode + " " + $resp.StatusDescription
  if ($resp.Headers['Location']) {{ "Redirect: " + $resp.Headers['Location'] }}
  "Headers:"
  foreach ($k in $resp.Headers.AllKeys) {{ "  {{0}}: {{1}}" -f $k, ($resp.Headers[$k] -join ', ') }}
  $sec = @('Strict-Transport-Security','Content-Security-Policy','X-Content-Type-Options','X-Frame-Options','Referrer-Policy','Permissions-Policy')
  $missing = @()
  foreach ($h in $sec) {{ if (-not $resp.Headers[$h]) {{ $missing += $h }} }}
  "Security headers present: " + ($sec.Count - $missing.Count) + "/" + $sec.Count
  "Missing security headers: " + $(if ($missing.Count) {{ $missing -join ', ' }} else {{ 'none' }})
  $resp.Close()
}} catch {{
  "Request failed: " + $_.Exception.Message
}}
"##,
        util::ps_quote(&url),
        util::version()
    );
    util::ps_print(&script)
}

fn c_robotsview(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let raw = positional(args, &[]).into_iter().next().ok_or_else(|| "Missing URL. Usage: robotsview <url>".to_string())?;
    let url = ensure_scheme(&raw);
    let robots_url = {
        let after_scheme = url.split_once("://").map(|(_, r)| r).unwrap_or(&url);
        match after_scheme.find('/') {
            None => format!("{}/robots.txt", url.trim_end_matches('/')),
            Some(pos) => {
                let path = &after_scheme[pos..];
                if path == "/" || path.is_empty() {
                    format!("{}/robots.txt", url.trim_end_matches('/'))
                } else if path.to_ascii_lowercase().ends_with("robots.txt") {
                    url.clone()
                } else {
                    format!("{}/robots.txt", url.trim_end_matches('/'))
                }
            }
        }
    };
    let script = format!(
        r##"
$ProgressPreference = 'SilentlyContinue'
$url = {}
try {{
  $r = Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 12 -ErrorAction Stop
  $text = [string]$r.Content
  "URL: " + $url
  "Status: " + [int]$r.StatusCode
  $lines = $text -split "`r?`n"
  $disallow = @($lines | Where-Object {{ $_ -match '^\s*Disallow:' -and ($_ -replace '^\s*Disallow:\s*','').Trim() -ne '' }})
  $allow = @($lines | Where-Object {{ $_ -match '^\s*Allow:' -and ($_ -replace '^\s*Allow:\s*','').Trim() -ne '' }})
  $sitemaps = @($lines | Where-Object {{ $_ -match '^\s*Sitemap:' }})
  "Rules: " + $disallow.Count + " Disallow, " + $allow.Count + " Allow, " + $sitemaps.Count + " Sitemap"
  "User-agent groups: " + @($lines | Where-Object {{ $_ -match '^\s*User-agent:' }}).Count
  ""
  "--- robots.txt ---"
  if ($text.Length -gt 8000) {{ $text.Substring(0, 8000) + "`n... (truncated)" }} else {{ $text }}
}} catch {{
  "Failed to fetch robots.txt from ${{url}}: " + $_.Exception.Message
}}
"##,
        util::ps_quote(&robots_url)
    );
    util::ps_print(&script)
}

fn c_dirb(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let url = positional(args, &["--wordlist", "--ext", "--status"])
        .into_iter()
        .next()
        .ok_or_else(|| "Missing URL. Usage: dirb <url> [--wordlist <path>] [--ext <exts>] [--status <codes>]".to_string())?;
    let url = ensure_scheme(&url).trim_end_matches('/').to_string();
    let wordlist = match flag_value(args, "--wordlist") {
        Some(p) => {
            let path = util::resolve_path(std::env::current_dir().unwrap_or_default().as_path(), &p);
            if !path.is_file() {
                return Err(format!("Wordlist not found: {}", path.display()));
            }
            path
        }
        None => crate::tools::ensure_bundled_public()?.join("directories.txt"),
    };
    let exts: Vec<String> = flag_value(args, "--ext")
        .map(|s| {
            s.split(',')
                .map(|e| e.trim().trim_start_matches('.').to_string())
                .filter(|e| !e.is_empty())
                .map(|e| format!(".{}", e))
                .collect()
        })
        .unwrap_or_default();
    let statuses: Vec<String> = flag_value(args, "--status")
        .map(|s| s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect())
        .unwrap_or_else(|| vec!["200".into(), "204".into(), "301".into(), "302".into(), "307".into(), "401".into(), "403".into(), "405".into()]);
    let status_ps = statuses
        .iter()
        .map(|s| s.parse::<u16>().map(|n| n.to_string()).unwrap_or_else(|_| "0".into()))
        .collect::<Vec<_>>()
        .join(",");
    let exts_ps = if exts.is_empty() {
        "''".to_string()
    } else {
        exts.iter().map(|e| util::ps_quote(e)).collect::<Vec<_>>().join(",")
    };
    println!("Target: {} | Wordlist: {}", url, wordlist.display());
    println!("Authorized targets only.");
    let script = format!(
        r##"
$ProgressPreference = 'SilentlyContinue'
$base = {}
$wl = {}
$codes = @({})
$exts = @({})
$words = @(Get-Content -LiteralPath $wl -ErrorAction Stop | ForEach-Object {{ $_.Trim() }} | Where-Object {{ $_ -and -not $_.StartsWith('#') }} | Select-Object -First 3000)
"Words: $($words.Count) | Extensions: " + $(if ($exts[0]) {{ $exts -join ', ' }} else {{ '(none)' }}) + " | Status filter: " + ($codes -join ', ')
$reqs = 0; $found = 0
foreach ($w in $words) {{
  $w = $w.TrimStart('/')
  foreach ($e in $exts) {{
    $path = '/' + $w + $e
    $u = $base + $path
    $reqs++
    try {{
      $req = [System.Net.HttpWebRequest]::Create($u)
      $req.Method = 'GET'
      $req.Timeout = 4000
      $req.ReadWriteTimeout = 4000
      $req.AllowAutoRedirect = $false
      $req.UserAgent = 'APex/0.0.1'
      try {{ $resp = $req.GetResponse() }} catch [System.Net.WebException] {{ if ($_.Exception.Response) {{ $resp = $_.Exception.Response }} else {{ continue }} }}
      $code = [int]$resp.StatusCode
      $len = $resp.ContentLength
      if ($codes -contains $code) {{
        $found++
        "{{0}} {{1,10}} {{2}}" -f $code, $len, $path
      }}
      $resp.Close()
    }} catch {{}}
  }}
}}
"Requests: $reqs | Found: $found"
"##,
        util::ps_quote(&url),
        util::ps_quote(&wordlist.to_string_lossy()),
        status_ps,
        exts_ps
    );
    util::ps_print(&script)?;
    println!("Note: 'last-listed' default page size differences can cause false positives; verify interesting findings.");
    Ok(())
}

fn c_dnsrecon(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let domain = positional(args, &[]).into_iter().next().ok_or_else(|| "Missing domain. Usage: dnsrecon <domain>".to_string())?;
    let script = format!(
        r##"
$d = {}
"DNS records for: $d"
foreach ($t in 'A','AAAA','MX','NS','TXT','SOA','CNAME') {{
  "--- $t ---"
  try {{
    $r = @(Resolve-DnsName -Name $d -Type $t -ErrorAction Stop -DnsOnly)
    if ($r.Count -eq 0) {{ "  (none)" }}
    else {{
      $r | ForEach-Object {{
        $rec = $_
        $val = switch ($t) {{
          'A' {{ $rec.IPAddress }}
          'AAAA' {{ $rec.IPAddress }}
          'MX' {{ $rec.NameExchange + " (pref " + $rec.Preference + ")" }}
          'NS' {{ $rec.NameHost }}
          'TXT' {{ ($rec.Strings -join ' ') }}
          'SOA' {{ $rec.PrimaryServer + " | serial " + $rec.SerialNumber }}
          'CNAME' {{ $rec.NameHost }}
        }}
        if ($val) {{ "  " + $val + "  [ttl " + $rec.TTL + "]" }}
      }}
    }}
  }} catch {{
    "  (none or query failed: " + $_.Exception.Message + ")"
  }}
}}
"##,
        util::ps_quote(&domain)
    );
    util::ps_print(&script)
}

fn c_subdomains(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let domain = positional(args, &["--wordlist"])
        .into_iter()
        .next()
        .ok_or_else(|| "Missing domain. Usage: subdomains <domain> [--wordlist <path>]".to_string())?;
    let wordlist = match flag_value(args, "--wordlist") {
        Some(p) => {
            let path = util::resolve_path(std::env::current_dir().unwrap_or_default().as_path(), &p);
            if !path.is_file() {
                return Err(format!("Wordlist not found: {}", path.display()));
            }
            path
        }
        None => crate::tools::ensure_bundled_public()?.join("subdomains.txt"),
    };
    let script = format!(
        r##"
$domain = {}
$wl = {}
$words = @(Get-Content -LiteralPath $wl -ErrorAction Stop | ForEach-Object {{ $_.Trim() }} | Where-Object {{ $_ -and -not $_.StartsWith('#') }} | Select-Object -First 1000)
"Domain: $domain | Candidate subdomains: $($words.Count)"
$found = 0
foreach ($w in $words) {{
  $fqdn = "$w.$domain"
  try {{
    $ips = @([System.Net.Dns]::GetHostAddresses($fqdn) | Where-Object {{ $_.AddressFamily -eq 'InterNetwork' }} | ForEach-Object {{ $_.IPAddressToString }} | Select-Object -Unique)
    if ($ips.Count -gt 0) {{
      $found++
      "  {{0,-34}} {{1}}" -f $fqdn, ($ips -join ', ')
    }}
  }} catch {{}}
}}
"Found: $found of $($words.Count) candidates."
"##,
        util::ps_quote(&domain),
        util::ps_quote(&wordlist.to_string_lossy())
    );
    util::ps_print(&script)
}

fn c_whoislookup(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let domain = positional(args, &[]).into_iter().next().ok_or_else(|| "Missing domain. Usage: whoislookup <domain>".to_string())?;
    if !domain.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') {
        return Err("Invalid domain name.".into());
    }
    let script = format!(
        r##"
function Query-Whois($server, $q) {{
  $c = New-Object Net.Sockets.TcpClient
  try {{
    $iar = $c.BeginConnect($server, 43, $null, $null)
    if (-not $iar.AsyncWaitHandle.WaitOne(8000)) {{ throw "connect timeout to $server" }}
    $c.EndConnect($iar)
    $s = $c.GetStream()
    $s.ReadTimeout = 8000
    $s.WriteTimeout = 8000
    $w = New-Object IO.StreamWriter($s)
    $w.WriteLine($q)
    $w.Flush()
    $r = New-Object IO.StreamReader($s)
    return $r.ReadToEnd()
  }} finally {{ $c.Close() }}
}}
$domain = {}
function Get-Referral($text) {{
  foreach ($pat in '(?im)^\s*whois:\s*(\S+)', '(?im)^\s*refer:\s*(\S+)', '(?im)^\s*whois server:\s*(\S+)') {{
    $m = [regex]::Match($text, $pat)
    if ($m.Success) {{ return $m.Groups[1].Value.Trim() }}
  }}
  return $null
}}
$srv = $null
$iana = ''
try {{
  $iana = Query-Whois 'whois.iana.org' $domain
  $srv = Get-Referral $iana
}} catch {{}}
if (-not $srv) {{
  $tld = ($domain -split '\.')[-1].ToLower()
  $map = @{{ 'com'='whois.verisign-grs.com'; 'net'='whois.verisign-grs.com'; 'org'='whois.pir.org'; 'io'='whois.nic.io'; 'info'='whois.afilias.net'; 'co'='whois.nic.co'; 'dev'='whois.nic.google'; 'app'='whois.nic.google' }}
  $srv = $map[$tld]
}}
if ($srv) {{
  "WHOIS server: $srv"
  try {{
    $out = Query-Whois $srv $domain
    if ($out.Length -gt 14000) {{ $out = $out.Substring(0, 14000) + "`n... (truncated)" }}
    $out
  }} catch {{
    "Query to $srv failed: " + $_.Exception.Message
    "IANA response:"
    $iana
  }}
}} else {{
  "No referral server known for that TLD; showing IANA response."
  $iana
}}
"##,
        util::ps_quote(&domain)
    );
    util::ps_print(&script)
}

fn c_sslscan(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let target = positional(args, &[]).into_iter().next().ok_or_else(|| "Missing target. Usage: sslscan <host[:port]>".to_string())?;
    let (host, port) = match target.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() && !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
            let port: u16 = p.parse().map_err(|_| "Invalid port.".to_string())?;
            if port == 0 {
                return Err("Port must be between 1 and 65535.".into());
            }
            (h.to_string(), port)
        }
        _ => (target.clone(), 443u16),
    };
    let script = format!(
        r##"
$hostName = {}
$port = {}
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$callback = [Net.Security.RemoteCertificateValidationCallback]{{ param($s, $c, $ch, $e) return $true }}
$client = New-Object Net.Sockets.TcpClient
try {{
  $iar = $client.BeginConnect($hostName, $port, $null, $null)
  if (-not $iar.AsyncWaitHandle.WaitOne(8000)) {{ throw "connect timeout" }}
  $client.EndConnect($iar)
  $ssl = New-Object Net.Security.SslStream($client.GetStream(), $false, $callback)
  $ssl.AuthenticateAsClient($hostName)
  $cert = New-Object Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
  "Target: ${{hostName}}:$port"
  "Protocol: " + $ssl.SslProtocol
  "Cipher: " + $ssl.CipherAlgorithm + " (" + $ssl.CipherStrength + " bits) | Hash: " + $ssl.HashAlgorithm
  "Subject: " + $cert.Subject
  "Issuer: " + $cert.Issuer
  "Serial: " + $cert.SerialNumber
  "Valid from: " + $cert.NotBefore.ToString('yyyy-MM-dd HH:mm:ss') + " UTC"
  "Valid to:   " + $cert.NotAfter.ToString('yyyy-MM-dd HH:mm:ss') + " UTC"
  $days = [math]::Round(($cert.NotAfter - (Get-Date)).TotalDays, 1)
  "Days remaining: $days" + $(if ($days -lt 0) {{ ' (EXPIRED)' }} elseif ($days -lt 30) {{ ' (EXPIRING SOON)' }} else {{ '' }})
  "Signature algorithm: " + $cert.SignatureAlgorithm.FriendlyName
  "Thumbprint (SHA1): " + $cert.Thumbprint
  $san = $cert.Extensions | Where-Object {{ $_.Oid.FriendlyName -match 'Subject Alternative Name' }}
  if ($san) {{ "Subject Alternative Names: " + ($san.Format($false) -replace 'DNS Name=','') }}
  $ssl.Close()
}} catch {{
  "TLS scan failed: " + $_.Exception.Message
}} finally {{
  $client.Close()
}}
"##,
        util::ps_quote(&host),
        port
    );
    util::ps_print(&script)
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = ((bytes[i + 1] as char).to_digit(16), (bytes[i + 2] as char).to_digit(16)) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn c_urlparse(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let raw = positional(args, &[]).into_iter().next().ok_or_else(|| "Missing URL. Usage: urlparse <url>".to_string())?;
    let (scheme, rest) = match raw.split_once("://") {
        Some((s, r)) => (s.to_string(), r),
        None => ("(none)".to_string(), raw.as_str()),
    };
    let (before_frag, fragment) = match rest.split_once('#') {
        Some((a, b)) => (a, Some(b)),
        None => (rest, None),
    };
    let (before_query, query) = match before_frag.split_once('?') {
        Some((a, b)) => (a, Some(b)),
        None => (before_frag, None),
    };
    let (authority, path) = match before_query.find('/') {
        Some(i) => (&before_query[..i], &before_query[i..]),
        None => (before_query, ""),
    };
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };
    let (host, port) = if hostport.starts_with('[') {
        match hostport.find(']') {
            Some(i) => {
                let h = &hostport[..=i];
                let p = hostport[i + 1..].strip_prefix(':');
                (h.to_string(), p.map(|s| s.to_string()))
            }
            None => (hostport.to_string(), None),
        }
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => (h.to_string(), Some(p.to_string())),
            _ => (hostport.to_string(), None),
        }
    };
    let default_port = match scheme.to_ascii_lowercase().as_str() {
        "http" | "ws" => Some("80"),
        "https" | "wss" => Some("443"),
        "ftp" => Some("21"),
        "ssh" => Some("22"),
        _ => None,
    };
    println!("Input:          {}", raw);
    println!("Scheme:         {}", scheme);
    if let Some(u) = userinfo {
        println!("Userinfo:       {}", u);
    }
    println!("Host:           {}", if host.is_empty() { "(none)" } else { &host });
    println!(
        "Port:           {}",
        match &port {
            Some(p) => format!("{} (explicit)", p),
            None => default_port.map(|p| format!("{} (default for {})", p, scheme)).unwrap_or_else(|| "(none)".into()),
        }
    );
    println!("Path:           {}", if path.is_empty() { "/ (default)" } else { path });
    if let Some(q) = query {
        println!("Query:          {}", q);
        for pair in q.split('&').filter(|p| !p.is_empty()) {
            match pair.split_once('=') {
                Some((k, v)) => println!("  {:<16} = {}", percent_decode(k), percent_decode(v)),
                None => println!("  {} = (no value)", percent_decode(pair)),
            }
        }
    }
    if let Some(f) = fragment {
        println!("Fragment:       {}", f);
    }
    if host.is_empty() {
        return Err("URL has no host component.".into());
    }
    Ok(())
}





fn c_testenv(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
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
    println!("Testing environment validation");
    println!("------------------------------");
    let base = util::data_dir();
    let probe = base.join("tmp").join(format!("testenv-{}.tmp", std::process::id()));
    let write_ok = fs::create_dir_all(base.join("tmp")).is_ok() && fs::write(&probe, b"testenv").is_ok();
    let _ = fs::remove_file(&probe);
    if write_ok {
        pass_check!("data directory", format!("writable ({})", base.display()));
    } else {
        fail_check!("data directory", format!("not writable ({})", base.display()));
    }
    if base.join("workspaces").is_dir() {
        pass_check!("workspaces", "directory present");
    } else {
        fail_check!("workspaces", "directory missing (run APex doctor)");
    }
    if base.join("tmp").is_dir() {
        pass_check!("scratch directory", "tmp present");
    } else {
        warn_check!("scratch directory", "tmp missing");
    }
    let sandbox_root = base.join("sandboxes");
    if sandbox_root.is_dir() {
        let count = fs::read_dir(&sandbox_root)
            .map(|rd| rd.flatten().filter(|e| e.path().is_dir()).count())
            .unwrap_or(0);
        pass_check!("sandbox root", format!("present ({} sandbox(es))", count));
    } else {
        warn_check!("sandbox root", "not created yet (APex sandbox create <name>)");
    }
    match crate::tools::ensure_bundled_public() {
        Ok(p) => pass_check!("seclists bundle", format!("available ({})", p.display())),
        Err(e) => fail_check!("seclists bundle", e),
    }
    let ps_ok = util::powershell("'ok'").map(|o| o.trim() == "ok").unwrap_or(false);
    if ps_ok {
        pass_check!("powershell", "available");
    } else {
        fail_check!("powershell", "unavailable (system commands depend on it)");
    }
    if util::which("git").is_some() {
        pass_check!("git", "available");
    } else {
        warn_check!("git", "not found on PATH (optional)");
    }
    let bf_ok = crate::commands::lookup("Brute-Force")
        .map(|c| c.matches("hydra") && c.category == "APex Extensions")
        .unwrap_or(false);
    if bf_ok {
        pass_check!("Brute-Force engine", "built-in (APex Brute-Force / hydra)");
    } else {
        fail_check!("Brute-Force engine", "command not registered");
    }
    let sd_ok = crate::commands::lookup("Subdomain")
        .map(|c| c.matches("gobuster") && c.matches("gotbuster"))
        .unwrap_or(false);
    if sd_ok {
        pass_check!("Subdomain engine", "built-in (APex Subdomain / gobuster)");
    } else {
        fail_check!("Subdomain engine", "command not registered");
    }
    let reg = crate::commands::registry();
    if reg.len() >= 100 {
        pass_check!("command registry", format!("{} commands", reg.len()));
    } else {
        fail_check!("command registry", format!("only {} commands registered", reg.len()));
    }
    println!();
    println!(
        "Test environment: {} passed, {} warning(s), {} failed.",
        passed, warned, failed
    );
    if failed > 0 {
        Err(format!("Testing environment validation failed: {} check(s) failed.", failed))
    } else if warned > 0 {
        println!("Result: ready (warnings are optional integrations).");
        Ok(())
    } else {
        println!("Result: ready.");
        Ok(())
    }
}

fn path_within(child: &Path, base: &Path) -> bool {
    let c = util::strip_verbatim(&fs::canonicalize(child).unwrap_or_else(|_| child.to_path_buf()));
    let b = util::strip_verbatim(&fs::canonicalize(base).unwrap_or_else(|_| base.to_path_buf()));
    let cc: Vec<String> = c
        .components()
        .map(|x| x.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect();
    let bb: Vec<String> = b
        .components()
        .map(|x| x.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect();
    cc.len() >= bb.len() && cc.iter().zip(bb.iter()).all(|(x, y)| x == y)
}

fn c_sandboxcheck(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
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
    println!("Sandbox isolation check");
    println!("-----------------------");
    let base = util::data_dir();
    let root = base.join("sandboxes");
    println!("Data directory: {}", base.display());
    if base.is_dir() {
        pass_check!("data directory", "present");
    } else {
        fail_check!("data directory", "missing");
    }
    if !root.exists() {
        pass_check!("sandbox root", "not created (no sandboxes configured)");
        println!();
        println!("Sandbox isolation: {} passed, {} failed.", passed, failed);
        return if failed > 0 { Err("Sandbox isolation check failed.".into()) } else { Ok(()) };
    }
    let entries: Vec<PathBuf> = fs::read_dir(&root)
        .map(|rd| rd.flatten().map(|e| e.path()).collect())
        .unwrap_or_default();
    let dirs: Vec<&PathBuf> = entries.iter().filter(|p| p.is_dir()).collect();
    println!("Sandbox root: {} ({} sandbox(es))", root.display(), dirs.len());
    if path_within(&root, &base) {
        pass_check!("sandbox root location", "inside the APex data directory");
    } else {
        fail_check!("sandbox root location", "outside the APex data directory");
    }
    let mut symlinks = 0usize;
    for p in &entries {
        if let Ok(meta) = fs::symlink_metadata(p) {
            if meta.file_type().is_symlink() {
                symlinks += 1;
                println!("  [FAIL] symlink inside sandbox root: {}", p.display());
            }
        }
    }
    if symlinks == 0 {
        pass_check!("symlink check", "no symlinks in sandbox root");
    } else {
        failed += 1;
    }
    for d in &dirs {
        let name = d.file_name().and_then(|s| s.to_str()).unwrap_or("?");
        if path_within(d, &root) && path_within(d, &base) {
            pass_check!(format!("sandbox {}", name), "isolated inside sandboxes directory");
        } else {
            fail_check!(format!("sandbox {}", name), "resolves outside the sandbox root");
        }
        let meta = d.join("APex.json");
        if meta.exists() {
            let valid = fs::read_to_string(&meta)
                .ok()
                .and_then(|t| crate::json::Json::parse(&t).ok())
                .is_some();
            if valid {
                pass_check!(format!("metadata {}", name), "APex.json valid");
            } else {
                fail_check!(format!("metadata {}", name), "APex.json is invalid");
            }
        }
    }
    println!();
    println!("Sandbox isolation: {} passed, {} failed.", passed, failed);
    if failed > 0 {
        Err(format!("Sandbox isolation check failed: {} problem(s).", failed))
    } else {
        Ok(())
    }
}

fn c_configtest(shell: &mut Shell, _a: &[String]) -> Result<(), String> {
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
    println!("Configuration validation");
    println!("------------------------");
    let path = state::config_path();
    let loaded = if path.exists() {
        match state::Config::load_result() {
            Ok(cfg) => {
                pass_check!("config.json syntax", format!("valid ({})", path.display()));
                Some(cfg)
            }
            Err(e) => {
                fail_check!("config.json syntax", e);
                None
            }
        }
    } else {
        pass_check!("config.json presence", "not present; defaults in use");
        Some(shell.config.clone())
    };
    if let Some(cfg) = loaded {
        if cfg.default_port != 0 {
            pass_check!("default_port", format!("{} (valid range 1-65535)", cfg.default_port));
        } else {
            fail_check!("default_port", "0 is outside the valid range");
        }
        if cfg.seclists_dir.is_empty() {
            pass_check!("seclists_dir", "auto (bundled default)");
        } else if Path::new(&cfg.seclists_dir).is_dir() {
            pass_check!("seclists_dir", cfg.seclists_dir.clone());
        } else {
            warn_check!("seclists_dir", format!("configured path does not exist: {}", cfg.seclists_dir));
        }
        if cfg.aliases.is_empty() {
            pass_check!("aliases", "none configured");
        } else {
            let blocked = ["sudo", "su", "runas", "elevate", "doas"];
            let mut bad = 0usize;
            let mut shadow = 0usize;
            let mut good = 0usize;
            for (k, v) in &cfg.aliases {
                if k.trim().is_empty() || v.trim().is_empty() || v.chars().count() > 200 {
                    bad += 1;
                    println!("  [FAIL] alias '{}': empty name/target or target exceeds 200 characters", k);
                } else if blocked.iter().any(|b| k.eq_ignore_ascii_case(b)) {
                    bad += 1;
                    println!("  [FAIL] alias '{}': uses a blocked privilege-command name", k);
                } else if crate::commands::lookup(k).is_some() {
                    shadow += 1;
                    println!("  [WARN] alias '{}': shadowed by a built-in command and ignored", k);
                } else {
                    good += 1;
                }
            }
            if bad > 0 {
                failed += 1;
            } else if shadow > 0 {
                warn_check!("aliases", format!("{} valid, {} shadowed by built-in commands", good, shadow));
            } else {
                pass_check!("aliases", format!("{} valid", good));
            }
        }
    }
    let ports_path = util::data_dir().join("ports.json");
    if ports_path.exists() {
        match fs::read_to_string(&ports_path).ok().and_then(|t| crate::json::Json::parse(&t).ok()) {
            Some(_) => pass_check!("ports.json syntax", "valid"),
            None => fail_check!("ports.json syntax", "invalid JSON"),
        }
    } else {
        pass_check!("ports.json", "not present; defaults in use");
    }
    println!();
    println!("Configuration validation: {} passed, {} warning(s), {} failed.", passed, warned, failed);
    if failed > 0 {
        Err(format!("Configuration validation failed: {} problem(s).", failed))
    } else {
        Ok(())
    }
}

struct HttpProbe {
    status: i64,
    error: String,
    time_ms: f64,
    ctype: String,
    body: String,
    body_len: usize,
}

fn status_text(code: i64) -> &'static str {
    match code {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    }
}

fn http_probe(url: &str, method: &str, body: Option<&str>, timeout_ms: u64) -> Result<HttpProbe, String> {
    let body_init = match body {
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
$ctype = ''
$sw = [System.Diagnostics.Stopwatch]::StartNew()
try {{
  $req = [System.Net.HttpWebRequest]::Create($url)
  $req.Method = $method
  $req.Timeout = $timeout
  $req.ReadWriteTimeout = $timeout
  $req.AllowAutoRedirect = $false
  $req.UserAgent = 'APex/{ver}'
  if ($null -ne $body -or $method -in @('POST','PUT','PATCH')) {{
    $data = if ($null -ne $body) {{ [string]$body }} else {{ '' }}
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($data)
    if (-not $req.ContentType) {{ $req.ContentType = 'text/plain; charset=utf-8' }}
    $req.ContentLength = $bytes.Length
    $rs = $req.GetRequestStream()
    $rs.Write($bytes, 0, $bytes.Length)
    $rs.Close()
  }}
  try {{ $resp = $req.GetResponse() }} catch [System.Net.WebException] {{ if ($_.Exception.Response) {{ $resp = $_.Exception.Response }} else {{ throw }} }}
  $status = [int]$resp.StatusCode
  $ctype = [string]$resp.ContentType
  if ($method -ne 'HEAD') {{
    $stream = $resp.GetResponseStream()
    if ($stream) {{
      $reader = New-Object System.IO.StreamReader($stream, [System.Text.Encoding]::UTF8)
      $bodyOut = $reader.ReadToEnd()
      $reader.Close()
    }}
  }}
  $resp.Close()
}} catch {{
  $err = $_.Exception.Message
}}
$sw.Stop()
if ($bodyOut.Length -gt 262144) {{ $bodyOut = $bodyOut.Substring(0, 262144) }}
$b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($bodyOut))
"APEX_TIME_MS=" + $sw.Elapsed.TotalMilliseconds.ToString('0.00', [System.Globalization.CultureInfo]::InvariantCulture)
"APEX_STATUS=" + $status
"APEX_CTYPE=" + ($ctype -replace "`r|`n", ' ')
"APEX_ERROR=" + ($err -replace "`r|`n", ' ')
"APEX_BODY_LEN=" + $bodyOut.Length
"APEX_BODY_B64=" + $b64
"##,
        url = util::ps_quote(url),
        method = util::ps_quote(method),
        body_init = body_init,
        timeout = timeout_ms,
        ver = util::version()
    );
    let out = util::powershell(&script)?;
    let mut probe = HttpProbe {
        status: -1,
        error: String::new(),
        time_ms: 0.0,
        ctype: String::new(),
        body: String::new(),
        body_len: 0,
    };
    let mut b64 = String::new();
    for line in out.lines() {
        if let Some(v) = line.strip_prefix("APEX_TIME_MS=") {
            probe.time_ms = v.trim().parse().unwrap_or(0.0);
        } else if let Some(v) = line.strip_prefix("APEX_STATUS=") {
            probe.status = v.trim().parse().unwrap_or(-1);
        } else if let Some(v) = line.strip_prefix("APEX_CTYPE=") {
            probe.ctype = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("APEX_ERROR=") {
            probe.error = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("APEX_BODY_LEN=") {
            probe.body_len = v.trim().parse().unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("APEX_BODY_B64=") {
            b64 = v.trim().to_string();
        }
    }
    if !b64.is_empty() {
        if let Ok(bytes) = crate::commands::dev::base64_decode(&b64) {
            probe.body = String::from_utf8_lossy(&bytes).into_owned();
        }
    }
    Ok(probe)
}

fn c_apitest(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let raw = first_positional(args, &["--method", "--body", "--expect", "--timeout"]).ok_or_else(|| {
        "Missing URL. Usage: apitest <url> [--method GET|POST|HEAD] [--body <text>] [--expect <status>] [--timeout ms]".to_string()
    })?;
    let url = ensure_scheme(&raw);
    let method = flag_value(args, "--method").unwrap_or_else(|| "GET".into()).to_ascii_uppercase();
    if !["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].contains(&method.as_str()) {
        return Err(format!("Unsupported HTTP method '{}'.", method));
    }
    let body = flag_value(args, "--body");
    let expect: Option<i64> = flag_value(args, "--expect")
        .map(|v| v.parse().map_err(|_| "Invalid --expect status code.".to_string()))
        .transpose()?;
    let timeout_ms: u64 = flag_value(args, "--timeout")
        .map(|v| v.parse().map_err(|_| "Invalid --timeout value.".to_string()))
        .transpose()?
        .unwrap_or(10000)
        .clamp(500, 60000);
    println!("API test: {} {}", method, url);
    let probe = http_probe(&url, &method, body.as_deref(), timeout_ms)?;
    if !probe.error.is_empty() || probe.status < 0 {
        println!(
            "Request failed: {}",
            if probe.error.is_empty() { "no response".to_string() } else { probe.error.clone() }
        );
        return Err("API test failed: the request did not complete.".into());
    }
    println!(
        "Status: {} {} | Time: {:.1} ms",
        probe.status,
        status_text(probe.status),
        probe.time_ms
    );
    if !probe.ctype.is_empty() {
        println!("Content-Type: {}", probe.ctype);
    }
    println!("Response body: {} byte(s){}", probe.body_len, if probe.body_len >= 262144 { " (truncated)" } else { "" });
    if !probe.body.trim().is_empty() && method != "HEAD" {
        let flat: String = probe.body.chars().take(240).map(|c| if c == '\n' || c == '\r' { ' ' } else { c }).collect();
        println!("Body preview: {}", flat.trim());
    }
    let ok = match expect {
        Some(code) => probe.status == code,
        None => (200..400).contains(&probe.status),
    };
    if let Some(code) = expect {
        println!("Expectation: HTTP {} -> {}", code, if ok { "PASS" } else { "FAIL" });
    } else {
        println!("Expectation: HTTP 2xx/3xx -> {}", if ok { "PASS" } else { "FAIL" });
    }
    println!("Result: {}", if ok { "PASS" } else { "FAIL" });
    if ok {
        Ok(())
    } else {
        Err(format!("API test failed: received HTTP status {}.", probe.status))
    }
}

fn c_loadtest(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let raw = first_positional(args, &["--requests", "--delay", "--timeout"]).ok_or_else(|| {
        "Missing URL. Usage: loadtest <url> [--requests N] [--delay ms] [--timeout ms]".to_string()
    })?;
    let url = ensure_scheme(&raw);
    let requests: usize = flag_value(args, "--requests")
        .map(|v| v.parse().map_err(|_| "Invalid --requests value.".to_string()))
        .transpose()?
        .unwrap_or(5)
        .clamp(1, 500);
    let delay: u64 = flag_value(args, "--delay")
        .map(|v| v.parse().map_err(|_| "Invalid --delay value.".to_string()))
        .transpose()?
        .unwrap_or(0)
        .clamp(0, 10000);
    let timeout_ms: u64 = flag_value(args, "--timeout")
        .map(|v| v.parse().map_err(|_| "Invalid --timeout value.".to_string()))
        .transpose()?
        .unwrap_or(5000)
        .clamp(500, 60000);
    println!("Controlled load test: GET {} x {} request(s)", url, requests);
    let script = format!(
        r##"
$url = {url}
$count = {requests}
$delay = {delay}
$timeout = {timeout_ms}
$times = New-Object System.Collections.ArrayList
$codes = @{{}}
$sw = [System.Diagnostics.Stopwatch]::StartNew()
if ($delay -gt 0) {{ "Delay: " + $delay + " ms between sequential requests." }}
for ($i = 0; $i -lt $count; $i++) {{
  $reqSw = [System.Diagnostics.Stopwatch]::StartNew()
  try {{
    $req = [System.Net.HttpWebRequest]::Create($url)
    $req.Method = 'GET'
    $req.Timeout = $timeout
    $req.ReadWriteTimeout = $timeout
    $req.AllowAutoRedirect = $false
    $req.UserAgent = 'APex/{ver}'
    try {{ $resp = $req.GetResponse() }} catch [System.Net.WebException] {{ if ($_.Exception.Response) {{ $resp = $_.Exception.Response }} else {{ throw }} }}
    $code = [string][int]$resp.StatusCode
    $resp.Close()
    if ($codes.ContainsKey($code)) {{ $codes[$code] = [int]$codes[$code] + 1 }} else {{ $codes[$code] = 1 }}
  }} catch {{
    if ($codes.ContainsKey('error')) {{ $codes['error'] = [int]$codes['error'] + 1 }} else {{ $codes['error'] = 1 }}
  }}
  $reqSw.Stop()
  [void]$times.Add($reqSw.Elapsed.TotalMilliseconds)
  if ($delay -gt 0 -and $i -lt ($count - 1)) {{ Start-Sleep -Milliseconds $delay }}
}}
$sw.Stop()
$sorted = @($times | Sort-Object)
$sum = ($sorted | Measure-Object -Sum).Sum
$avg = if ($sorted.Count -gt 0) {{ [math]::Round($sum / $sorted.Count, 1) }} else {{ 0 }}
$p95idx = [math]::Min($sorted.Count - 1, [math]::Max(0, [int][math]::Ceiling($sorted.Count * 0.95) - 1))
$p95 = if ($sorted.Count -gt 0) {{ [math]::Round($sorted[$p95idx], 1) }} else {{ 0 }}
$max = if ($sorted.Count -gt 0) {{ [math]::Round($sorted[$sorted.Count - 1], 1) }} else {{ 0 }}
$errors = if ($codes.ContainsKey('error')) {{ [int]$codes['error'] }} else {{ 0 }}
"URL: " + $url
"Requests: " + $count + " | Completed in: " + [math]::Round($sw.Elapsed.TotalSeconds, 2) + " s"
"Failures: " + $errors
"Status distribution:"
foreach ($k in ($codes.Keys | Sort-Object)) {{ "  " + $k + ": " + $codes[$k] }}
"Latency (ms): avg " + $avg + " | p95 " + $p95 + " | max " + $max
if ($errors -eq $count) {{ "Result: all requests failed; check the target and timeout." }} elseif ($errors -gt 0) {{ "Result: completed with failures." }} else {{ "Result: completed without transport failures." }}
"##,
        url = util::ps_quote(&url),
        requests = requests,
        delay = delay,
        timeout_ms = timeout_ms,
        ver = util::version()
    );
    util::ps_print(&script)
}

fn c_responsetest(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let flags = ["--expect-status", "--expect-body", "--method", "--body", "--timeout"];
    let raw = first_positional(args, &flags).ok_or_else(|| {
        "Missing URL. Usage: responsetest <url> [--expect-status N] [--expect-body <text>] [--method GET|POST] [--body <text>] [--timeout ms]".to_string()
    })?;
    let url = ensure_scheme(&raw);
    let method = flag_value(args, "--method").unwrap_or_else(|| "GET".into()).to_ascii_uppercase();
    if !["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].contains(&method.as_str()) {
        return Err(format!("Unsupported HTTP method '{}'.", method));
    }
    let req_body = flag_value(args, "--body");
    let expect_status: Option<i64> = flag_value(args, "--expect-status")
        .map(|v| v.parse().map_err(|_| "Invalid --expect-status value.".to_string()))
        .transpose()?;
    let expect_body = flag_value(args, "--expect-body");
    let timeout_ms: u64 = flag_value(args, "--timeout")
        .map(|v| v.parse().map_err(|_| "Invalid --timeout value.".to_string()))
        .transpose()?
        .unwrap_or(10000)
        .clamp(500, 60000);
    println!("Response test: {} {}", method, url);
    let probe = http_probe(&url, &method, req_body.as_deref(), timeout_ms)?;
    if !probe.error.is_empty() || probe.status < 0 {
        println!(
            "Request failed: {}",
            if probe.error.is_empty() { "no response".to_string() } else { probe.error.clone() }
        );
        return Err("Response test failed: the request did not complete.".into());
    }
    let mut passed = 0usize;
    let mut failed = 0usize;
    println!(
        "Status: {} {} | Time: {:.1} ms | Body: {} byte(s)",
        probe.status,
        status_text(probe.status),
        probe.time_ms,
        probe.body_len
    );
    let status_ok = match expect_status {
        Some(code) => probe.status == code,
        None => (200..400).contains(&probe.status),
    };
    let status_label = match expect_status {
        Some(code) => format!("expected HTTP {}, got {}", code, probe.status),
        None => format!("HTTP {} is in the expected 2xx/3xx range", probe.status),
    };
    if status_ok {
        passed += 1;
        println!("  [PASS] {}", status_label);
    } else {
        failed += 1;
        println!("  [FAIL] {}", status_label);
    }
    if let Some(expected) = expect_body {
        let found = probe.body.to_ascii_lowercase().contains(&expected.to_ascii_lowercase());
        if found {
            passed += 1;
            println!("  [PASS] body contains \"{}\"", util::truncate_chars(&expected, 60));
        } else {
            failed += 1;
            println!("  [FAIL] body does not contain \"{}\"", util::truncate_chars(&expected, 60));
        }
    }
    println!("Result: {} ({} check(s) passed, {} failed)", if failed == 0 { "PASS" } else { "FAIL" }, passed, failed);
    if failed == 0 {
        Ok(())
    } else {
        Err(format!("Response test failed: {} check(s) failed.", failed))
    }
}

fn c_inputcheck(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err("Missing input. Usage: inputcheck <text...>".into());
    }
    let input = args.join(" ");
    let chars = input.chars().count();
    let control: Vec<String> = input
        .chars()
        .filter(|c| c.is_control() && !matches!(c, '\t'))
        .map(|c| format!("U+{:04X}", c as u32))
        .collect();
    let metachars: Vec<char> = input
        .chars()
        .filter(|c| "&|;<>$`(){}[]*?~!^\"'".contains(*c))
        .collect();
    let mut unique: Vec<char> = metachars.clone();
    unique.sort_unstable();
    unique.dedup();
    let non_ascii = input.chars().filter(|c| !c.is_ascii()).count();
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
    println!("Input handling validation");
    println!("-------------------------");
    println!("Input: {} character(s), {} byte(s)", chars, input.len());
    if chars > 0 {
        pass_check!("non-empty input", format!("{} character(s)", chars));
    } else {
        fail_check!("non-empty input", "input is empty");
    }
    if chars <= 1024 {
        pass_check!("length limit", format!("{} of 1024 characters", chars));
    } else {
        fail_check!("length limit", format!("{} characters exceeds 1024", chars));
    }
    if control.is_empty() {
        pass_check!("control characters", "none");
    } else {
        fail_check!(
            "control characters",
            format!("{} found ({})", control.len(), control.iter().take(6).cloned().collect::<Vec<_>>().join(", "))
        );
    }
    if input.contains('\0') {
        fail_check!("NUL bytes", "embedded NUL character found");
    } else {
        pass_check!("NUL bytes", "none");
    }
    if metachars.is_empty() {
        pass_check!("shell metacharacters", "none");
    } else {
        let list: String = unique.iter().collect();
        warn_check!(
            "shell metacharacters",
            format!("{} occurrence(s) of [{}] treated literally by the APex tokenizer", metachars.len(), list)
        );
    }
    if non_ascii == 0 {
        pass_check!("character set", "ASCII");
    } else {
        warn_check!("character set", format!("{} non-ASCII character(s)", non_ascii));
    }
    println!();
    println!("Input validation: {} passed, {} warning(s), {} failed.", passed, warned, failed);
    if failed > 0 {
        Err(format!("Input validation failed: {} problem(s).", failed))
    } else {
        println!("Result: input accepted by validation checks.");
        Ok(())
    }
}

fn decode_utf16(bytes: &[u8], little_endian: bool) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| {
            if little_endian {
                u16::from_le_bytes([c[0], c[1]])
            } else {
                u16::from_be_bytes([c[0], c[1]])
            }
        })
        .collect();
    String::from_utf16_lossy(&units)
}

fn c_outputcheck(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let raw = first_positional(args, &["--max-line"]);
    let (path, defaulted) = match raw {
        Some(r) => (util::resolve_path(&shell.cwd, &r), false),
        None => (util::logs_dir().join("APex.log"), true),
    };
    if !path.is_file() {
        return Err(format!("File not found: {}", path.display()));
    }
    let max_line: usize = flag_value(args, "--max-line")
        .map(|v| v.parse().map_err(|_| "Invalid --max-line value.".to_string()))
        .transpose()?
        .unwrap_or(2000)
        .clamp(40, 100_000);
    let bytes = fs::read(&path).map_err(|e| format!("Failed to read '{}': {}", path.display(), e))?;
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
    println!("Output handling validation");
    println!("--------------------------");
    println!("File: {}{}", path.display(), if defaulted { " (default APex.log)" } else { "" });
    println!("Size: {} byte(s) | Max line: {} characters", bytes.len(), max_line);
    let (encoding, text, utf8_valid): (&str, String, bool) = if bytes.starts_with(&[0xFF, 0xFE]) {
        ("UTF-16 LE", decode_utf16(&bytes[2..], true), true)
    } else if bytes.starts_with(&[0xFE, 0xFF]) {
        ("UTF-16 BE", decode_utf16(&bytes[2..], false), true)
    } else if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        match String::from_utf8(bytes[3..].to_vec()) {
            Ok(t) => ("UTF-8 with BOM", t, true),
            Err(_) => ("UTF-8 with BOM", String::from_utf8_lossy(&bytes[3..]).into_owned(), false),
        }
    } else {
        match String::from_utf8(bytes) {
            Ok(t) => ("UTF-8", t, true),
            Err(e) => ("UTF-8", String::from_utf8_lossy(e.as_bytes()).into_owned(), false),
        }
    };
    println!("Encoding: {}", encoding);
    if utf8_valid {
        pass_check!("text encoding", format!("valid {}", encoding));
    } else {
        fail_check!("text encoding", "invalid byte sequences replaced");
    }
    if text.is_empty() {
        warn_check!("content", "file is empty");
    } else if text.ends_with('\n') {
        pass_check!("content", format!("{} character(s), newline terminated", text.chars().count()));
    } else {
        warn_check!("content", format!("{} character(s), no trailing newline", text.chars().count()));
    }
    let nul = text.matches('\0').count();
    if nul == 0 {
        pass_check!("NUL characters", "none");
    } else {
        fail_check!("NUL characters", format!("{} found", nul));
    }
    let control: Vec<String> = text
        .chars()
        .filter(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t' | '\u{1b}'))
        .take(8)
        .map(|c| format!("U+{:04X}", c as u32))
        .collect();
    if control.is_empty() {
        pass_check!("control characters", "none (other than whitespace)");
    } else {
        fail_check!("control characters", format!("{} found", control.join(", ")));
    }
    let escapes = text.matches('\u{1b}').count();
    if escapes == 0 {
        pass_check!("escape sequences", "none");
    } else {
        warn_check!("escape sequences", format!("{} ANSI/ESC escape byte(s) present", escapes));
    }
    let crlf = text.matches("\r\n").count();
    let lf_total = text.matches('\n').count();
    let lf_only = lf_total.saturating_sub(crlf);
    let cr_only = text.matches('\r').count().saturating_sub(crlf);
    println!("  Line endings: {} CRLF, {} LF-only, {} CR-only", crlf, lf_only, cr_only);
    let lines = text.lines().count();
    let longest = text
        .lines()
        .enumerate()
        .map(|(i, l)| (l.chars().count(), i + 1))
        .max();
    match longest {
        Some((len, line_no)) if len > max_line => {
            fail_check!("line length", format!("line {} has {} characters (limit {})", line_no, len, max_line));
        }
        Some((len, _)) => {
            pass_check!("line length", format!("longest line {} characters across {} line(s)", len, lines));
        }
        None => {
            pass_check!("line length", "no lines");
        }
    }
    println!();
    println!("Output validation: {} passed, {} warning(s), {} failed.", passed, warned, failed);
    if failed > 0 {
        Err(format!("Output validation failed: {} problem(s).", failed))
    } else {
        println!("Result: output passes validation checks.");
        Ok(())
    }
}

fn c_depcheck(shell: &mut Shell, _a: &[String]) -> Result<(), String> {
    println!("Dependency check");
    println!("----------------");
    let ps = util::which("powershell.exe").or_else(|| util::which("powershell"));
    let ps_detail = if ps.is_some() {
        util::capture("powershell.exe", &["-NoProfile", "-Command", "$PSVersionTable.PSVersion.ToString()"])
            .ok()
            .map(|o| format!("PowerShell {}", String::from_utf8_lossy(&o.stdout).trim()))
            .unwrap_or_else(|| "PowerShell".into())
    } else {
        "required for system diagnostics".into()
    };
    let git = util::which("git");
    let git_detail = if git.is_some() {
        util::capture("git", &["--version"])
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_else(|| "Git".into())
    } else {
        "optional: used by seclists install/update".into()
    };
    let seclists = crate::tools::ensure_bundled_public().ok();
    let seclists_detail = match &seclists {
        Some(_) => "bundled wordlists for dirb and other tools".to_string(),
        None => "bundled lists unavailable (APex data directory may not be writable)".into(),
    };
    let repo = crate::tools::find_repo(&shell.config.seclists_dir);
    let rows: [(&str, bool, Option<String>, String); 5] = [
        ("powershell", true, ps.map(|p| p.display().to_string()), ps_detail),
        ("git", false, git.map(|p| p.display().to_string()), git_detail),
        ("seclists", true, seclists.map(|p| p.display().to_string()), seclists_detail),
        (
            "Brute-Force",
            true,
            Some("built-in".into()),
            "no external binary required (hydra alias)".into(),
        ),
        (
            "Subdomain",
            true,
            Some("built-in".into()),
            "no external binary required (gobuster/gotbuster aliases)".into(),
        ),
    ];
    let mut present = 0usize;
    let mut missing_required: Vec<&str> = Vec::new();
    let mut missing_optional: Vec<&str> = Vec::new();
    for (name, required, found, detail) in rows {
        match (&found, required) {
            (Some(path), _) => {
                present += 1;
                println!("  {:<11} {:<8} {} ({})", name, "present", detail, path);
            }
            (None, true) => {
                missing_required.push(name);
                println!("  {:<11} {:<8} {}", name, "MISSING", detail);
            }
            (None, false) => {
                missing_optional.push(name);
                println!("  {:<11} {:<8} {}", name, "absent", detail);
            }
        }
    }
    println!();
    match repo {
        Some(p) => println!("SecLists repository: {}", p.display()),
        None => println!("SecLists repository: not cloned (bundled lists are used; run 'seclists install' to clone)"),
    }
    println!("Dependencies available: {} of {}.", present, 5);
    if !missing_optional.is_empty() {
        println!(
            "Optional tools not found: {} (integration commands report their own status).",
            missing_optional.join(", ")
        );
    }
    if missing_required.is_empty() {
        Ok(())
    } else {
        Err(format!("Missing required dependencies: {}.", missing_required.join(", ")))
    }
}

fn c_compatcheck(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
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
    println!("Compatibility check");
    println!("-------------------");
    if cfg!(windows) {
        pass_check!("platform", format!("Windows ({})", std::env::consts::OS));
    } else if cfg!(unix) {
        pass_check!(
            "platform",
            format!("{} (Linux port; Windows-only commands are disabled)", std::env::consts::OS)
        );
    } else {
        fail_check!("platform", format!("{} is not a supported host", std::env::consts::OS));
    }
    match std::env::consts::ARCH {
        "x86_64" | "aarch64" | "x86" => pass_check!("architecture", std::env::consts::ARCH),
        other => warn_check!("architecture", format!("{} (untested architecture)", other)),
    }
    if cfg!(windows) {
        let script = r##"
$os = Get-CimInstance Win32_OperatingSystem
"CAPTION=" + $os.Caption
"BUILD=" + $os.BuildNumber
"PSVER=" + $PSVersionTable.PSVersion.ToString()
"##;
        match util::powershell(script) {
            Ok(out) => {
                let mut map: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
                for line in out.lines() {
                    if let Some((k, v)) = line.split_once('=') {
                        map.insert(k.trim().to_string(), v.trim().to_string());
                    }
                }
                let caption = map.get("CAPTION").cloned().unwrap_or_else(|| "Windows".into());
                let build: Option<u32> = map.get("BUILD").and_then(|v| v.parse().ok());
                match build {
                    Some(b) if b >= 14393 => pass_check!("operating system", format!("{} (build {})", caption, b)),
                    Some(b) => warn_check!("operating system", format!("{} (build {}; Windows 10/Server 2016+ build 14393 recommended)", caption, b)),
                    None => warn_check!("operating system", format!("{} (build unknown)", caption)),
                }
                let psver = map.get("PSVER").cloned().unwrap_or_default();
                let parts: Vec<u32> = psver.split('.').filter_map(|p| p.parse().ok()).collect();
                let ps_ok = parts.first().copied().unwrap_or(0) > 5
                    || (parts.first().copied().unwrap_or(0) == 5 && parts.get(1).copied().unwrap_or(0) >= 1);
                if ps_ok {
                    pass_check!("powershell version", format!("{}", psver));
                } else {
                    warn_check!("powershell version", format!("{} (5.1 or newer recommended)", if psver.is_empty() { "unknown".to_string() } else { psver }));
                }
            }
            Err(e) => {
                fail_check!("operating system", format!("unable to query Windows version: {}", e));
                fail_check!("powershell version", "unavailable");
            }
        }
    } else {
        let os_name = fs::read_to_string("/etc/os-release")
            .ok()
            .and_then(|text| {
                text.lines()
                    .find(|line| line.starts_with("PRETTY_NAME="))
                    .map(|line| line["PRETTY_NAME=".len()..].trim_matches('"').to_string())
            })
            .unwrap_or_else(|| std::env::consts::OS.to_string());
        pass_check!("operating system", os_name);
        pass_check!("powershell version", "not required on this platform");
    }
    let reg = crate::commands::registry();
    if reg.len() >= 100 {
        pass_check!("command registry", format!("{} commands registered", reg.len()));
    } else {
        fail_check!("command registry", format!("only {} commands registered", reg.len()));
    }
    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut dup = false;
    for c in reg {
        for n in std::iter::once(c.name).chain(c.aliases.iter().copied()) {
            if !seen.insert(n.to_ascii_lowercase()) {
                dup = true;
            }
        }
    }
    if dup {
        fail_check!("command names", "duplicate names or aliases detected");
    } else {
        pass_check!("command names", "unique names and aliases");
    }
    let probe = util::data_dir().join("tmp").join(format!("compat-{}.tmp", std::process::id()));
    let write_ok = fs::create_dir_all(util::data_dir().join("tmp")).is_ok() && fs::write(&probe, b"compat").is_ok();
    let _ = fs::remove_file(&probe);
    if write_ok {
        pass_check!("data directory", format!("writable ({})", util::data_dir().display()));
    } else {
        fail_check!("data directory", "not writable");
    }
    match state::Config::load_result() {
        Ok(_) => pass_check!("config format", "readable"),
        Err(e) => fail_check!("config format", e),
    }
    let bundled = util::data_dir().join("seclists").join("bundled").join("directories.txt");
    if bundled.is_file() {
        pass_check!("seclists bundle", "bundled lists present");
    } else {
        warn_check!("seclists bundle", "bundled lists not created yet (run 'selftest' or 'seclists')");
    }
    println!();
    println!("Compatibility: {} passed, {} warning(s), {} failed.", passed, warned, failed);
    if failed > 0 {
        Err(format!("Compatibility check failed: {} problem(s).", failed))
    } else {
        println!("Result: compatible.");
        Ok(())
    }
}

#[allow(dead_code)]
fn _unused(_: &mut VecDeque<u8>, _: &mut dyn FnMut(&[u8])) {}

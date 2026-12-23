

use crate::commands::{cmd, first_positional, has_flag};
use crate::shell::{CommandSpec, Shell};
use crate::state::Access;
use crate::util;

pub fn commands() -> Vec<CommandSpec> {
    vec![
        cmd("netinfo", "netinfo", "Network interface information", "Network Diagnostics", Access::User, c_netinfo),
        cmd("dnscheck", "dnscheck [hostname]", "Diagnose DNS configuration", "Network Diagnostics", Access::User, c_dnscheck),
        cmd("routeview", "routeview", "Display routing tables", "Network Diagnostics", Access::User, c_routeview),
        cmd("portview", "portview [--udp]", "View listening ports", "Network Diagnostics", Access::User, c_portview),
        cmd("conntrack", "conntrack [--all]", "View network connections", "Network Diagnostics", Access::User, c_conntrack),
        cmd("tlscheck", "tlscheck [host[:port]]", "Inspect TLS configuration", "Network Diagnostics", Access::User, c_tlscheck),
        cmd("netstats", "netstats", "Display network statistics", "Network Diagnostics", Access::User, c_netstats),
        cmd("ipconfig", "ipconfig", "Display IP configuration", "Network Diagnostics", Access::User, c_ipconfig),
        cmd("certview", "certview [filter] [--all]", "Inspect certificates", "Network Diagnostics", Access::User, c_certview),
        cmd("nettrace", "nettrace [host] [port]", "Trace network diagnostics", "Network Diagnostics", Access::User, c_nettrace),
    ]
}

fn c_netinfo(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
"Hostname: " + $env:COMPUTERNAME
$cfgs = Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True"
foreach ($c in $cfgs) {
  ""
  "Adapter: " + $c.Description
  "MAC: " + $c.MACAddress
  "IPv4: " + (($c.IPAddress | Where-Object { $_ -match '^\d+\.' }) -join ', ')
  "IPv6: " + (($c.IPAddress | Where-Object { $_ -match ':' }) -join ', ')
  "Gateway: " + (($c.DefaultIPGateway) -join ', ')
  "DNS: " + (($c.DNSServerSearchOrder) -join ', ')
  "DHCP: " + $c.DHCPEnabled
}
if (-not $cfgs) { "No IP-enabled network adapters found." }
"##)
}

fn c_dnscheck(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let host = first_positional(args, &[]).unwrap_or_default();
    let base = r##"
"Configured DNS servers:"
$dns = Get-DnsClientServerAddress -AddressFamily IPv4,IPv6 -ErrorAction SilentlyContinue | Where-Object { $_.ServerAddresses.Count -gt 0 }
if ($dns) { $dns | ForEach-Object { "  " + $_.InterfaceAlias + ": " + ($_.ServerAddresses -join ', ') } } else { "  (none reported)" }
"##;
    let extra = if host.is_empty() {
        String::new()
    } else {
        format!(
            r##"
""
"Resolving hostname: " + {}
try {{
  $r = Resolve-DnsName -Name {} -ErrorAction Stop
  $r | Where-Object {{ $_.IPAddress -or $_.NameHost }} | ForEach-Object {{ "  " + $_.Name + " -> " + $(if ($_.IPAddress) {{ $_.IPAddress }} else {{ $_.NameHost }}) }}
}} catch {{
  try {{
    [System.Net.Dns]::GetHostAddresses({}) | ForEach-Object {{ "  " + $_.IPAddressToString }}
  }} catch {{
    "  Resolution failed: " + $_.Exception.Message
  }}
}}
"##,
            util::ps_quote(&host),
            util::ps_quote(&host),
            util::ps_quote(&host)
        )
    };
    let script = format!("{}\n{}", base, extra);
    util::ps_print(&script)
}

fn c_routeview(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
$routes = Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | Sort-Object RouteMetric, DestinationPrefix
if ($routes) {
  $routes | Select-Object DestinationPrefix, NextHop, InterfaceAlias, RouteMetric, Protocol | Format-Table -AutoSize | Out-String -Width 180
} else {
  route print -4
}
"##)
}

fn c_portview(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    if has_flag(args, "--udp") {
        util::ps_print(r##"
$u = Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Sort-Object LocalPort
if ($u) {
  "UDP endpoints: " + @($u).Count
  $u | Select-Object LocalAddress, LocalPort, OwningProcess, @{n='Process';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}} | Format-Table -AutoSize | Out-String -Width 160
} else { "No UDP endpoints reported." }
"##)
    } else {
        util::ps_print(r##"
$t = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Sort-Object LocalPort
if ($t) {
  "Listening TCP ports: " + @($t).Count
  $t | Select-Object LocalAddress, LocalPort, OwningProcess, @{n='Process';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}} | Format-Table -AutoSize | Out-String -Width 160
} else {
  netstat -ano -p tcp
}
"##)
    }
}

fn c_conntrack(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let all = has_flag(args, "--all");
    let script = format!(
        r##"
$all = {}
$c = Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object {{ $_.State -ne 'Listen' }}
if ($c) {{
  $total = @($c).Count
  "Active TCP connections: $total"
  if (-not $all) {{ $c = $c | Select-Object -First 80 }}
  $c | Sort-Object State, RemoteAddress | Select-Object State, LocalAddress, LocalPort, @{{n='Remote';e={{ "$($_.RemoteAddress):$($_.RemotePort)" }}}}, @{{n='Process';e={{(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}}}} | Format-Table -AutoSize | Out-String -Width 180
}} else {{
  netstat -ano
}}
"##,
        if all { "$true" } else { "$false" }
    );
    util::ps_print(&script)?;
    if !all {
        println!("(showing up to 80 connections; use --all for the full list)");
    }
    Ok(())
}

fn c_tlscheck(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let target = first_positional(args, &[]).unwrap_or_default();
    if target.is_empty() {
        return util::ps_print(r##"
$base = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
"Windows SCHANNEL protocol overrides:"
if (Test-Path $base) {
  $found = $false
  Get-ChildItem $base | ForEach-Object {
    $proto = $_.PSChildName
    foreach ($side in 'Client','Server') {
      $p = Join-Path $_.PSPath $side
      if (Test-Path $p) {
        $en = (Get-ItemProperty $p -Name Enabled -ErrorAction SilentlyContinue).Enabled
        $dis = (Get-ItemProperty $p -Name DisabledByDefault -ErrorAction SilentlyContinue).DisabledByDefault
        "  $proto $side : Enabled=$en DisabledByDefault=$dis"
        $found = $true
      }
    }
  }
  if (-not $found) { "  No explicit overrides; system defaults apply." }
} else {
  "  No explicit overrides; system defaults apply."
}
""
"Current .NET security protocol default: " + [Net.ServicePointManager]::SecurityProtocol
"Tip: run 'tlscheck <host[:port]>' to inspect a remote endpoint certificate."
"##);
    }
    let (host, port) = match target.rsplit_once(':') {
        Some((h, p)) if !h.contains('[') && p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => {
            (h.to_string(), p.parse::<u16>().map_err(|_| "Invalid port.".to_string())?)
        }
        _ => (target.trim_matches(|c| c == '[' || c == ']').to_string(), 443u16),
    };
    if host.is_empty() {
        return Err("Invalid target host.".into());
    }
    let script = format!(
        r##"
$hostName = {}
$port = {}
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$callback = [Net.Security.RemoteCertificateValidationCallback]{{ param($s, $c, $ch, $e) return $true }}
$client = New-Object Net.Sockets.TcpClient
try {{
  $client.Connect($hostName, $port)
  $ssl = New-Object Net.Security.SslStream($client.GetStream(), $false, $callback)
  $ssl.AuthenticateAsClient($hostName)
  "Target: ${{hostName}}:$port"
  "Protocol: " + $ssl.SslProtocol
  "Cipher: " + $ssl.CipherAlgorithm + " (" + $ssl.CipherStrength + " bits)"
  "Certificate subject: " + $ssl.RemoteCertificate.Subject
  "Certificate issuer: " + $ssl.RemoteCertificate.Issuer
  "Expires: " + $ssl.RemoteCertificate.GetExpirationDateString()
  $ssl.Close()
}} catch {{
  "TLS check failed: " + $_.Exception.Message
}} finally {{
  $client.Close()
}}
"##,
        util::ps_quote(&host),
        port
    );
    util::ps_print(&script)
}

fn c_netstats(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::print_tool("netstat", &["-s"])
}

fn c_ipconfig(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::print_tool("ipconfig", &["/all"])
}

fn c_certview(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let all = has_flag(args, "--all");
    let filter = first_positional(args, &[]).unwrap_or_default();
    let script = format!(
        r##"
$certs = @(Get-ChildItem Cert:\LocalMachine\Root -ErrorAction SilentlyContinue)
$now = Get-Date
$soon = $now.AddDays(90)
$expired = @($certs | Where-Object {{ $_.NotAfter -lt $now }})
$expiring = @($certs | Where-Object {{ $_.NotAfter -ge $now -and $_.NotAfter -lt $soon }})
$filter = {}
$all = {}
"Root store certificates: " + $certs.Count
"Expired: " + $expired.Count
"Expiring within 90 days: " + $expiring.Count
""
if ($all) {{
  $sel = $certs
}} elseif ($filter) {{
  $sel = @($certs | Where-Object {{ $_.Subject -like "*$filter*" -or $_.Issuer -like "*$filter*" }})
}} else {{
  $sel = @($expiring + $expired | Sort-Object NotAfter)
}}
if ($filter) {{ "Matches for '$filter': " + $sel.Count }}
if ($sel.Count -eq 0) {{
  if (-not $all -and -not $filter) {{ "No expired or soon-expiring root certificates." }}
}} else {{
  $sel | Select-Object -First 80 | ForEach-Object {{ "{{0:yyyy-MM-dd}} | {{1}} | {{2}}" -f $_.NotAfter, $_.Thumbprint.Substring(0, 16), $_.Subject }}
  if ($sel.Count -gt 80) {{ "(showing first 80 of " + $sel.Count + ")" }}
}}
"##,
        util::ps_quote(&filter),
        if all { "$true" } else { "$false" }
    );
    util::ps_print(&script)
}

fn c_nettrace(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let pos = crate::commands::positional(args, &[]);
    let mut target = pos.first().cloned().unwrap_or_default();
    let port: Option<u16> = pos.get(1).and_then(|p| p.parse().ok());
    if target.is_empty() {
        let gw = util::powershell(
            r##"
$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1
if ($r) { $r.NextHop } else { (Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True" | Where-Object { $_.DefaultIPGateway } | Select-Object -First 1).DefaultIPGateway[0] }
"##,
        )
        .unwrap_or_default();
        let gw = gw.lines().next().unwrap_or("").trim().to_string();
        if gw.is_empty() {
            return Err("No target host given and no default gateway was found.".into());
        }
        target = gw;
    }
    println!("Target: {}", target);
    println!();
    println!("ICMP echo:");
    let ping = util::run_tool("ping", &["-n", "3", "-w", "1000", &target])?;
    util::print_block(&ping.combined());
    if let Some(p) = port {
        println!();
        println!("TCP port {}:", p);
        let script = format!(
            r##"
$c = New-Object Net.Sockets.TcpClient
try {{
  $r = $c.BeginConnect({}, {}, $null, $null)
  $ok = $r.AsyncWaitHandle.WaitOne(2000)
  if ($ok -and $c.Connected) {{ "Open" }} else {{ "Closed or filtered" }}
}} catch {{ "Closed or filtered (" + $_.Exception.Message + ")" }} finally {{ $c.Close() }}
"##,
            util::ps_quote(&target),
            p
        );
        match util::powershell(&script) {
            Ok(out) => println!("  {}", out.trim()),
            Err(e) => println!("  Unable to test port: {}", e),
        }
    }
    println!();
    println!("Route trace (max 5 hops, 400 ms timeout):");
    let trace = util::run_tool("tracert", &["-d", "-h", "5", "-w", "400", &target])?;
    util::print_block(&trace.combined());
    Ok(())
}

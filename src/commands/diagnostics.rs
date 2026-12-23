

use std::fs;
use std::path::PathBuf;

use crate::commands::{cmd, flag_value, has_flag, positional};
use crate::shell::{CommandSpec, Shell};
use crate::state::Access;
use crate::util;

pub fn commands() -> Vec<CommandSpec> {
    vec![
        cmd("devinfo", "devinfo [filter]", "Display driver and device information", "Diagnostics", Access::User, c_devinfo),
        cmd("sysreport", "sysreport", "Generate a full system report", "Diagnostics", Access::User, c_sysreport),
        cmd("crashdump", "crashdump [--path]", "List crash dump files", "Diagnostics", Access::Admin, c_crashdump),
        cmd("eventlog", "eventlog [--log <name>] [--count N] [--level Error|Warning|Critical] [--id X]", "Read Windows event logs", "Diagnostics", Access::Admin, c_eventlog),
        cmd("winupdates", "winupdates [count]", "List recently installed updates", "Diagnostics", Access::User, c_winupdates),
        cmd("reliability", "reliability [days]", "Summarize recent system errors", "Diagnostics", Access::Admin, c_reliability),
        cmd("ressnapshot", "ressnapshot", "Take a system resource snapshot", "Diagnostics", Access::User, c_ressnapshot),
        cmd("battery", "battery", "Display battery and power status", "Diagnostics", Access::User, c_battery),
        cmd("startup", "startup", "List startup programs", "Diagnostics", Access::User, c_startup),
        cmd("wifiinfo", "wifiinfo", "Display wireless interface information", "Diagnostics", Access::User, c_wifiinfo),
        
        cmd("diagnose", "diagnose", "Run general diagnostics", "Diagnostics", Access::User, c_diagnose),
        cmd("eventview", "eventview [--log <name>] [--count N] [--level Error|Warning|Critical] [--id X]", "Display system events", "Diagnostics", Access::Admin, c_eventview),
        cmd("crashview", "crashview [--path]", "Inspect crash reports", "Diagnostics", Access::Admin, c_crashview),
        cmd("errdecode", "errdecode <code | 0xHEX>", "Decode error codes", "Diagnostics", Access::User, c_errdecode),
        cmd("reportgen", "reportgen [--output <path>]", "Generate diagnostic reports", "Diagnostics", Access::User, c_reportgen),
        cmd("tempcheck", "tempcheck", "Inspect temporary storage", "Diagnostics", Access::User, c_tempcheck),
        cmd("resourceview", "resourceview", "Monitor system resources", "Diagnostics", Access::User, c_resourceview),
        cmd("bootinfo", "bootinfo", "Display boot information", "Diagnostics", Access::User, c_bootinfo),
        cmd("clockcheck", "clockcheck", "Check system clock", "Diagnostics", Access::User, c_clockcheck),
        cmd("healthreport", "healthreport", "Generate health reports", "Diagnostics", Access::User, c_healthreport),
    ]
}

fn c_devinfo(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let filter = positional(args, &[]).join(" ");
    let script = format!(
        r##"
$f = {}
$d = @(Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue)
if ($f) {{ $d = @($d | Where-Object {{ $_.FriendlyName -like "*$f*" -or $_.Class -like "*$f*" -or $_.InstanceId -like "*$f*" }}) }}
"Present devices: " + $d.Count
$d | Group-Object Class | Sort-Object Count -Descending | Select-Object -First 12 | ForEach-Object {{ "  {{0,-22}} {{1}}" -f $_.Name, $_.Count }}
""
$d | Sort-Object Class, FriendlyName | Select-Object -First 60 Class, Status, FriendlyName, InstanceId | Format-Table -AutoSize | Out-String -Width 220
if ($d.Count -gt 60) {{ "(showing first 60 of " + $d.Count + "; use a filter to narrow down)" }}
"##,
        util::ps_quote(&filter)
    );
    util::ps_print(&script)
}

fn c_sysreport(shell: &mut Shell, _a: &[String]) -> Result<(), String> {
    let mut report = String::new();
    report.push_str("APex System Report\n");
    report.push_str("==================\n");
    report.push_str(&format!("Generated: {}\n", util::format_time(util::now_unix())));
    report.push_str(&format!("User: {} ({})\n\n", shell.user, shell.access));

    let sections: [(&str, String); 3] = [
        ("System Information", r##"
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
"OS: " + $os.Caption + " build " + $os.BuildNumber
"Hostname: " + $env:COMPUTERNAME
"Model: " + $cs.Manufacturer + " " + $cs.Model
"CPU: " + ($cpu.Name -replace '\s+', ' ') + " (" + $cs.NumberOfLogicalProcessors + " logical)"
"Memory: " + [math]::Round($cs.TotalPhysicalMemory / 1GB, 2) + " GB"
"Boot: " + $os.LastBootUpTime.ToString("yyyy-MM-dd HH:mm:ss")
"Uptime: " + ((Get-Date) - $os.LastBootUpTime).ToString()
"##.to_string()),
        ("Health", r##"
$os = Get-CimInstance Win32_OperatingSystem
$memUsed = [math]::Round((($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / $os.TotalVisibleMemorySize) * 100, 1)
$cpuLoad = (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average
"Memory load: $memUsed%"
"CPU load: $cpuLoad%"
"##.to_string()),
        ("Disks", r##"
Get-CimInstance Win32_LogicalDisk | Select-Object DeviceID, @{n='SizeGB';e={ if ($_.Size) { [math]::Round($_.Size / 1GB, 2) } else { 0 } }}, @{n='FreeGB';e={ if ($_.FreeSpace) { [math]::Round($_.FreeSpace / 1GB, 2) } else { 0 } }}, VolumeName | Format-Table -AutoSize | Out-String -Width 160
"##.to_string()),
    ];
    for (title, script) in sections {
        report.push_str(title);
        report.push_str("\n");
        report.push_str(&"-".repeat(title.len()));
        report.push_str("\n");
        match util::powershell(&script) {
            Ok(out) => report.push_str(out.trim()),
            Err(e) => report.push_str(&format!("(collection failed: {})", e)),
        }
        report.push_str("\n\n");
    }
    util::ensure_dir(&util::reports_dir())?;
    let path = util::reports_dir().join(format!("sysreport-{}.txt", util::compact_timestamp()));
    fs::write(&path, &report).map_err(|e| format!("Failed to save report: {}", e))?;
    print!("{}", report);
    println!("Report saved: {}", path.display());
    Ok(())
}

fn c_crashdump(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let show_path = has_flag(args, "--path");
    let script = if show_path {
        r##"
$dirs = @("$env:SystemRoot\Minidump", "$env:SystemRoot\MEMORY.DMP")
$found = @()
foreach ($p in $dirs) { if (Test-Path -LiteralPath $p) { $found += $p } }
if ($found.Count -eq 0) { "No crash dump paths exist." } else { $found }
"##
    } else {
        r##"
$files = @()
$md = Join-Path $env:SystemRoot 'Minidump'
if (Test-Path -LiteralPath $md) {
  $files += Get-ChildItem -LiteralPath $md -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -eq '.dmp' }
}
$mem = Join-Path $env:SystemRoot 'MEMORY.DMP'
if (Test-Path -LiteralPath $mem) { $files += Get-Item -LiteralPath $mem -ErrorAction SilentlyContinue }
if ($files.Count -eq 0) { "No crash dumps found." }
else {
  "Crash dumps: " + $files.Count
  $files | Sort-Object LastWriteTime -Descending | Select-Object -First 25 | ForEach-Object { "  {0:yyyy-MM-dd HH:mm:ss}  {1,12:N0} bytes  {2}" -f $_.LastWriteTime, $_.Length, $_.FullName }
  if ($files.Count -gt 25) { "  ... (" + ($files.Count - 25) + " more)" }
  "Total size: " + [math]::Round((($files | Measure-Object Length -Sum).Sum / 1MB), 2) + " MB"
}
"##
    };
    util::ps_print(script)
}

fn c_eventlog(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let log = flag_value(args, "--log").unwrap_or_else(|| "System".to_string());
    let count: usize = flag_value(args, "--count")
        .map(|v| v.parse().map_err(|_| "Invalid --count value.".to_string()))
        .transpose()?
        .unwrap_or(15)
        .clamp(1, 300);
    let level = flag_value(args, "--level").unwrap_or_default();
    let id: i64 = flag_value(args, "--id")
        .map(|v| v.parse().map_err(|_| "Invalid --id value.".to_string()))
        .transpose()?
        .unwrap_or(0);
    let script = format!(
        r##"
$log = {};
$n = {};
$lvl = {};
$id = {};
try {{
  $ev = Get-WinEvent -LogName $log -MaxEvents ($n * 20 + 20) -ErrorAction Stop
  if ($lvl) {{ $ev = @($ev | Where-Object {{ $_.LevelDisplayName -eq $lvl }}) }}
  if ($id -gt 0) {{ $ev = @($ev | Where-Object {{ $_.Id -eq $id }}) }}
  $ev = @($ev | Select-Object -First $n)
  "Log: $log | Events shown: " + $ev.Count
  $ev | Sort-Object TimeCreated | ForEach-Object {{
    $msg = ($_.Message -split "`n")[0]
    if ($msg.Length -gt 80) {{ $msg = $msg.Substring(0, 80) }}
    "{{0:yyyy-MM-dd HH:mm:ss}} | {{1,5}} | {{2,-9}} | {{3}} | {{4}}" -f $_.TimeCreated, $_.Id, $_.LevelDisplayName, $_.ProviderName, $msg
  }}
}} catch {{
  "Unable to read log '$log': " + $_.Exception.Message
}}
"##,
        util::ps_quote(&log),
        count,
        util::ps_quote(&level),
        id
    );
    util::ps_print(&script)
}

fn c_winupdates(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let count: usize = args
        .first()
        .map(|v| v.parse().map_err(|_| "Expected a number of updates.".to_string()))
        .transpose()?
        .unwrap_or(15)
        .clamp(1, 200);
    let script = format!(
        r##"
$h = @(Get-HotFix -ErrorAction SilentlyContinue)
"Updates installed: " + $h.Count
$h | Sort-Object InstalledOn -Descending | Select-Object -First {} HotFixID, Description, InstalledBy, @{{n='InstalledOn';e={{ if ($_.InstalledOn) {{ $_.InstalledOn.ToString('yyyy-MM-dd') }} else {{ 'unknown' }} }}}} | Format-Table -AutoSize | Out-String -Width 160
"##,
        count
    );
    util::ps_print(&script)
}

fn c_reliability(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let days: i64 = args
        .first()
        .map(|v| v.parse().map_err(|_| "Expected a number of days.".to_string()))
        .transpose()?
        .unwrap_or(7)
        .clamp(1, 90);
    let script = format!(
        r##"
try {{
  $ev = @(Get-WinEvent -FilterHashtable @{{LogName='System'; Level=1,2; StartTime=(Get-Date).AddDays(-{days})}} -ErrorAction Stop)
  "System errors/critical events (last {days} days): " + $ev.Count
  if ($ev.Count -eq 0) {{ "No reliability issues found." }}
  else {{
    $ev | Group-Object ProviderName | Sort-Object Count -Descending | Select-Object -First 15 | ForEach-Object {{ "  {{0,5}}  {{1}}" -f $_.Count, $_.Name }}
    ""
    "Most recent:"
    $ev | Sort-Object TimeCreated -Descending | Select-Object -First 8 | ForEach-Object {{ "  {{0:yyyy-MM-dd HH:mm}} | {{1}} | {{2}} | {{3}}" -f $_.TimeCreated, $_.Id, $_.ProviderName, ($_.Message -split "`n")[0] }}
  }}
}} catch {{
  "No matching events or log is unavailable: " + $_.Exception.Message
}}
"##
    );
    util::ps_print(&script)
}

fn c_ressnapshot(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
$os = Get-CimInstance Win32_OperatingSystem
$memPct = [math]::Round((($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / $os.TotalVisibleMemorySize) * 100, 1)
$cpu = @(Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor | Where-Object { $_.Name -eq '_Total' })[0].PercentProcessorTime
$disk = @(Get-CimInstance Win32_PerfFormattedData_PerfDisk_PhysicalDisk | Where-Object { $_.Name -eq '_Total' })[0]
$net = (Get-CimInstance Win32_PerfFormattedData_Tcpip_NetworkInterface | Measure-Object -Property BytesTotalPersec -Sum).Sum
$netMbps = if ($net) { [math]::Round(($net * 8) / 1MB, 2) } else { 0 }
$procs = @(Get-Process).Count
"Time: " + (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
"CPU: " + $cpu + "% | Memory: " + $memPct + "% | Processes: " + $procs
"Disk busy: " + $(if ($disk) { $disk.PercentDiskTime } else { 'n/a' }) + "% | Disk queue: " + $(if ($disk) { $disk.CurrentDiskQueueLength } else { 'n/a' })
"Network: " + $netMbps + " Mbps total"
"Physical memory free: " + [math]::Round($os.FreePhysicalMemory / 1MB, 2) + " GB of " + [math]::Round($os.TotalVisibleMemorySize / 1MB, 2) + " GB"
"Top CPU processes:"
Get-Process | Sort-Object CPU -Descending | Select-Object -First 5 Name, Id, @{n='CPUs';e={[math]::Round($_.CPU, 1)}}, @{n='MemMB';e={[math]::Round($_.WS / 1MB, 1)}} | Format-Table -AutoSize | Out-String -Width 120
"##)
}

fn c_battery(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
$bat = @(Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue)
if ($bat.Count -eq 0) {
  $cs = Get-CimInstance Win32_ComputerSystem
  "No battery detected (desktop or virtual machine: " + $cs.PCSystemType + ")."
  "Power plan: " + $(try { (powercfg /getactivescheme) -replace '.*\(([^)]+)\).*','$1' } catch { 'unknown' })
} else {
  foreach ($b in $bat) {
    "Name: " + $b.Name
    "Status: " + $(switch ($b.BatteryStatus) { 1 {'Discharging'} 2 {'AC power'} 3 {'Fully charged'} 4 {'Low'} 5 {'Critical'} 6 {'Charging'} 7 {'Charging and high'} 8 {'Charging and low'} 9 {'Charging and critical'} 10 {'Undefined'} 11 {'Partially charged'} default {'Unknown'} })
    "Charge: " + $b.EstimatedChargeRemaining + "%"
    if ($null -ne $b.EstimatedRunTime -and $b.EstimatedRunTime -lt 71582788) { "Estimated runtime: " + $b.EstimatedRunTime + " minutes" }
  }
  "Power plan: " + $(try { (powercfg /getactivescheme) -replace '.*\(([^)]+)\).*','$1' } catch { 'unknown' })
}
"##)
}

fn c_startup(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
$items = @(Get-CimInstance Win32_StartupCommand -ErrorAction SilentlyContinue)
"Startup items: " + $items.Count
$items | Select-Object Name, Location, User, Command | Format-Table -AutoSize | Out-String -Width 200
"##)
}

fn c_wifiinfo(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    let out = util::run_tool("netsh", &["wlan", "show", "interfaces"])?;
    let text = out.combined();
    if text.trim().is_empty() || text.to_ascii_lowercase().contains("wireless auto config service") && text.to_ascii_lowercase().contains("not running") {
        println!("No wireless interface information. The WLAN AutoConfig service may be stopped or no Wi-Fi adapter is present.");
        return Ok(());
    }
    util::print_block(&text);
    Ok(())
}





fn c_diagnose(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$memPct = if ($os.TotalVisibleMemorySize -gt 0) { [math]::Round((($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / $os.TotalVisibleMemorySize) * 100, 1) } else { 0 }
$sys = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$env:SystemDrive'"
"General diagnostics"
"-------------------"
"OS: " + $os.Caption + " (" + $os.Version + ", build " + $os.BuildNumber + ")"
"Computer: " + $env:COMPUTERNAME + " | " + $cs.Manufacturer + " " + $cs.Model
"Uptime: " + ((Get-Date) - $os.LastBootUpTime).ToString()
"CPU load: " + $cpu.LoadPercentage + "% across " + $cs.NumberOfLogicalProcessors + " logical processor(s)"
"Memory load: " + $memPct + "% (" + [math]::Round($os.FreePhysicalMemory / 1MB, 2) + " GB free of " + [math]::Round($os.TotalVisibleMemorySize / 1MB, 2) + " GB)"
if ($sys -and $sys.Size -gt 0) { "System drive " + $sys.DeviceID + " free: " + [math]::Round($sys.FreeSpace / 1GB, 2) + " GB (" + [math]::Round(($sys.FreeSpace / $sys.Size) * 100, 1) + "%)" }
$adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue)
"Network adapters up: " + @($adapters | Where-Object { $_.Status -eq 'Up' }).Count + " of " + $adapters.Count
"Listening TCP ports: " + @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue).Count
$errs = @(Get-WinEvent -FilterHashtable @{LogName='System'; Level=1,2; StartTime=(Get-Date).AddDays(-7)} -MaxEvents 200 -ErrorAction SilentlyContinue)
"Critical/error system events (7 days, up to 200): " + $errs.Count
$issues = @()
if ($memPct -ge 85) { $issues += "memory load is high" }
if ($sys -and $sys.Size -gt 0 -and ($sys.FreeSpace / $sys.Size) -lt 0.15) { $issues += "system drive free space below 15%" }
if ([int]$cpu.LoadPercentage -ge 85) { $issues += "CPU load is high" }
if ($errs.Count -ge 20) { $issues += "many critical/error system events in the last 7 days (" + $errs.Count + ")" }
if ($issues.Count -eq 0) { "Assessment: no immediate resource issues detected." } else { "Assessment: " + ($issues -join "; ") + "." }
"##)
}

fn c_eventview(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    c_eventlog(shell, args)
}

fn c_crashview(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    c_crashdump(shell, args)
}

fn c_errdecode(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let raw = positional(args, &[])
        .into_iter()
        .next()
        .ok_or_else(|| "Missing error code. Usage: errdecode <code | 0xHEX>".to_string())?;
    let code = util::parse_u64_flex(&raw)
        .ok_or_else(|| format!("Invalid error code '{}'. Use decimal or 0x-prefixed hexadecimal.", raw))?;
    if code > u32::MAX as u64 {
        return Err("Error code must fit in 32 bits (for example 0x80070005 or 5).".into());
    }
    let low = (code & 0xFFFF) as u32;
    let low16 = (code & 0xFFFF_FFFF) as u32;
    println!("Code: {} (0x{:08X})", code, low16);
    let known: &[(u32, &str)] = &[
        (0xC0000005, "STATUS_ACCESS_VIOLATION"),
        (0xC00000FD, "STATUS_STACK_OVERFLOW"),
        (0xC0000094, "STATUS_INTEGER_DIVIDE_BY_ZERO"),
        (0xC0000135, "STATUS_DLL_NOT_FOUND"),
        (0xC0000142, "STATUS_DLL_INIT_FAILED"),
        (0xC0000409, "STATUS_STACK_BUFFER_OVERRUN"),
        (0xC0000008, "STATUS_INVALID_HANDLE"),
        (0xC0000022, "STATUS_ACCESS_DENIED"),
        (0xC0000034, "STATUS_OBJECT_NAME_NOT_FOUND"),
        (0x80070005, "E_ACCESSDENIED / ERROR_ACCESS_DENIED"),
        (0x80070002, "ERROR_FILE_NOT_FOUND"),
        (0x80070057, "E_INVALIDARG"),
        (0x80004005, "E_FAIL"),
        (0x8007000E, "E_OUTOFMEMORY / ERROR_OUTOFMEMORY"),
        (0x80070032, "ERROR_NOT_SUPPORTED"),
        (0x8007045D, "ERROR_IO_DEVICE"),
        (0x800704C7, "ERROR_CANCELLED / E_ABORT"),
        (0x8007007B, "ERROR_INVALID_NAME"),
        (0x80070035, "ERROR_BAD_NETPATH"),
        (0x80070522, "ERROR_PRIVILEGE_NOT_HELD"),
        (0x5, "ERROR_ACCESS_DENIED"),
        (0x2, "ERROR_FILE_NOT_FOUND"),
        (0x3, "ERROR_PATH_NOT_FOUND"),
        (0x32, "ERROR_NOT_SUPPORTED"),
        (0x57, "ERROR_INVALID_PARAMETER"),
        (0xE, "ERROR_OUTOFMEMORY"),
    ];
    if let Some((_, label)) = known.iter().find(|(c, _)| *c == low16) {
        println!("Known status: {}", label);
    } else if let Some((_, label)) = known.iter().find(|(c, _)| *c == low && low16 <= 0xFFFF) {
        println!("Known status: {}", label);
    }
    let script = format!(
        r##"
$n = [uint64]{code}
$n32 = [uint32]($n -band 0xFFFFFFFF)
$win32 = [int]($n32 -band 0xFFFF)
if ($win32 -ne 0) {{
  try {{ "Win32 error " + $win32 + ": " + (New-Object System.ComponentModel.Win32Exception($win32)).Message }} catch {{}}
}}
try {{
  $i32 = [BitConverter]::ToInt32([BitConverter]::GetBytes($n32), 0)
  $ex = [System.Runtime.InteropServices.Marshal]::GetExceptionForHR($i32)
  if ($ex -and $ex.Message) {{ "HRESULT: " + $ex.Message }}
}} catch {{}}
"##
    );
    util::ps_print(&script)
}

fn c_reportgen(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let custom = flag_value(args, "--output");
    let mut report = String::new();
    report.push_str("APex Diagnostic Report\n");
    report.push_str("======================\n");
    report.push_str(&format!("Generated: {}\n", util::format_time(util::now_unix())));
    report.push_str(&format!("User: {} ({})\n", shell.user, shell.access));
    report.push_str(&format!(
        "Host: {} | OS: {}\n\n",
        std::env::var("COMPUTERNAME").unwrap_or_else(|_| "unknown".into()),
        std::env::consts::OS
    ));
    let sections: [(&str, &str); 5] = [
        (
            "System",
            r##"
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
"OS: " + $os.Caption + " build " + $os.BuildNumber
"Model: " + $cs.Manufacturer + " " + $cs.Model
"CPU: " + ($cpu.Name -replace '\s+', ' ') + " (" + $cs.NumberOfLogicalProcessors + " logical)"
"Memory: " + [math]::Round($cs.TotalPhysicalMemory / 1GB, 2) + " GB"
"Boot: " + $os.LastBootUpTime.ToString("yyyy-MM-dd HH:mm:ss")
"Uptime: " + ((Get-Date) - $os.LastBootUpTime).ToString()
"##,
        ),
        (
            "Health",
            r##"
$os = Get-CimInstance Win32_OperatingSystem
$memPct = [math]::Round((($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / $os.TotalVisibleMemorySize) * 100, 1)
$cpuLoad = (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average
"Memory load: $memPct%"
"CPU load: $cpuLoad%"
$sys = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$env:SystemDrive'"
if ($sys -and $sys.Size -gt 0) { "System drive free: " + [math]::Round(($sys.FreeSpace / $sys.Size) * 100, 1) + "%" }
"##,
        ),
        (
            "Network",
            r##"
$adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue)
"Adapters: " + @($adapters | Where-Object { $_.Status -eq 'Up' }).Count + " up of " + $adapters.Count
Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '127.*' } | Select-Object InterfaceAlias, IPAddress, PrefixLength | Format-Table -AutoSize | Out-String -Width 120
"Listening TCP ports: " + @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue).Count
"##,
        ),
        (
            "Disks",
            r##"
Get-CimInstance Win32_LogicalDisk | Select-Object DeviceID, @{n='SizeGB';e={ if ($_.Size) { [math]::Round($_.Size / 1GB, 2) } else { 0 } }}, @{n='FreeGB';e={ if ($_.FreeSpace) { [math]::Round($_.FreeSpace / 1GB, 2) } else { 0 } }}, VolumeName | Format-Table -AutoSize | Out-String -Width 160
"##,
        ),
        (
            "Recent errors",
            r##"
try {
  $errs = @(Get-WinEvent -FilterHashtable @{LogName='System'; Level=1,2; StartTime=(Get-Date).AddDays(-7)} -MaxEvents 5 -ErrorAction Stop)
  if ($errs.Count -eq 0) { "No critical/error system events in the last 7 days." } else {
    $errs | Select-Object TimeCreated, Id, ProviderName, @{n='Message';e={ ($_.Message -split "`r?`n")[0] }} | Format-Table -AutoSize | Out-String -Width 200
  }
} catch { "Event log unavailable: " + $_.Exception.Message }
"##,
        ),
    ];
    for (title, script) in sections {
        report.push_str(title);
        report.push('\n');
        report.push_str(&"-".repeat(title.len()));
        report.push('\n');
        match util::powershell(script) {
            Ok(out) => report.push_str(out.trim()),
            Err(e) => report.push_str(&format!("(collection failed: {})", e)),
        }
        report.push_str("\n\n");
    }
    let path = match custom {
        Some(raw) => {
            let p = util::resolve_path(&shell.cwd, &raw);
            if let Some(parent) = p.parent() {
                util::ensure_dir(parent)?;
            }
            p
        }
        None => {
            util::ensure_dir(&util::reports_dir())?;
            util::reports_dir().join(format!("diagnostic-{}.txt", util::compact_timestamp()))
        }
    };
    fs::write(&path, &report).map_err(|e| format!("Failed to save report: {}", e))?;
    print!("{}", report);
    println!("Report saved: {}", path.display());
    Ok(())
}

fn c_tempcheck(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    let mut roots: Vec<PathBuf> = Vec::new();
    let push_unique = |roots: &mut Vec<PathBuf>, p: PathBuf| {
        if p.is_dir()
            && !roots
                .iter()
                .any(|r| r.to_string_lossy().eq_ignore_ascii_case(&p.to_string_lossy()))
        {
            roots.push(p);
        }
    };
    for var in ["TEMP", "TMP"] {
        if let Ok(v) = std::env::var(var) {
            push_unique(&mut roots, PathBuf::from(v));
        }
    }
    if let Ok(sysroot) = std::env::var("SystemRoot") {
        push_unique(&mut roots, PathBuf::from(sysroot).join("Temp"));
    }
    let apex_tmp = util::data_dir().join("tmp");
    push_unique(&mut roots, apex_tmp);
    if roots.is_empty() {
        return Err("No temporary directories found.".into());
    }
    let now = util::now_unix();
    println!("Temporary storage inspection");
    println!("----------------------------");
    for root in &roots {
        let files = util::walk_files(root, 50_000);
        let mut total = 0u64;
        let mut old = 0u64;
        let mut old_bytes = 0u64;
        let mut largest: Vec<(u64, PathBuf)> = Vec::new();
        for f in &files {
            if let Ok(m) = fs::metadata(f) {
                total += m.len();
                let age_days = m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| now.saturating_sub(d.as_secs()) / 86_400)
                    .unwrap_or(0);
                if age_days >= 7 {
                    old += 1;
                    old_bytes += m.len();
                }
                largest.push((m.len(), f.clone()));
            }
        }
        largest.sort_by(|a, b| b.0.cmp(&a.0));
        println!("{}", root.display());
        println!(
            "  Files: {}{} | Size: {} | Older than 7 days: {} ({})",
            files.len(),
            if files.len() >= 50_000 { "+" } else { "" },
            util::human_size(total),
            old,
            util::human_size(old_bytes)
        );
        for (size, path) in largest.iter().take(3) {
            let shown = path.strip_prefix(root).unwrap_or(path);
            println!("  largest: {:>10}  {}", util::human_size(*size), shown.display());
        }
    }
    println!();
    println!("Note: tempcheck only reads metadata and does not delete files.");
    Ok(())
}

fn c_resourceview(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
$now = Get-Date
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$memPct = if ($os.TotalVisibleMemorySize -gt 0) { [math]::Round((($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / $os.TotalVisibleMemorySize) * 100, 1) } else { 0 }
$cpuLoads = @(Get-CimInstance Win32_Processor | ForEach-Object { [int]$_.LoadPercentage })
$cpuAvg = if ($cpuLoads.Count -gt 0) { [math]::Round(($cpuLoads | Measure-Object -Average).Average, 1) } else { 0 }
"System resources at " + $now.ToString('yyyy-MM-dd HH:mm:ss')
"CPU load: " + $cpuAvg + "% | Memory load: " + $memPct + "% (" + [math]::Round($os.FreePhysicalMemory / 1MB, 2) + " GB free of " + [math]::Round($os.TotalVisibleMemorySize / 1MB, 2) + " GB)"
$procs = @(Get-Process -ErrorAction SilentlyContinue)
$threadTotal = ($procs | ForEach-Object { $_.Threads.Count } | Measure-Object -Sum).Sum
$handleTotal = ($procs | ForEach-Object { $_.HandleCount } | Measure-Object -Sum).Sum
"Processes: " + $procs.Count + " | Threads: " + $threadTotal + " | Handles: " + $handleTotal
"Top processes by CPU time:"
$procs | Sort-Object CPU -Descending | Select-Object -First 6 Name, Id, @{n='CPUs';e={[math]::Round($_.CPU, 1)}}, @{n='MemMB';e={[math]::Round($_.WS / 1MB, 1)}} | Format-Table -AutoSize | Out-String -Width 120
"Top processes by memory:"
$procs | Sort-Object WS -Descending | Select-Object -First 6 Name, Id, @{n='CPUs';e={[math]::Round($_.CPU, 1)}}, @{n='MemMB';e={[math]::Round($_.WS / 1MB, 1)}} | Format-Table -AutoSize | Out-String -Width 120
"Logical processors: " + $cs.NumberOfLogicalProcessors + " | System uptime: " + ((Get-Date) - $os.LastBootUpTime).ToString()
"##)
}

fn c_bootinfo(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
$os = Get-CimInstance Win32_OperatingSystem
$bios = Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue
"Boot information"
"----------------"
"Last boot: " + $os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm:ss')
"Current time: " + (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
"Uptime: " + ((Get-Date) - $os.LastBootUpTime).ToString()
"Boot state: " + $os.BootDevice + " | System drive: " + $os.SystemDrive
$cs = Get-CimInstance Win32_ComputerSystem
"Bootup state: " + $cs.BootupState
if ($bios) {
  "BIOS: " + $bios.Manufacturer + " " + $bios.SMBIOSBIOSVersion + " (" + $bios.ReleaseDate.ToString('yyyy-MM-dd') + ")"
}
"OS install date: " + $os.InstallDate.ToString('yyyy-MM-dd HH:mm:ss')
$pwr = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -ErrorAction SilentlyContinue
if ($pwr) {
  $hib = $pwr.HiberbootEnabled
  "Fast startup (hiberboot): " + $(if ($hib -eq 1) { 'enabled' } else { 'disabled' })
}
$pending = @()
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pending += 'CBS' }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pending += 'Windows Update' }
"Pending reboot markers: " + $(if ($pending.Count -eq 0) { 'none' } else { $pending -join ', ' })
"##)
}

fn c_clockcheck(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
$now = Get-Date
"Clock check"
"-----------"
"Local time: " + $now.ToString('yyyy-MM-dd HH:mm:ss')
"UTC time: " + $now.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')
$tz = [TimeZoneInfo]::Local
"Time zone: " + $tz.Id + " (" + $tz.DisplayName + ")"
"UTC offset: " + $tz.GetUtcOffset($now).ToString()
"Daylight saving: " + $tz.IsDaylightSavingTime($now)
"Unix time: " + [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$svc = Get-Service w32time -ErrorAction SilentlyContinue
if ($svc) {
  "Windows Time service: " + $svc.Status + " / start type " + $svc.StartType
  try {
    $status = (w32tm /query /status 2>$null | Out-String)
    foreach ($line in ($status -split "`r?`n")) {
      if ($line -match '^\s*(Source|Last Successful Sync Time|Poll Interval)\s*:') { $line.Trim() }
    }
  } catch { "Time sync details unavailable." }
} else {
  "Windows Time service: not installed"
}
"##)
}

fn c_healthreport(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let script = r##"
$os = Get-CimInstance Win32_OperatingSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$memPct = if ($os.TotalVisibleMemorySize -gt 0) { [math]::Round((($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / $os.TotalVisibleMemorySize) * 100, 1) } else { 0 }
$sys = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$env:SystemDrive'"
$freePct = if ($sys -and $sys.Size -gt 0) { [math]::Round(($sys.FreeSpace / $sys.Size) * 100, 1) } else { -1 }
"CPU_LOAD=" + [int]$cpu.LoadPercentage
"MEM_LOAD=" + $memPct
"FREE_PCT=" + $freePct
"FREE_GB=" + $(if ($sys -and $sys.FreeSpace) { [math]::Round($sys.FreeSpace / 1GB, 2) } else { 0 })
"PROCS=" + @(Get-Process -ErrorAction SilentlyContinue).Count
"UPTIME=" + ((Get-Date) - $os.LastBootUpTime).ToString()
"##;
    let out = util::powershell(script)?;
    let mut map: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    for line in out.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    let getf = |k: &str| -> f64 { map.get(k).and_then(|v| v.trim().parse().ok()).unwrap_or(0.0) };
    let cpu = getf("CPU_LOAD");
    let mem = getf("MEM_LOAD");
    let free_pct = getf("FREE_PCT");
    let free_gb = getf("FREE_GB");
    let procs = map.get("PROCS").cloned().unwrap_or_else(|| "?".into());
    let uptime = map.get("UPTIME").cloned().unwrap_or_else(|| "?".into());
    let mut score = 100i32;
    let mut findings: Vec<String> = Vec::new();
    if cpu >= 90.0 {
        score -= 25;
        findings.push("CPU load is very high (90%+).".into());
    } else if cpu >= 75.0 {
        score -= 10;
        findings.push("CPU load is elevated (75%+).".into());
    }
    if mem >= 90.0 {
        score -= 25;
        findings.push("Memory load is very high (90%+).".into());
    } else if mem >= 75.0 {
        score -= 10;
        findings.push("Memory load is elevated (75%+).".into());
    }
    if free_pct >= 0.0 {
        if free_pct < 10.0 {
            score -= 25;
            findings.push("System drive free space is below 10%.".into());
        } else if free_pct < 20.0 {
            score -= 10;
            findings.push("System drive free space is below 20%.".into());
        }
    }
    let score = score.max(0);
    let status = if score >= 90 {
        "healthy"
    } else if score >= 70 {
        "attention"
    } else {
        "degraded"
    };
    let mut report = String::new();
    report.push_str("APex Health Report\n");
    report.push_str("==================\n");
    report.push_str(&format!("Generated: {}\n", util::format_time(util::now_unix())));
    report.push_str(&format!("User: {} ({})\n", shell.user, shell.access));
    report.push_str(&format!("Host: {}\n\n", std::env::var("COMPUTERNAME").unwrap_or_else(|_| "unknown".into())));
    report.push_str(&format!("Overall status: {} (score {}/100)\n\n", status, score));
    report.push_str("Metrics\n-------\n");
    report.push_str(&format!("CPU load:        {}%\n", cpu));
    report.push_str(&format!("Memory load:     {}%\n", mem));
    if free_pct >= 0.0 {
        report.push_str(&format!("System drive:    {} GB free ({}%)\n", free_gb, free_pct));
    } else {
        report.push_str("System drive:    n/a\n");
    }
    report.push_str(&format!("Processes:       {}\n", procs));
    report.push_str(&format!("Uptime:          {}\n\n", uptime));
    report.push_str("Findings\n--------\n");
    if findings.is_empty() {
        report.push_str("No resource concerns detected.\n");
    } else {
        for f in &findings {
            report.push_str(&format!("- {}\n", f));
        }
    }
    let path = match flag_value(args, "--output") {
        Some(raw) => {
            let p = util::resolve_path(&shell.cwd, &raw);
            if let Some(parent) = p.parent() {
                util::ensure_dir(parent)?;
            }
            p
        }
        None => {
            util::ensure_dir(&util::reports_dir())?;
            util::reports_dir().join(format!("health-{}.txt", util::compact_timestamp()))
        }
    };
    fs::write(&path, &report).map_err(|e| format!("Failed to save health report: {}", e))?;
    print!("{}", report);
    println!();
    println!("Health report saved: {}", path.display());
    Ok(())
}

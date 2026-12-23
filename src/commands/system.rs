

use crate::commands::{cmd, cmd_aliases, fill_template, flag_value, first_positional, has_flag, parse_usize};
use crate::shell::{CommandSpec, Shell};
use crate::state::Access;
use crate::util;

pub fn commands() -> Vec<CommandSpec> {
    vec![
        cmd("sysinfo", "sysinfo", "Display system information", "System Intelligence", Access::User, c_sysinfo),
        cmd("syshealth", "syshealth", "Check system health", "System Intelligence", Access::User, c_syshealth),
        cmd("procview", "procview [count | --all]", "View running processes", "System Intelligence", Access::User, c_procview),
        cmd("memmap", "memmap", "Display memory usage", "System Intelligence", Access::User, c_memmap),
        cmd("envscan", "envscan [filter] [--raw]", "Inspect environment variables", "System Intelligence", Access::User, c_envscan),
        cmd("drivers", "drivers [filter] [--all]", "List installed drivers", "System Intelligence", Access::Admin, c_drivers),
        cmd("services", "services [filter]", "List system services", "System Intelligence", Access::Admin, c_services),
        cmd("uptime", "uptime", "Display system uptime", "System Intelligence", Access::User, c_uptime),
        cmd("diskinfo", "diskinfo", "Display disk information", "System Intelligence", Access::User, c_diskinfo),
        cmd("hardware", "hardware", "Display hardware details", "System Intelligence", Access::User, c_hardware),
        cmd_aliases("device", &["devices"], "device --list [--type <class>] [--all]", "Inventory connected devices (read-only)", "System Intelligence", Access::User, c_device),
    ]
}

fn c_sysinfo(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$boot = $os.LastBootUpTime
"OS: " + $os.Caption + " (Build " + $os.BuildNumber + ")"
"Version: " + $os.Version
"Architecture: " + $os.OSArchitecture
"Hostname: " + $env:COMPUTERNAME
"User: " + $env:USERNAME
"Domain/Workgroup: " + $cs.Domain
"Manufacturer: " + $cs.Manufacturer
"Model: " + $cs.Model
"CPU: " + ($cpu.Name -replace '\s+', ' ')
"Logical processors: " + $cs.NumberOfLogicalProcessors
"Total memory: " + [math]::Round($cs.TotalPhysicalMemory / 1GB, 2) + " GB"
"Boot time: " + $boot.ToString("yyyy-MM-dd HH:mm:ss")
"Uptime: " + ((Get-Date) - $boot).ToString()
"PowerShell: " + $PSVersionTable.PSVersion.ToString()
"##)
}

fn c_syshealth(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
$os = Get-CimInstance Win32_OperatingSystem
$memUsed = [math]::Round((($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / $os.TotalVisibleMemorySize) * 100, 1)
$cpuLoad = (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average
$sysDrive = $env:SystemDrive
$disk = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$sysDrive'"
$diskFreePct = 0
if ($disk -and $disk.Size -gt 0) { $diskFreePct = [math]::Round(($disk.FreeSpace / $disk.Size) * 100, 1) }
"Memory load: $memUsed% [" + $(if ($memUsed -lt 85) { 'OK' } elseif ($memUsed -lt 95) { 'WARN' } else { 'FAIL' }) + "]"
"CPU load: $cpuLoad% [" + $(if ($cpuLoad -lt 85) { 'OK' } elseif ($cpuLoad -lt 95) { 'WARN' } else { 'FAIL' }) + "]"
"System drive ($sysDrive) free: " + [math]::Round($disk.FreeSpace / 1GB, 2) + " GB ($diskFreePct%) [" + $(if ($diskFreePct -gt 15) { 'OK' } elseif ($diskFreePct -gt 5) { 'WARN' } else { 'FAIL' }) + "]"
$pending = @()
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pending += 'CBS' }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\WindowsUpdate\Auto Update\RebootRequired') { $pending += 'WindowsUpdate' }
if ($pending.Count -eq 0) { $pending = @('none') }
"Pending reboot: " + ($pending -join ', ')
"Health: " + $(if ($memUsed -lt 85 -and $cpuLoad -lt 85 -and $diskFreePct -gt 15) { 'OK' } else { 'WARN' })
"##)
}

fn c_procview(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let mut count = 25usize;
    if has_flag(args, "--all") {
        count = 10000;
    } else if let Some(pos) = crate::commands::first_positional(args, &[]) {
        count = parse_usize(&pos)?.clamp(1, 10000);
    }
    let script = format!(
        r##"
$n = {}
$procs = Get-Process | Sort-Object WS -Descending | Select-Object -First $n
"Processes: " + @(Get-Process).Count + " total, showing " + @($procs).Count
$procs | Select-Object Id, ProcessName, @{{n='MemMB';e={{[math]::Round($_.WS / 1MB, 1)}}}}, @{{n='CPUsec';e={{ if ($_.CPU) {{ [math]::Round($_.CPU, 1) }} else {{ 0 }} }}}}, @{{n='Threads';e={{$_.Threads.Count}}}} | Format-Table -AutoSize | Out-String -Width 200
"##,
        count
    );
    util::ps_print(&script)
}

fn c_memmap(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
$os = Get-CimInstance Win32_OperatingSystem
$total = [math]::Round($os.TotalVisibleMemorySize / 1MB, 2)
$free = [math]::Round($os.FreePhysicalMemory / 1MB, 2)
$used = [math]::Round($total - $free, 2)
$pct = if ($total -gt 0) { [math]::Round(($used / $total) * 100, 1) } else { 0 }
"Total physical: $total GB"
"Available: $free GB"
"Used: $used GB ($pct%)"
"Commit limit: " + [math]::Round($os.TotalVirtualMemorySize / 1MB, 2) + " GB"
"Commit free: " + [math]::Round($os.FreeVirtualMemory / 1MB, 2) + " GB"
""
"Top processes by memory:"
Get-Process | Sort-Object WS -Descending | Select-Object -First 10 @{n='PID';e={$_.Id}}, ProcessName, @{n='MemMB';e={[math]::Round($_.WS / 1MB, 1)}} | Format-Table -AutoSize | Out-String -Width 160
"##)
}

fn is_sensitive_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    ["KEY", "TOKEN", "SECRET", "PASS", "PWD", "CRED", "AUTH", "API"]
        .iter()
        .any(|w| upper.contains(w))
}

fn c_envscan(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let raw = has_flag(args, "--raw");
    let filter = first_positional(args, &[]).unwrap_or_default().to_ascii_uppercase();
    let mut vars: Vec<(String, String)> = std::env::vars().collect();
    vars.sort_by(|a, b| a.0.to_ascii_uppercase().cmp(&b.0.to_ascii_uppercase()));
    let mut shown = 0usize;
    for (k, v) in &vars {
        if !filter.is_empty() && !k.to_ascii_uppercase().contains(&filter) {
            continue;
        }
        let display = if !raw && is_sensitive_key(k) && !v.is_empty() {
            if v.chars().count() <= 4 {
                "****".to_string()
            } else {
                let prefix: String = v.chars().take(4).collect();
                format!("{}****", prefix)
            }
        } else {
            util::truncate_chars(v, 600)
        };
        println!("{}={}", k, display);
        shown += 1;
    }
    println!();
    println!(
        "Variables shown: {} of {} ({}).",
        shown,
        vars.len(),
        if raw { "raw mode" } else { "sensitive values masked; use --raw to reveal" }
    );
    Ok(())
}

fn c_drivers(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let all = has_flag(args, "--all");
    let filter = first_positional(args, &[]).unwrap_or_default();
    let script = format!(
        r##"
$f = {}
$all = {}
$d = Get-CimInstance Win32_PnPSignedDriver | Where-Object {{ $_.DeviceName }}
if ($f) {{ $d = $d | Where-Object {{ $_.DeviceName -like "*$f*" -or $_.DriverProviderName -like "*$f*" }} }}
$total = @($d).Count
"Driver records: $total"
if (-not $all) {{ $d = $d | Select-Object -First 80 }}
$d | Sort-Object DeviceName | Select-Object DeviceName, DriverVersion, DriverProviderName, IsSigned | Format-Table -AutoSize | Out-String -Width 220
"##,
        util::ps_quote(&filter),
        if all { "$true" } else { "$false" }
    );
    util::ps_print(&script)?;
    if !all {
        println!("(showing up to 80 records; use --all for the full list)");
    }
    Ok(())
}

fn c_services(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let filter = first_positional(args, &[]).unwrap_or_default();
    let script = format!(
        r##"
$f = {}
$svc = Get-CimInstance Win32_Service
if ($f) {{ $svc = $svc | Where-Object {{ $_.Name -like "*$f*" -or $_.DisplayName -like "*$f*" }} }}
$svc = @($svc)
"Services: " + $svc.Count + " (running: " + @($svc | Where-Object {{ $_.State -eq 'Running' }}).Count + ", stopped: " + @($svc | Where-Object {{ $_.State -eq 'Stopped' }}).Count + ")"
$svc | Sort-Object Name | Select-Object Name, State, StartMode, StartName, DisplayName | Format-Table -AutoSize | Out-String -Width 220
"##,
        util::ps_quote(&filter)
    );
    util::ps_print(&script)
}

fn c_uptime(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
$os = Get-CimInstance Win32_OperatingSystem
$boot = $os.LastBootUpTime
"Boot time: " + $boot.ToString("yyyy-MM-dd HH:mm:ss")
"Uptime: " + ((Get-Date) - $boot).ToString()
"##)
}

fn c_diskinfo(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
"Logical disks:"
Get-CimInstance Win32_LogicalDisk | Select-Object DeviceID, @{n='Type';e={switch ($_.DriveType) { 2 {'Removable'} 3 {'Fixed'} 4 {'Network'} 5 {'CD-ROM'} 6 {'RAM'} default {'Other'} }}}, FileSystem, @{n='SizeGB';e={ if ($_.Size) { [math]::Round($_.Size / 1GB, 2) } else { 0 } }}, @{n='FreeGB';e={ if ($_.FreeSpace) { [math]::Round($_.FreeSpace / 1GB, 2) } else { 0 } }}, VolumeName | Format-Table -AutoSize | Out-String -Width 180
"Physical disks:"
Get-CimInstance Win32_DiskDrive | Select-Object Index, Model, @{n='SizeGB';e={ if ($_.Size) { [math]::Round($_.Size / 1GB, 2) } else { 0 } }}, InterfaceType, MediaType | Format-Table -AutoSize | Out-String -Width 200
"##)
}

fn c_hardware(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
$cs = Get-CimInstance Win32_ComputerSystem
$bios = Get-CimInstance Win32_BIOS
$bb = Get-CimInstance Win32_BaseBoard
"System: " + $cs.Manufacturer + " " + $cs.Model
"Motherboard: " + $bb.Manufacturer + " " + $bb.Product
"BIOS: " + $bios.Manufacturer + " " + $bios.SMBIOSBIOSVersion + " (" + $bios.ReleaseDate + ")"
""
"CPUs:"
Get-CimInstance Win32_Processor | Select-Object Name, NumberOfCores, NumberOfLogicalProcessors, MaxClockSpeed | Format-Table -AutoSize | Out-String -Width 160
"Memory modules:"
Get-CimInstance Win32_PhysicalMemory | Select-Object @{n='CapacityGB';e={[math]::Round($_.Capacity / 1GB, 1)}}, Speed, Manufacturer, PartNumber | Format-Table -AutoSize | Out-String -Width 160
"Graphics:"
Get-CimInstance Win32_VideoController | Select-Object Name, @{n='VRAM_MB';e={ if ($_.AdapterRAM) { [math]::Round($_.AdapterRAM / 1MB, 0) } else { 0 } }} | Format-Table -AutoSize | Out-String -Width 160
"##)
}

pub fn c_device(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    if has_flag(args, "--crack") || has_flag(args, "--control") || has_flag(args, "--pair") {
        println!("Device control is not available. APex Device is a read-only inventory command.");
        println!("Usage: device --list [--type <class>] [--all]");
        return Ok(());
    }
    let kind = flag_value(args, "--type")
        .unwrap_or_default()
        .trim_start_matches('-')
        .to_ascii_lowercase();
    let all = has_flag(args, "--all");
    let limit = if all { 500 } else { 60 };
    let script = fill_template(
        r##"
$type = __TYPE__
$limit = __LIMIT__
$classes = @{
  printer = @('Printer', 'PrintQueue')
  print = @('Printer', 'PrintQueue')
  headphone = @('AudioEndpoint', 'MEDIA')
  headphones = @('AudioEndpoint', 'MEDIA')
  audio = @('AudioEndpoint', 'MEDIA')
  speaker = @('AudioEndpoint', 'MEDIA')
  headset = @('AudioEndpoint', 'MEDIA')
  airpods = @('AudioEndpoint', 'MEDIA', 'Bluetooth')
  earbuds = @('AudioEndpoint', 'MEDIA', 'Bluetooth')
  microphone = @('AudioEndpoint')
  mic = @('AudioEndpoint')
  keyboard = @('Keyboard')
  mouse = @('Mouse')
  camera = @('Camera', 'Image')
  webcam = @('Camera', 'Image')
  bluetooth = @('Bluetooth')
  usb = @('USB')
  network = @('Net')
  display = @('Monitor', 'Display')
  monitor = @('Monitor', 'Display')
  storage = @('DiskDrive', 'Volume', 'USB')
  disk = @('DiskDrive', 'Volume')
  battery = @('Battery')
  scanner = @('Image')
}
$devices = @(Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue)
if (@($devices).Count -eq 0) {
  $devices = @(Get-CimInstance Win32_PnPEntity -ErrorAction SilentlyContinue | ForEach-Object {
    [pscustomobject]@{
      Status = 'Present'
      Class = $_.PNPClass
      FriendlyName = $_.Name
      Manufacturer = $_.Manufacturer
      InstanceId = $_.PNPDeviceID
    }
  })
}
if ($type) {
  $wanted = $classes[$type]
  if ($wanted) {
    $devices = @($devices | Where-Object { $_.Class -in $wanted -or ($_.FriendlyName -and $_.FriendlyName -match [regex]::Escape($type)) })
  } else {
    $devices = @($devices | Where-Object { $_.Class -like "*$type*" -or $_.FriendlyName -like "*$type*" -or $_.Manufacturer -like "*$type*" })
  }
}
$total = @($devices).Count
"Connected devices: $total" + $(if ($type) { " (filter: $type)" } else { "" })
if ($total -eq 0) {
  "No matching devices are present."
} else {
  $devices | Sort-Object Class, FriendlyName | Select-Object -First $limit Class, Status, FriendlyName, Manufacturer, InstanceId | Format-Table -AutoSize | Out-String -Width 240
  if ($total -gt $limit) { "Showing $limit of $total. Use --all for the full list." }
}
if ($type -eq 'printer' -or $type -eq 'print') {
  $printers = @(Get-Printer -ErrorAction SilentlyContinue)
  if ($printers.Count -gt 0) {
    ""
    "Print queues: " + $printers.Count
    $printers | Select-Object Name, DriverName, PortName, @{Name='Connection';Expression={
      $port = $_.PortName
      if ($port -match '^(USB|DOT4|LPT|COM)') { 'Wired' }
      elseif ($port -match '^(WSD|IP_|EPDA|TCP|\\\\|https?://)') { 'Network' }
      elseif ($port -match '^(PORTPROMPT|FILE|SHRFAX|NUL)') { 'Virtual' }
      else { 'Other' }
    }}, Shared, Published | Format-Table -AutoSize | Out-String -Width 210
    "Connection is inferred from the print port. Windows does not report wireless vs. Ethernet for a queue."
  }
}
"##,
        &[("__TYPE__", &util::ps_quote(&kind)), ("__LIMIT__", &limit.to_string())],
    );
    util::ps_print(&script)?;
    println!();
    println!("Read-only inventory. No devices were paired, controlled, or modified.");
    Ok(())
}

#[allow(dead_code)]
fn unused_flag_helper(args: &[String]) -> Option<String> {
    flag_value(args, "--unused")
}

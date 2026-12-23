





use std::path::PathBuf;

use crate::commands::{cmd, fill_template, flag_value, has_flag};
use crate::json::Json;
use crate::shell::{CommandSpec, Shell};
use crate::state::Access;
use crate::util;

pub fn commands() -> Vec<CommandSpec> {
    vec![cmd(
        "devreport",
        "devreport [--type <class>] [--all] [--events] [--json] [--out <file>] [--save] [--limit <n>]",
        "Generate a local device diagnostic report",
        "Diagnostics",
        Access::User,
        c_devreport,
    )]
}

pub fn c_devreport(_shell: &mut Shell, args: &[String]) -> Result<(), String> {
    if has_flag(args, "--help") || has_flag(args, "-h") {
        print_usage();
        return Ok(());
    }
    let kind = flag_value(args, "--type").unwrap_or_default();
    let all = has_flag(args, "--all");
    let events = has_flag(args, "--events");
    let json = has_flag(args, "--json");
    let out = flag_value(args, "--out");
    let save = has_flag(args, "--save");
    let limit = flag_value(args, "--limit")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(if all { 500 } else { 100 })
        .clamp(10, 500);

    let script = fill_template(
        r##"
$ErrorActionPreference = 'SilentlyContinue'
$type = __TYPE__
$includeAll = __ALL__
$includeEvents = __EVENTS__
$limit = __LIMIT__
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$bios = Get-CimInstance Win32_BIOS
$devices = @(Get-PnpDevice -PresentOnly)
$aliases = @{
  printer = 'PrintQueue'; print = 'PrintQueue'
  audio = 'AudioEndpoint'; headphone = 'AudioEndpoint'; headphones = 'AudioEndpoint'
  headset = 'AudioEndpoint'; speaker = 'AudioEndpoint'; microphone = 'AudioEndpoint'
  keyboard = 'Keyboard'; mouse = 'Mouse'
  camera = 'Camera'; webcam = 'Image'; scanner = 'Image'
  bluetooth = 'Bluetooth'; usb = 'USB'; network = 'Net'
  display = 'Monitor'; monitor = 'Monitor'
  storage = 'DiskDrive'; disk = 'DiskDrive'; battery = 'Battery'
}
$wanted = $aliases[$type.ToLower()]
if ($wanted) {
  $devices = @($devices | Where-Object {
    $_.Class -eq $wanted -or $_.FriendlyName -like "*$type*"
  })
} elseif ($type) {
  $devices = @($devices | Where-Object {
    $_.Class -like "*$type*" -or $_.FriendlyName -like "*$type*" -or $_.Manufacturer -like "*$type*"
  })
}
$problems = @($devices | Where-Object {
  $_.Status -ne 'OK' -or ($_.Problem -ne $null -and $_.Problem -ne 0)
})
$printers = @(Get-Printer)
$disks = @(Get-PhysicalDisk)
$volumes = @(Get-Volume | Where-Object { $_.DriveLetter })
$batteries = @(Get-CimInstance Win32_Battery)
$classes = @($devices | Group-Object Class | Sort-Object Count -Descending)
$events = @()
if ($includeEvents) {
  $events = @(Get-WinEvent -FilterHashtable @{
    LogName = 'System'
    ProviderName = 'Microsoft-Windows-Kernel-PnP'
    StartTime = (Get-Date).AddDays(-7)
  } -MaxEvents 20)
}
$report = [ordered]@{
  schema = 'apex.devreport/1'
  generated = (Get-Date).ToString('o')
  computer = $env:COMPUTERNAME
  filter = $type
  os = [ordered]@{
    caption = [string]$os.Caption
    version = [string]$os.Version
    build = [string]$os.BuildNumber
    arch = [string]$os.OSArchitecture
    installed = if ($os.InstallDate) { $os.InstallDate.ToString('o') } else { '' }
    lastBoot = if ($os.LastBootUpTime) { $os.LastBootUpTime.ToString('o') } else { '' }
  }
  hardware = [ordered]@{
    manufacturer = [string]$cs.Manufacturer
    model = [string]$cs.Model
    cpu = [string]$cpu.Name
    cores = [int]$cpu.NumberOfCores
    logical = [int]$cpu.NumberOfLogicalProcessors
    memoryGB = if ($cs.TotalPhysicalMemory) { [math]::Round($cs.TotalPhysicalMemory / 1GB, 1) } else { 0 }
    bios = [string]$bios.SMBIOSBIOSVersion
  }
  summary = [ordered]@{
    devices = @($devices).Count
    problems = @($problems).Count
    printers = @($printers).Count
    disks = @($disks).Count
    volumes = @($volumes).Count
    batteries = @($batteries).Count
  }
  problems = @($problems | Select-Object -First $limit | ForEach-Object {
    [ordered]@{
      class = [string]$_.Class
      name = [string]$_.FriendlyName
      status = [string]$_.Status
      problem = [int]$_.Problem
      instance = [string]$_.InstanceId
    }
  })
  printers = @($printers | ForEach-Object {
    $p = $_
    $jobs = -1
    try { $jobs = @(Get-PrintJob -PrinterName $p.Name -ErrorAction Stop).Count } catch { $jobs = -1 }
    [ordered]@{
      name = [string]$p.Name
      driver = [string]$p.DriverName
      port = [string]$p.PortName
      shared = [bool]$p.Shared
      published = [bool]$p.Published
      status = [string]$p.PrinterStatus
      jobs = $jobs
    }
  })
  disks = @($disks | ForEach-Object {
    [ordered]@{
      name = [string]$_.FriendlyName
      media = [string]$_.MediaType
      health = [string]$_.HealthStatus
      operational = [string]$_.OperationalStatus
      sizeGB = if ($_.Size) { [math]::Round($_.Size / 1GB, 1) } else { 0 }
    }
  })
  volumes = @($volumes | ForEach-Object {
    [ordered]@{
      drive = [string]$_.DriveLetter
      label = [string]$_.FileSystemLabel
      fs = [string]$_.FileSystem
      health = [string]$_.HealthStatus
      sizeGB = if ($_.Size) { [math]::Round($_.Size / 1GB, 1) } else { 0 }
      freeGB = if ($_.SizeRemaining) { [math]::Round($_.SizeRemaining / 1GB, 1) } else { 0 }
    }
  })
  batteries = @($batteries | ForEach-Object {
    [ordered]@{
      name = [string]$_.Name
      status = [string]$_.Status
      charge = [int]$_.EstimatedChargeRemaining
      design = [int]$_.DesignCapacity
      full = [int]$_.FullChargeCapacity
    }
  })
  classes = @($classes | ForEach-Object {
    [ordered]@{ class = [string]$_.Name; count = [int]$_.Count }
  })
  events = @($events | ForEach-Object {
    [ordered]@{
      time = if ($_.TimeCreated) { $_.TimeCreated.ToString('o') } else { '' }
      id = [int]$_.Id
      level = [string]$_.LevelDisplayName
      message = [string]$_.Message
    }
  })
  devices = if ($includeAll -or $type) {
    @($devices | Select-Object -First $limit | ForEach-Object {
      [ordered]@{
        class = [string]$_.Class
        name = [string]$_.FriendlyName
        status = [string]$_.Status
        problem = [int]$_.Problem
        instance = [string]$_.InstanceId
      }
    })
  } else { @() }
}
$report | ConvertTo-Json -Depth 8 -Compress
"##,
        &[
            ("__TYPE__", &util::ps_quote(&kind)),
            ("__ALL__", if all { "$true" } else { "$false" }),
            ("__EVENTS__", if events { "$true" } else { "$false" }),
            ("__LIMIT__", &limit.to_string()),
        ],
    );
    let raw = util::powershell(&script)?;
    let report = Json::parse(raw.trim())
        .map_err(|e| format!("Could not parse the device report: {}", e))?;
    let content = if json {
        report.pretty()
    } else {
        render_text(&report)
    };

    let path = if let Some(out) = out {
        Some(report_path(&out, json))
    } else if save {
        let name = format!(
            "device-report-{}.{}",
            util::compact_timestamp(),
            if json { "json" } else { "txt" }
        );
        Some(util::reports_dir().join(name))
    } else {
        None
    };
    if let Some(path) = &path {
        if let Some(parent) = path.parent() {
            util::ensure_dir(parent)?;
        }
        util::write_atomic(path, &content)?;
    }

    println!("{}", content);
    if let Some(path) = path {
        println!();
        println!("Report written: {}", path.display());
    }
    println!();
    println!("Read-only report. No device was paired, controlled, or modified.");
    Ok(())
}

fn report_path(out: &str, json: bool) -> PathBuf {
    let path = util::resolve_path(&std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")), out);
    if path.is_dir() {
        return path.join(format!(
            "device-report-{}.{}",
            util::compact_timestamp(),
            if json { "json" } else { "txt" }
        ));
    }
    path
}

fn print_usage() {
    println!("Usage: devreport [--type <class>] [--all] [--events] [--json] [--out <file>] [--save] [--limit <n>]");
    println!();
    println!("  --type <class>  Filter present devices by class or name (printer, audio, usb, ...)");
    println!("  --all           Include every present device in the report (up to --limit)");
    println!("  --events        Include recent Kernel-PnP events from the System log");
    println!("  --json          Print JSON instead of the readable report");
    println!("  --out <file>    Write the report to a specific file");
    println!("  --save          Write to the APex reports directory");
    println!("  --limit <n>     Maximum devices and problem rows (10-500, default 100)");
    println!();
    println!("The report is read-only: devices are inventoried, never controlled.");
}

fn render_text(report: &Json) -> String {
    let mut out = String::new();
    let os = report.get("os").unwrap_or(&Json::Null);
    let hardware = report.get("hardware").unwrap_or(&Json::Null);
    let summary = report.get("summary").unwrap_or(&Json::Null);

    out.push_str("APex device diagnostic report\n");
    out.push_str(&format!(
        "Generated: {}\n",
        text(report, "generated")
    ));
    out.push_str(&format!(
        "Computer:  {}\n",
        text(report, "computer")
    ));
    out.push_str(&format!(
        "OS:        {} {} (build {})\n",
        text(os, "caption"),
        text(os, "version"),
        text(os, "build")
    ));
    out.push_str(&format!(
        "Hardware:  {} {} | {} | {} cores / {} threads | {} GB RAM\n",
        text(hardware, "manufacturer"),
        text(hardware, "model"),
        text(hardware, "cpu"),
        number(hardware, "cores"),
        number(hardware, "logical"),
        number(hardware, "memoryGB")
    ));
    let filter = text(report, "filter");
    if !filter.is_empty() {
        out.push_str(&format!("Filter:    {}\n", filter));
    }
    out.push_str(&format!(
        "Summary:   {} devices | {} problems | {} printers | {} disks | {} volumes | {} batteries\n",
        number(summary, "devices"),
        number(summary, "problems"),
        number(summary, "printers"),
        number(summary, "disks"),
        number(summary, "volumes"),
        number(summary, "batteries")
    ));

    section(&mut out, "Problem devices", report, "problems", |item| {
        format!(
            "[{}] {} ({}) — problem code {}",
            text(item, "status"),
            text(item, "name"),
            text(item, "class"),
            number(item, "problem")
        )
    });

    section(&mut out, "Printers", report, "printers", |item| {
        let jobs = number(item, "jobs");
        let jobs = if jobs == "-1" {
            "unknown".to_string()
        } else {
            jobs
        };
        format!(
            "{} | driver: {} | port: {} | status: {} | jobs: {} | shared: {}",
            text(item, "name"),
            text(item, "driver"),
            text(item, "port"),
            text(item, "status"),
            jobs,
            yes_no(item, "shared")
        )
    });

    section(&mut out, "Storage", report, "disks", |item| {
        format!(
            "{} | {} | health: {} | operational: {} | {} GB",
            text(item, "name"),
            text(item, "media"),
            text(item, "health"),
            text(item, "operational"),
            number(item, "sizeGB")
        )
    });

    section(&mut out, "Volumes", report, "volumes", |item| {
        format!(
            "{}: {} | {} | health: {} | {} GB free of {} GB",
            text(item, "drive"),
            if text(item, "label").is_empty() {
                "(no label)"
            } else {
                text(item, "label")
            },
            text(item, "fs"),
            text(item, "health"),
            number(item, "freeGB"),
            number(item, "sizeGB")
        )
    });

    section(&mut out, "Battery", report, "batteries", |item| {
        let design = number(item, "design");
        let full = number(item, "full");
        let capacity = if design == "0" && full == "0" {
            "capacity: not reported".to_string()
        } else {
            format!("design: {} | full: {}", design, full)
        };
        format!(
            "{} | status: {} | charge: {}% | {}",
            text(item, "name"),
            text(item, "status"),
            number(item, "charge"),
            capacity
        )
    });

    section(&mut out, "Recent Kernel-PnP events", report, "events", |item| {
        format!(
            "{} | {} | {} | {}",
            text(item, "time"),
            text(item, "level"),
            number(item, "id"),
            util::truncate_chars(
                &text(item, "message").replace('\r', " ").replace('\n', " "),
                140,
            )
        )
    });

    section(&mut out, "Present devices", report, "devices", |item| {
        format!(
            "[{}] {} ({}) — problem {}",
            text(item, "status"),
            text(item, "name"),
            text(item, "class"),
            number(item, "problem")
        )
    });

    if let Some(classes) = report.get("classes").and_then(Json::as_array) {
        if !classes.is_empty() {
            out.push_str("\nDevice classes\n");
            for item in classes.iter().take(16) {
                out.push_str(&format!(
                    "  {:<24} {}\n",
                    text(item, "class"),
                    number(item, "count")
                ));
            }
        }
    }

    out.push_str("\nNotes\n");
    out.push_str("  - Problem codes are Windows Device Manager codes.\n");
    out.push_str("  - Printer jobs of -1 mean the spooler did not report a count.\n");
    out.push_str("  - This report is local and read-only.\n");
    out
}

fn section<F>(out: &mut String, title: &str, report: &Json, key: &str, render: F)
where
    F: Fn(&Json) -> String,
{
    let items = report.get(key).and_then(Json::as_array);
    let count = items.map(Vec::len).unwrap_or(0);
    out.push_str(&format!("\n{} ({})\n", title, count));
    if count == 0 {
        out.push_str("  None reported.\n");
        return;
    }
    if let Some(items) = items {
        for item in items.iter().take(500) {
            out.push_str("  ");
            out.push_str(&render(item));
            out.push('\n');
        }
    }
    if count > 500 {
        out.push_str(&format!("  ... {} more not shown.\n", count - 500));
    }
}

fn text<'a>(json: &'a Json, key: &str) -> &'a str {
    json.get(key).and_then(Json::as_str).unwrap_or("")
}

fn number(json: &Json, key: &str) -> String {
    match json.get(key) {
        Some(Json::Num(value)) => value.clone(),
        Some(Json::Bool(value)) => {
            if *value {
                "1".to_string()
            } else {
                "0".to_string()
            }
        }
        _ => "0".to_string(),
    }
}

fn yes_no(json: &Json, key: &str) -> &'static str {
    match json.get(key).and_then(Json::as_bool) {
        Some(true) => "yes",
        Some(false) => "no",
        None => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_a_minimal_report() {
        let report = Json::parse(
            r#"{
              "generated": "2026-12-22T12:00:00Z",
              "computer": "LAB",
              "filter": "",
              "os": {"caption": "Windows 11", "version": "10.0", "build": "26100"},
              "hardware": {"manufacturer": "Contoso", "model": "Box", "cpu": "CPU", "cores": 8, "logical": 16, "memoryGB": 32},
              "summary": {"devices": 2, "problems": 1, "printers": 0, "disks": 0, "volumes": 0, "batteries": 0},
              "problems": [{"status": "Error", "name": "Printer", "class": "Printer", "problem": 10}],
              "printers": [], "disks": [], "volumes": [], "batteries": [], "events": [], "devices": [],
              "classes": [{"class": "Printer", "count": 2}]
            }"#,
        )
        .unwrap();
        let text = render_text(&report);
        assert!(text.contains("APex device diagnostic report"));
        assert!(text.contains("Problem devices (1)"));
        assert!(text.contains("problem code 10"));
        assert!(text.contains("Printer"));
    }
}

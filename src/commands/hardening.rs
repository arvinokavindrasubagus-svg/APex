




use std::fs;
use std::path::Path;

use crate::commands::{cmd, fill_template, first_positional};
use crate::shell::{CommandSpec, Shell};
use crate::state::Access;
use crate::util;

pub fn commands() -> Vec<CommandSpec> {
    vec![
        cmd("firewallstatus", "firewallstatus", "Show firewall profile status", "Security Hardening", Access::User, c_firewallstatus),
        cmd("firewallrules", "firewallrules [filter]", "List enabled inbound firewall allow rules", "Security Hardening", Access::User, c_firewallrules),
        cmd("defenderstatus", "defenderstatus", "Show Microsoft Defender protection status", "Security Hardening", Access::User, c_defenderstatus),
        cmd("defenderexclusions", "defenderexclusions", "List Microsoft Defender exclusions", "Security Hardening", Access::User, c_defenderexclusions),
        cmd("bitlockerstatus", "bitlockerstatus", "Show BitLocker volume encryption status", "Security Hardening", Access::User, c_bitlockerstatus),
        cmd("credguard", "credguard", "Check Credential Guard configuration", "Security Hardening", Access::User, c_credguard),
        cmd("lsaprotect", "lsaprotect", "Check LSA protection and WDigest settings", "Security Hardening", Access::User, c_lsaprotect),
        cmd("secureboot", "secureboot", "Check UEFI Secure Boot state", "Security Hardening", Access::User, c_secureboot),
        cmd("tpmstatus", "tpmstatus", "Show TPM status and version", "Security Hardening", Access::User, c_tpmstatus),
        cmd("smbconfig", "smbconfig", "Audit SMB server protocol and signing settings", "Security Hardening", Access::User, c_smbconfig),
        cmd("smbshares", "smbshares", "List SMB shares and access permissions", "Security Hardening", Access::User, c_smbshares),
        cmd("rdpconfig", "rdpconfig", "Audit Remote Desktop settings", "Security Hardening", Access::User, c_rdpconfig),
        cmd("winrmstatus", "winrmstatus", "Audit WinRM service and listeners", "Security Hardening", Access::User, c_winrmstatus),
        cmd("uacconfig", "uacconfig", "Audit User Account Control settings", "Security Hardening", Access::User, c_uacconfig),
        cmd("runkeys", "runkeys", "List registry autorun entries", "Security Hardening", Access::User, c_runkeys),
        cmd("scheduledtasks", "scheduledtasks [filter]", "List non-Microsoft scheduled tasks", "Security Hardening", Access::User, c_scheduledtasks),
        cmd("wmipersist", "wmipersist", "Check WMI event subscription persistence", "Security Hardening", Access::User, c_wmipersist),
        cmd("hostsfile", "hostsfile", "Inspect the hosts file for custom entries", "Security Hardening", Access::User, c_hostsfile),
        cmd("proxyconfig", "proxyconfig", "Show WinINet and WinHTTP proxy configuration", "Security Hardening", Access::User, c_proxyconfig),
        cmd("certstore", "certstore [store]", "List certificates in local certificate stores", "Security Hardening", Access::User, c_certstore),
        cmd("expiredcerts", "expiredcerts", "Find expired or expiring certificates", "Security Hardening", Access::User, c_expiredcerts),
        cmd("vssstatus", "vssstatus", "Check Volume Shadow Copy status", "Security Hardening", Access::User, c_vssstatus),
        cmd("eventlogconfig", "eventlogconfig", "Audit event log sizes and retention", "Security Hardening", Access::User, c_eventlogconfig),
        cmd("sysmonstatus", "sysmonstatus", "Check whether Sysmon is installed and running", "Security Hardening", Access::User, c_sysmonstatus),
        cmd("amsiproviders", "amsiproviders", "List registered AMSI providers", "Security Hardening", Access::User, c_amsiproviders),
        cmd("applockerstatus", "applockerstatus", "Check AppLocker policy and service status", "Security Hardening", Access::User, c_applockerstatus),
        cmd("wdacstatus", "wdacstatus", "Check Device Guard and WDAC policy status", "Security Hardening", Access::User, c_wdacstatus),
        cmd("exploitprotection", "exploitprotection", "Inspect system exploit protection mitigations", "Security Hardening", Access::User, c_exploitprotection),
        cmd("asrrules", "asrrules", "Show Defender attack surface reduction rules", "Security Hardening", Access::User, c_asrrules),
        cmd("llmnrstatus", "llmnrstatus", "Check LLMNR and mDNS responder settings", "Security Hardening", Access::User, c_llmnrstatus),
        cmd("ntlmstatus", "ntlmstatus", "Audit NTLM and LM authentication settings", "Security Hardening", Access::User, c_ntlmstatus),
        cmd("pslogging", "pslogging", "Check PowerShell logging and transcription settings", "Security Hardening", Access::User, c_pslogging),
        cmd("unquotedservices", "unquotedservices", "Find services with unquoted binary paths", "Security Hardening", Access::User, c_unquotedservices),
        cmd("servicepaths", "servicepaths", "Audit service binaries in user-writable paths", "Security Hardening", Access::User, c_servicepaths),
    ]
}

fn c_firewallstatus(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
try {
  $profiles = @(Get-NetFirewallProfile -ErrorAction Stop)
  $enabled = 0
  foreach ($p in $profiles) {
    if ($p.Enabled) { $enabled++ }
    "{0} | enabled={1} | inbound={2} | outbound={3} | logblocked={4} | logallowed={5}" -f $p.Name, $p.Enabled, $p.DefaultInboundAction, $p.DefaultOutboundAction, $p.LogBlocked, $p.LogAllowed
  }
  "Profiles enabled: $enabled of $($profiles.Count)"
  if ($enabled -lt $profiles.Count) { "Finding: one or more firewall profiles are disabled." } else { "Result: all firewall profiles are enabled." }
} catch {
  "Unable to read firewall profiles: " + $_.Exception.Message
}
"##)
}

fn c_firewallrules(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let filter = first_positional(args, &[]).unwrap_or_default();
    let script = fill_template(
        r##"
$filter = __FILTER__
try {
  $rules = @(Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow -ErrorAction Stop)
  $matched = if ($filter) { @($rules | Where-Object { $_.DisplayName -like "*$filter*" -or $_.Name -like "*$filter*" }) } else { $rules }
  "Enabled inbound allow rules: " + $rules.Count + " | matching filter: " + $matched.Count
  $matched | Select-Object -First 40 | ForEach-Object {
    $name = [string]$_.DisplayName
    if ($name.Length -gt 70) { $name = $name.Substring(0, 70) }
    "{0} | profile={1} | action={2}" -f $name, $_.Profile, $_.Action
  }
  if ($matched.Count -gt 40) { "... (" + ($matched.Count - 40) + " more rules not shown)" }
} catch {
  "Unable to list firewall rules: " + $_.Exception.Message
}
"##,
        &[("__FILTER__", &util::ps_quote(&filter))],
    );
    util::ps_print(&script)
}

fn c_defenderstatus(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
try {
  $s = Get-MpComputerStatus -ErrorAction Stop
  "Antivirus enabled: " + $s.AntivirusEnabled
  "Real-time protection: " + $s.RealTimeProtectionEnabled
  "Behavior monitoring: " + $s.BehaviorMonitorEnabled
  "IOAV protection: " + $s.IoavProtectionEnabled
  "Antispyware enabled: " + $s.AntispywareEnabled
  "Tamper protection: " + $s.IsTamperProtected
  "AM service enabled: " + $s.AMServiceEnabled
  "Signature version: " + $s.AntivirusSignatureVersion
  "Signature age (days): " + $s.AntivirusSignatureAge
  "Last quick scan: " + $s.QuickScanEndTime
  "Last full scan: " + $s.FullScanEndTime
  $risks = @()
  if (-not $s.RealTimeProtectionEnabled) { $risks += "Real-time protection is disabled" }
  if (-not $s.AntivirusEnabled) { $risks += "Antivirus is disabled" }
  if ($s.AntivirusSignatureAge -gt 7) { $risks += "Signatures are older than 7 days" }
  if ($risks.Count -eq 0) { "Result: Defender protections are active." } else { "Findings: " + ($risks -join "; ") }
} catch {
  "Microsoft Defender status unavailable: " + $_.Exception.Message
}
"##)
}

fn c_defenderexclusions(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
try {
  $p = Get-MpPreference -ErrorAction Stop
  $rawPaths = @($p.ExclusionPath | Where-Object { $_ })
  $rawProcs = @($p.ExclusionProcess | Where-Object { $_ })
  $rawExts = @($p.ExclusionExtension | Where-Object { $_ })
  $rawIps = @($p.ExclusionIpAddress | Where-Object { $_ })
  if (@($rawPaths + $rawProcs + $rawExts + $rawIps | Where-Object { [string]$_ -match '^N/A|administrator' }).Count -gt 0) {
    "Defender exclusions are not readable without administrator rights."
    return
  }
  $paths = $rawPaths; $procs = $rawProcs; $exts = $rawExts; $ips = $rawIps
  "Excluded paths: " + $paths.Count
  $paths | Select-Object -First 30 | ForEach-Object { "  path: " + $_ }
  "Excluded processes: " + $procs.Count
  $procs | Select-Object -First 30 | ForEach-Object { "  process: " + $_ }
  "Excluded extensions: " + $exts.Count
  $exts | Select-Object -First 30 | ForEach-Object { "  extension: " + $_ }
  "Excluded IP addresses: " + $ips.Count
  $ips | Select-Object -First 30 | ForEach-Object { "  ip: " + $_ }
  $total = $paths.Count + $procs.Count + $exts.Count + $ips.Count
  if ($total -eq 0) { "Result: no Defender exclusions configured." } else { "Finding: $total Defender exclusion(s) configured; review for unnecessary or broad entries." }
} catch {
  "Unable to read Defender exclusions: " + $_.Exception.Message
}
"##)
}

fn c_bitlockerstatus(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
$cmd = Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue
if ($cmd) {
  try {
    $vols = @(Get-BitLockerVolume -ErrorAction Stop)
    foreach ($v in $vols) {
      "{0} | protection={1} | status={2} | encrypted={3}% | method={4}" -f $v.MountPoint, $v.ProtectionStatus, $v.VolumeStatus, $v.EncryptionPercentage, $v.EncryptionMethod
    }
    "Volumes: " + $vols.Count
    $unprotected = @($vols | Where-Object { $_.ProtectionStatus -ne 'On' })
    if ($unprotected.Count -gt 0) { "Finding: " + $unprotected.Count + " volume(s) are not protected by BitLocker." } else { "Result: all listed volumes are protected." }
  } catch {
    "Unable to read BitLocker volumes: " + $_.Exception.Message
  }
} else {
  $out = & manage-bde.exe -status 2>&1
  if ($LASTEXITCODE -eq 0) {
    $out | Select-Object -First 60
  } else {
    "BitLocker cmdlets and manage-bde are unavailable: " + (($out | Out-String).Trim())
  }
}
"##)
}

fn c_credguard(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
$dg = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard'
$enabled = (Get-ItemProperty $dg -Name EnableVirtualizationBasedSecurity -ErrorAction SilentlyContinue).EnableVirtualizationBasedSecurity
$cfg = (Get-ItemProperty $dg -Name LsaCfgFlags -ErrorAction SilentlyContinue).LsaCfgFlags
"VBS enabled: " + $(if ($null -eq $enabled) { 'not configured' } else { $enabled })
"Credential Guard LsaCfgFlags: " + $(if ($null -eq $cfg) { 'not configured' } else { $cfg }) + " (0=off, 1=UEFI lock, 2=without lock)"
try {
  $wmi = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard -ErrorAction Stop
  "VBS status: " + $wmi.VirtualizationBasedSecurityStatus + " (0=off, 1=enabled not running, 2=running)"
  "Security services configured: " + (@($wmi.SecurityServicesConfigured) -join ',')
  "Security services running: " + (@($wmi.SecurityServicesRunning) -join ',') + " (1=Credential Guard, 2=HVCI)"
  $running = @($wmi.SecurityServicesRunning)
} catch {
  "DeviceGuard WMI status unavailable: " + $_.Exception.Message
  $running = @()
}
if ($cfg -eq 1 -or $cfg -eq 2 -or ($running -contains 1)) { "Result: Credential Guard is configured." } else { "Finding: Credential Guard is not configured or not running." }
"##)
}

fn c_lsaprotect(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
$lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
$wd = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
$runAsPPL = (Get-ItemProperty $lsa -Name RunAsPPL -ErrorAction SilentlyContinue).RunAsPPL
$runAsPPLBoot = (Get-ItemProperty $lsa -Name RunAsPPLBoot -ErrorAction SilentlyContinue).RunAsPPLBoot
$wdUse = (Get-ItemProperty $wd -Name UseLogonCredential -ErrorAction SilentlyContinue).UseLogonCredential
$lm = (Get-ItemProperty $lsa -Name LmCompatibilityLevel -ErrorAction SilentlyContinue).LmCompatibilityLevel
$nolm = (Get-ItemProperty $lsa -Name NoLmHash -ErrorAction SilentlyContinue).NoLmHash
"RunAsPPL: " + $(if ($null -eq $runAsPPL) { 'not configured' } else { $runAsPPL })
"RunAsPPLBoot: " + $(if ($null -eq $runAsPPLBoot) { 'not configured' } else { $runAsPPLBoot })
"WDigest UseLogonCredential: " + $(if ($null -eq $wdUse) { 'not configured (disabled by default on modern Windows)' } else { $wdUse })
"LmCompatibilityLevel: " + $(if ($null -eq $lm) { 'default' } else { $lm })
"NoLmHash: " + $(if ($null -eq $nolm) { 'not configured' } else { $nolm })
$findings = @()
if ($null -eq $runAsPPL -or $runAsPPL -eq 0) { $findings += "LSA protection (RunAsPPL) is not enabled" }
if ($wdUse -eq 1) { $findings += "WDigest credential caching is enabled" }
if ($null -ne $lm -and $lm -lt 3) { $findings += "LmCompatibilityLevel below 3 allows weaker NTLM" }
if ($findings.Count -eq 0) { "Result: no LSA/WDigest weaknesses found." } else { "Findings: " + ($findings -join "; ") }
"##)
}

fn c_secureboot(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
try {
  $sb = Confirm-SecureBootUEFI -ErrorAction Stop
  if ($sb) { "Secure Boot: enabled"; "Result: Secure Boot is enabled." } else { "Secure Boot: disabled"; "Finding: Secure Boot is disabled." }
} catch {
  $msg = $_.Exception.Message
  if ($msg -match 'not supported|Cmdlet not supported|Unable to check') {
    "Secure Boot: not supported on this system (legacy BIOS or non-UEFI boot)."
  } elseif ($msg -match 'privilege|Access is denied') {
    "Secure Boot: requires administrator rights to query."
  } else {
    "Secure Boot status unavailable: " + $msg
  }
}
"##)
}

fn c_tpmstatus(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
$cmd = Get-Command Get-Tpm -ErrorAction SilentlyContinue
if (-not $cmd) {
  "Get-Tpm is unavailable on this system."
} else {
  try {
    $t = Get-Tpm -ErrorAction Stop
    if ($null -eq $t.TpmPresent) {
      "TPM information is unavailable on this system (no TPM or insufficient privileges)."
    } else {
      "TPM present: " + $t.TpmPresent
      "TPM ready: " + $t.TpmReady
      "TPM enabled: " + $t.TpmEnabled
      "TPM activated: " + $t.TpmActivated
      "TPM owned: " + $t.TpmOwned
      "Manufacturer version: " + $t.ManufacturerVersion
      "Manufacturer id: " + $t.ManufacturerId
      if (-not $t.TpmPresent) { "Finding: no TPM detected." } elseif (-not $t.TpmReady) { "Finding: TPM is present but not ready." } else { "Result: TPM is present and ready." }
    }
  } catch {
    "Unable to query TPM: " + $_.Exception.Message
  }
}
"##)
}

fn c_smbconfig(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
try {
  $c = Get-SmbServerConfiguration -ErrorAction Stop
  "SMB1 enabled: " + $c.EnableSMB1Protocol
  "SMB2/3 enabled: " + $c.EnableSMB2Protocol
  "Require security signature: " + $c.RequireSecuritySignature
  "Enable security signature: " + $c.EnableSecuritySignature
  "Encrypt data: " + $c.EncryptData
  "Reject unencrypted access: " + $c.RejectUnencryptedAccess
  "Audit SMB1 access: " + $c.AuditSmb1Access
  $findings = @()
  if ($c.EnableSMB1Protocol) { $findings += "SMBv1 is enabled" }
  if (-not $c.RequireSecuritySignature) { $findings += "SMB signing is not required" }
  if (-not $c.EncryptData) { $findings += "SMB encryption is not enabled" }
  if ($findings.Count -eq 0) { "Result: SMB server settings look hardened." } else { "Findings: " + ($findings -join "; ") }
} catch {
  "Unable to read SMB server configuration: " + $_.Exception.Message
}
"##)
}

fn c_smbshares(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
try {
  $shares = @(Get-SmbShare -ErrorAction Stop | Select-Object -First 25)
  "SMB shares: " + $shares.Count
  foreach ($s in $shares) {
    $path = if ($s.Path) { $s.Path } else { '-' }
    $desc = if ($s.Description) { [string]$s.Description } else { '-' }
    if ($desc.Length -gt 60) { $desc = $desc.Substring(0, 60) }
    "Share: " + $s.Name + " | path=" + $path + " | desc=" + $desc
    try {
      $access = @(Get-SmbShareAccess -Name $s.Name -ErrorAction Stop)
      foreach ($a in $access) { "  access: {0} | {1} | {2}" -f $a.AccountName, $a.AccessRight, $a.AccessControlType }
      $broad = @($access | Where-Object { $_.AccountName -match 'Everyone|Authenticated Users|BUILTIN\\Users' -and $_.AccessRight -match 'Full|Change' })
      if ($broad.Count -gt 0) { "  Finding: broad share access granted." }
    } catch {
      "  access: unavailable (" + $_.Exception.Message + ")"
    }
  }
} catch {
  "Unable to list SMB shares: " + $_.Exception.Message
}
"##)
}

fn c_rdpconfig(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
$ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$tsc = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
$deny = (Get-ItemProperty $ts -Name fDenyTSConnections -ErrorAction SilentlyContinue).fDenyTSConnections
$nla = (Get-ItemProperty $tsc -Name UserAuthentication -ErrorAction SilentlyContinue).UserAuthentication
$port = (Get-ItemProperty $tsc -Name PortNumber -ErrorAction SilentlyContinue).PortNumber
$sec = (Get-ItemProperty $tsc -Name SecurityLayer -ErrorAction SilentlyContinue).SecurityLayer
$enc = (Get-ItemProperty $tsc -Name MinEncryptionLevel -ErrorAction SilentlyContinue).MinEncryptionLevel
$enabled = ($deny -eq 0)
"RDP enabled: " + $enabled + $(if ($null -eq $deny) { " (value not set)" } else { "" })
"NLA required: " + $(if ($null -eq $nla) { 'not set' } else { $nla -eq 1 })
"RDP port: " + $(if ($null -eq $port) { 3389 } else { $port })
"Security layer: " + $(if ($null -eq $sec) { 'default' } else { $sec }) + " (0=negotiate, 1=SSL/TLS, 2=RDP)"
"Min encryption level: " + $(if ($null -eq $enc) { 'default' } else { $enc })
$findings = @()
if ($enabled -and $nla -ne 1) { $findings += "RDP is enabled without NLA" }
if ($enabled -and $sec -eq 2) { $findings += "RDP security layer is set to legacy RDP" }
if ($findings.Count -eq 0) { "Result: no obvious RDP configuration weakness." } else { "Findings: " + ($findings -join "; ") }
"##)
}

fn c_winrmstatus(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
$svc = Get-Service WinRM -ErrorAction SilentlyContinue
"WinRM service: " + $(if ($svc) { $svc.Status.ToString() } else { 'not installed' })
if ($svc) {
  if ($svc.Status -ne 'Running') {
    "WinRM is installed but not running; it does not accept remote connections in this state."
    return
  }
  try {
    $allow = (Get-Item WSMan:\localhost\Service\AllowUnencrypted -ErrorAction Stop).Value
    $basic = (Get-Item WSMan:\localhost\Service\Auth\Basic -ErrorAction Stop).Value
    $negotiate = (Get-Item WSMan:\localhost\Service\Auth\Negotiate -ErrorAction Stop).Value
    "AllowUnencrypted: $allow"
    "Basic auth: $basic"
    "Negotiate auth: $negotiate"
    $listeners = @(Get-ChildItem WSMan:\localhost\Listener -ErrorAction SilentlyContinue)
    "Listeners: " + $listeners.Count
    foreach ($l in $listeners) {
      $lp = @(Get-ChildItem $l.PSPath -ErrorAction SilentlyContinue)
      $transport = ($lp | Where-Object { $_.PSChildName -eq 'Transport' } | Select-Object -First 1).Value
      $portv = ($lp | Where-Object { $_.PSChildName -eq 'Port' } | Select-Object -First 1).Value
      $addr = ($lp | Where-Object { $_.PSChildName -eq 'Address' } | Select-Object -First 1).Value
      "  listener: transport=$transport port=$portv address=$addr"
    }
    if ($allow -eq $true) { "Finding: WinRM allows unencrypted traffic." }
    if ($basic -eq $true) { "Finding: WinRM Basic authentication is enabled." }
  } catch {
    "WinRM configuration unavailable: " + $_.Exception.Message
  }
}
"##)
}

fn c_uacconfig(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
$k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$g = Get-ItemProperty $k -ErrorAction SilentlyContinue
$enableLua = $g.EnableLUA
$consent = $g.ConsentPromptBehaviorAdmin
$secure = $g.PromptOnSecureDesktop
$filter = $g.FilterAdministratorToken
$inst = $g.EnableInstallerDetection
$virt = $g.EnableVirtualization
"EnableLUA: " + $(if ($null -eq $enableLua) { 'not set' } else { $enableLua })
"ConsentPromptBehaviorAdmin: " + $(if ($null -eq $consent) { 'not set' } else { $consent })
"PromptOnSecureDesktop: " + $(if ($null -eq $secure) { 'not set' } else { $secure })
"FilterAdministratorToken: " + $(if ($null -eq $filter) { 'not set' } else { $filter })
"EnableInstallerDetection: " + $(if ($null -eq $inst) { 'not set' } else { $inst })
"EnableVirtualization: " + $(if ($null -eq $virt) { 'not set' } else { $virt })
$findings = @()
if ($enableLua -ne 1) { $findings += "UAC is disabled" }
if ($consent -eq 0) { $findings += "Admin approval mode prompts are disabled" }
if ($secure -eq 0) { $findings += "UAC prompt does not use the secure desktop" }
if ($findings.Count -eq 0) { "Result: UAC settings look standard." } else { "Findings: " + ($findings -join "; ") }
"##)
}

fn c_runkeys(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
$keys = @(
  'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
  'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
  'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
  'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
)
$total = 0
foreach ($k in $keys) {
  if (-not (Test-Path $k)) { continue }
  $p = Get-ItemProperty $k -ErrorAction SilentlyContinue
  if (-not $p) { continue }
  $props = $p.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' }
  foreach ($prop in $props) {
    $val = [string]$prop.Value
    if ($val.Length -gt 120) { $val = $val.Substring(0, 120) }
    $short = $k -replace '^HKLM:\\SOFTWARE\\(WOW6432Node\\)?Microsoft\\Windows\\CurrentVersion\\', 'HKLM\' -replace '^HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\', 'HKCU\'
    "{0} | {1} = {2}" -f $short, $prop.Name, $val
    $total++
  }
}
"Registry autorun entries: $total"
if ($total -gt 0) { "Note: review autorun entries and confirm each one is expected." }
"##)
}

fn c_scheduledtasks(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let filter = first_positional(args, &[]).unwrap_or_default();
    let script = fill_template(
        r##"
$filter = __FILTER__
try {
  $tasks = @(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -notlike '\Microsoft\*' })
  $matched = if ($filter) { @($tasks | Where-Object { $_.TaskName -like "*$filter*" -or $_.TaskPath -like "*$filter*" }) } else { $tasks }
  $system = @($matched | Where-Object { $_.Principal.UserId -match 'SYSTEM|S-1-5-18' -or $_.Principal.RunLevel -eq 'Highest' })
  "Non-Microsoft tasks: " + $tasks.Count + " | matching: " + $matched.Count + " | SYSTEM/Highest: " + $system.Count
  $matched | Select-Object -First 40 | ForEach-Object {
    $act = @($_.Actions | ForEach-Object { if ($_.Execute) { [string]$_.Execute } elseif ($_.ClassId) { '{' + $_.ClassId + '}' } else { '-' } }) -join '; '
    if ($act.Length -gt 90) { $act = $act.Substring(0, 90) }
    "{0}{1} | state={2} | runas={3} | {4}" -f $_.TaskPath, $_.TaskName, $_.State, $_.Principal.UserId, $act
  }
  if ($matched.Count -gt 40) { "... (" + ($matched.Count - 40) + " more tasks not shown)" }
} catch {
  "Unable to enumerate scheduled tasks: " + $_.Exception.Message
}
"##,
        &[("__FILTER__", &util::ps_quote(&filter))],
    );
    util::ps_print(&script)
}

fn c_wmipersist(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
try {
  $ns = 'root/subscription'
  $filters = @(Get-CimInstance -Namespace $ns -ClassName __EventFilter -ErrorAction Stop | Where-Object { $_.Name -notmatch '^SCM Event Log' })
  $consumers = @()
  $consumers += @(Get-CimInstance -Namespace $ns -ClassName CommandLineEventConsumer -ErrorAction SilentlyContinue)
  $consumers += @(Get-CimInstance -Namespace $ns -ClassName ActiveScriptEventConsumer -ErrorAction SilentlyContinue)
  $consumers += @(Get-CimInstance -Namespace $ns -ClassName LogFileEventConsumer -ErrorAction SilentlyContinue)
  $consumers += @(Get-CimInstance -Namespace $ns -ClassName NTEventLogEventConsumer -ErrorAction SilentlyContinue)
  $consumers = @($consumers | Where-Object { $_.Name -notmatch '^SCM Event Log' })
  $bindings = @(Get-CimInstance -Namespace $ns -ClassName __FilterToConsumerBinding -ErrorAction SilentlyContinue | Where-Object { [string]$_.Filter -notmatch 'SCM Event Log' -and [string]$_.Consumer -notmatch 'SCM Event Log' })
  "Non-system event filters: " + $filters.Count
  "Event consumers: " + $consumers.Count
  "Filter-to-consumer bindings: " + $bindings.Count
  foreach ($f in $filters) { "  filter: " + $f.Name + " | query=" + $f.Query }
  foreach ($c in $consumers) { "  consumer: " + $c.Name + " | " + $c.CimClass.CimClassName }
  if ($filters.Count + $consumers.Count + $bindings.Count -eq 0) { "Result: no WMI event subscription persistence found." } else { "Finding: WMI event subscriptions exist; review them for persistence." }
} catch {
  "Unable to query WMI subscriptions: " + $_.Exception.Message
}
"##)
}

fn c_hostsfile(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    let root = std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"));
    let path = root.join("System32").join("drivers").join("etc").join("hosts");
    let text = fs::read_to_string(&path)
        .map_err(|e| format!("Cannot read hosts file '{}': {}", path.display(), e))?;
    println!("Hosts file: {}", path.display());
    let mut entries = 0usize;
    let mut custom = 0usize;
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(ip) = parts.next() else { continue };
        let names: Vec<&str> = parts.collect();
        if names.is_empty() {
            continue;
        }
        entries += 1;
        let local = ip == "127.0.0.1" || ip == "::1" || ip.starts_with("127.");
        let blocking = ip == "0.0.0.0";
        let tag = if local {
            "local"
        } else if blocking {
            "block"
        } else {
            custom += 1;
            "CUSTOM"
        };
        println!("  line {}: {} {} [{}]", idx + 1, ip, names.join(" "), tag);
    }
    println!("Active entries: {} | custom mappings: {}", entries, custom);
    if custom > 0 {
        println!("Finding: {} non-local host mapping(s) found; verify they are intentional.", custom);
    } else {
        println!("Result: only local or blocking entries are present.");
    }
    Ok(())
}

fn c_proxyconfig(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
$k = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$p = Get-ItemProperty $k -ErrorAction SilentlyContinue
"ProxyEnable: " + $(if ($null -eq $p.ProxyEnable) { 0 } else { $p.ProxyEnable })
"ProxyServer: " + $(if ($p.ProxyServer) { $p.ProxyServer } else { '(none)' })
"ProxyOverride: " + $(if ($p.ProxyOverride) { $p.ProxyOverride } else { '(none)' })
"AutoConfigURL: " + $(if ($p.AutoConfigURL) { $p.AutoConfigURL } else { '(none)' })
"AutoDetect (WPAD): " + $(if ($null -eq $p.AutoDetect) { 'default' } else { $p.AutoDetect })
""
"WinHTTP proxy:"
try {
  (& netsh.exe winhttp show proxy 2>&1) | Select-Object -Skip 2 | Where-Object { $_.Trim() } | ForEach-Object { "  " + $_.Trim() }
} catch {
  "  unavailable"
}
if ($p.AutoConfigURL) { "Finding: automatic proxy configuration (PAC) URL is set; verify it is trusted." }
"##)
}

fn c_certstore(_s: &mut Shell, args: &[String]) -> Result<(), String> {
    let store = first_positional(args, &[]).unwrap_or_else(|| "My".to_string());
    let script = fill_template(
        r##"
$store = __STORE__
foreach ($loc in @('LocalMachine','CurrentUser')) {
  $path = "Cert:\$loc\$store"
  try {
    $certs = @(Get-ChildItem -Path $path -ErrorAction Stop)
    "Store $loc\$store : " + $certs.Count + " certificate(s)"
    $now = Get-Date
    $certs | Select-Object -First 30 | ForEach-Object {
      $status = if ($_.NotAfter -lt $now) { 'EXPIRED' } elseif ($_.NotAfter -lt $now.AddDays(30)) { 'EXPIRING' } else { 'ok' }
      $subj = [string]$_.Subject
      if ($subj.Length -gt 70) { $subj = $subj.Substring(0, 70) }
      "  {0:yyyy-MM-dd} | {1} | key={2} | {3}" -f $_.NotAfter, $status, $_.HasPrivateKey, $subj
    }
    if ($certs.Count -gt 30) { "  ... (" + ($certs.Count - 30) + " more not shown)" }
  } catch {
    "Store $loc\$store unavailable: " + $_.Exception.Message
  }
}
"##,
        &[("__STORE__", &util::ps_quote(&store))],
    );
    util::ps_print(&script)
}

fn c_expiredcerts(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
$now = Get-Date
$soon = $now.AddDays(30)
$expired = 0; $expiring = 0; $total = 0
foreach ($loc in @('LocalMachine','CurrentUser')) {
  foreach ($store in @('My','TrustedPeople','TrustedPublisher','WebHosting')) {
    $path = "Cert:\$loc\$store"
    try { $certs = @(Get-ChildItem -Path $path -ErrorAction Stop) } catch { continue }
    foreach ($c in $certs) {
      $total++
      $subj = [string]$c.Subject
      if ($subj.Length -gt 80) { $subj = $subj.Substring(0, 80) }
      if ($c.NotAfter -lt $now) {
        $expired++
        if ($expired -le 40) { "EXPIRED  | $loc\$store | {0:yyyy-MM-dd} | {1}" -f $c.NotAfter, $subj }
      } elseif ($c.NotAfter -lt $soon) {
        $expiring++
        if ($expiring -le 40) { "EXPIRING | $loc\$store | {0:yyyy-MM-dd} | {1}" -f $c.NotAfter, $subj }
      }
    }
  }
}
"Identity and trust stores scanned: $total | expired: $expired | expiring within 30 days: $expiring"
"Note: system Root/CA stores are excluded because Windows keeps expired roots intentionally."
if ($expired -gt 40) { "(" + ($expired - 40) + " more expired certificates not shown)" }
if ($expiring -gt 40) { "(" + ($expiring - 40) + " more expiring certificates not shown)" }
if ($expiring -gt 0) { "Finding: certificates expiring within 30 days should be renewed." }
"##)
}

fn c_vssstatus(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
try {
  $shadows = @(Get-CimInstance Win32_ShadowCopy -ErrorAction Stop)
  "Shadow copies: " + $shadows.Count
  $shadows | Select-Object -First 20 | ForEach-Object {
    "  {0} | volume={1} | device={2}" -f $_.InstallDate, $_.VolumeName, $_.DeviceObject
  }
  $storage = @(Get-CimInstance Win32_ShadowStorage -ErrorAction SilentlyContinue)
  foreach ($s in $storage) {
    $used = [math]::Round($s.UsedSpace / 1GB, 2)
    $max = if ($s.MaxSpace) { [math]::Round($s.MaxSpace / 1GB, 2) } else { 'unbounded' }
    "  storage: used=${used}GB max=${max}GB"
  }
  if ($shadows.Count -eq 0) { "Finding: no Volume Shadow Copies exist; recovery points may be missing." } else { "Result: shadow copies are present." }
} catch {
  "Unable to query Volume Shadow Copy status (administrator rights may be required): " + $_.Exception.Message
}
"##)
}

fn c_eventlogconfig(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
try {
  $logs = @(Get-WinEvent -ListLog * -ErrorAction SilentlyContinue)
  $map = @{}
  foreach ($l in $logs) { $map[$l.LogName] = $l }
  "Configured logs: " + $logs.Count + " | enabled: " + @($logs | Where-Object { $_.IsEnabled }).Count
  $names = @('Security','System','Application','Windows PowerShell','Microsoft-Windows-PowerShell/Operational','Microsoft-Windows-Sysmon/Operational','Microsoft-Windows-TaskScheduler/Operational','Microsoft-Windows-WMI-Activity/Operational')
  foreach ($n in $names) {
    if ($map.ContainsKey($n)) {
      $l = $map[$n]
      $mb = [math]::Round($l.MaximumSizeInBytes / 1MB, 1)
      "{0} | enabled={1} | records={2} | max={3}MB | mode={4}" -f $n, $l.IsEnabled, $l.RecordCount, $mb, $l.LogMode
      if (-not $l.IsEnabled) { "  Finding: log is disabled." }
      elseif ($l.MaximumSizeInBytes -lt 10MB -and $n -in @('Security','Microsoft-Windows-PowerShell/Operational','Microsoft-Windows-Sysmon/Operational')) { "  Finding: max size below 10MB may cause early event loss." }
    } else {
      "$n | not present or not accessible without administrator rights"
    }
  }
} catch {
  "Unable to inspect event logs: " + $_.Exception.Message
}
"##)
}

fn c_sysmonstatus(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
$svc = @(Get-Service -Name Sysmon* -ErrorAction SilentlyContinue)
if ($svc.Count -eq 0) {
  "Sysmon service: not installed"
  "Finding: Sysmon is not installed."
} else {
  foreach ($s in $svc) { "Sysmon service: {0} | status={1}" -f $s.Name, $s.Status }
  $drv = Get-CimInstance Win32_SystemDriver -Filter "Name='SysmonDrv'" -ErrorAction SilentlyContinue
  if ($drv) { "SysmonDrv: state=" + $drv.State + " | start=" + $drv.StartMode + " | path=" + $drv.PathName }
  $ev = Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue
  if ($ev) { "Sysmon event log: enabled=" + $ev.IsEnabled + " | records=" + $ev.RecordCount }
}
"##)
}

fn c_amsiproviders(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
$roots = @(
  'HKLM:\SOFTWARE\Microsoft\AMSI\Providers',
  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\AMSI\Providers'
)
$seen = @{}
$total = 0
foreach ($root in $roots) {
  if (-not (Test-Path $root)) { continue }
  $providers = @(Get-ChildItem $root -ErrorAction SilentlyContinue)
  foreach ($p in $providers) {
    $id = $p.PSChildName
    if ($seen.ContainsKey($id)) { continue }
    $seen[$id] = $true
    $dll = (Get-ItemProperty "HKLM:\SOFTWARE\Classes\CLSID\$id\InprocServer32" -ErrorAction SilentlyContinue).'(default)'
    if (-not $dll) { $dll = (Get-ItemProperty "HKLM:\SOFTWARE\Classes\WOW6432Node\CLSID\$id\InprocServer32" -ErrorAction SilentlyContinue).'(default)' }
    $expanded = if ($dll) { [Environment]::ExpandEnvironmentVariables(([string]$dll).Trim('"')) } else { '(unknown)' }
    "{0} | {1}" -f $id, $expanded
    if ($expanded -match '(?i)\\Users\\|\\Temp\\|\\AppData\\' -and $expanded -notmatch '(?i)\\Microsoft\\Windows Defender\\') { "  Finding: provider DLL is in a user-writable location." }
    $total++
  }
}
"AMSI providers found: $total"
if ($total -eq 0) { "No AMSI providers registered in the standard locations." }
"##)
}

fn c_applockerstatus(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
$svc = Get-Service AppIDSvc -ErrorAction SilentlyContinue
"AppIDSvc: " + $(if ($svc) { $svc.Status.ToString() + " (start=" + $svc.StartType + ")" } else { 'not installed' })
$cmd = Get-Command Get-AppLockerPolicy -ErrorAction SilentlyContinue
if (-not $cmd) {
  "AppLocker cmdlets are unavailable on this system."
} else {
  try {
    $xml = Get-AppLockerPolicy -Effective -Xml -ErrorAction Stop
    $ruleCount = ([regex]::Matches($xml, '<Rule ')).Count
    $colls = [regex]::Matches($xml, '<RuleCollection Type="([^"]+)" EnforcementMode="([^"]+)"')
    "Effective AppLocker rules: $ruleCount"
    foreach ($m in $colls) { "  collection: " + $m.Groups[1].Value + " | enforcement=" + $m.Groups[2].Value }
    if ($ruleCount -eq 0) { "Finding: no effective AppLocker rules are configured." } else { "Result: AppLocker policy is present." }
  } catch {
    "AppLocker policy unavailable: " + $_.Exception.Message
  }
}
"##)
}

fn c_wdacstatus(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
try {
  $dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard -ErrorAction Stop
  "VBS status: " + $dg.VirtualizationBasedSecurityStatus + " (0=off, 1=enabled not running, 2=running)"
  "Code integrity policy enforcement: " + $dg.CodeIntegrityPolicyEnforcementStatus + " (0=off, 1=audit, 2=enforced)"
  "Usermode code integrity enforcement: " + $dg.UsermodeCodeIntegrityPolicyEnforcementStatus + " (0=off, 1=audit, 2=enforced)"
  "Security services configured: " + (@($dg.SecurityServicesConfigured) -join ',')
  "Security services running: " + (@($dg.SecurityServicesRunning) -join ',')
} catch {
  "Device Guard WMI status unavailable: " + $_.Exception.Message
}
$dir = Join-Path $env:WINDIR 'System32\CodeIntegrity\CiPolicies\Active'
if (Test-Path $dir) {
  $files = @(Get-ChildItem $dir -Filter '*.cip' -ErrorAction SilentlyContinue)
  "Active WDAC policies: " + $files.Count
  $files | Select-Object -First 10 | ForEach-Object { "  " + $_.Name }
} else {
  "Active WDAC policy directory not found."
}
"##)
}

fn c_exploitprotection(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
$cmd = Get-Command Get-ProcessMitigation -ErrorAction SilentlyContinue
if (-not $cmd) {
  "Get-ProcessMitigation is unavailable on this system."
} else {
  try {
    $m = Get-ProcessMitigation -System -ErrorAction Stop
    function Show-Mit($label, $val) {
      $text = if ($null -eq $val) { 'not configured' } elseif ([string]$val -eq 'NOTSET') { 'not configured' } else { [string]$val }
      "{0}: {1}" -f $label, $text
    }
    Show-Mit 'DEP' $m.Dep.Enable
    Show-Mit 'ASLR bottom-up' $m.Aslr.BottomUp
    Show-Mit 'ASLR force relocate' $m.Aslr.ForceRelocateImages
    Show-Mit 'ASLR high entropy' $m.Aslr.HighEntropy
    Show-Mit 'Control Flow Guard' $m.Cfg.Enable
    Show-Mit 'Strict handle' $m.StrictHandle.Enable
    Show-Mit 'SEHOP' $m.Sehp.Enable
    Show-Mit 'Heap terminate on corruption' $m.Heap.TerminateOnError
    Show-Mit 'Block low-integrity images' $m.ImageLoad.BlockLowILImage
    "Note: 'not configured' means the Windows default applies."
  } catch {
    "Unable to read exploit protection settings: " + $_.Exception.Message
  }
}
"##)
}

fn c_asrrules(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
try {
  $p = Get-MpPreference -ErrorAction Stop
  $ids = @($p.AttackSurfaceReductionRules_Ids | Where-Object { $_ })
  $acts = @($p.AttackSurfaceReductionRules_Actions | Where-Object { $null -ne $_ })
  $map = @{
    'BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550' = 'Block executable content from email/webmail'
    'D4F940AB-401B-4EFC-AADC-AD5F3C50688A' = 'Block Office applications from creating child processes'
    '3B576869-A4EC-4529-8536-B80A7769E899' = 'Block Office applications from creating executable content'
    '75668C1F-73B5-4CF0-BB93-3ECF5CB7CC84' = 'Block Office applications from injecting code into other processes'
    'D3E037E1-3EB8-44C8-A917-57927947596D' = 'Block JavaScript/VBScript from launching downloaded executable content'
    '5BEB7EFE-FD9A-4556-801D-275E5FFC04CC' = 'Block execution of potentially obfuscated scripts'
    '92E97FA1-2EDF-4476-BDD6-9DD0B4DDDC7B' = 'Block Win32 API calls from Office macros'
    '01443614-CD74-433A-B99E-2ECDC07BFC25' = 'Block executables that do not meet prevalence/age/trust criteria'
    'C1DB55AB-C21A-4637-BB3F-A12568109D35' = 'Use advanced protection against ransomware'
    '9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2' = 'Block credential stealing from lsass.exe'
    'D1E49AAC-8F56-4280-B9BA-993A6D77406C' = 'Block process creations from PSExec and WMI commands'
    'B2B3F03D-6A65-4F7B-A9C7-1C7EF74A9BA4' = 'Block untrusted and unsigned processes from USB'
    '26190899-1602-49E8-8B27-EB1D0A1CE869' = 'Block Office communication applications from creating child processes'
    '7674BA52-37EB-4A4F-A9A1-F0F9A1619A2C' = 'Block Adobe Reader from creating child processes'
    'E6DB77E5-3DF2-4CF1-B95A-636979351E5B' = 'Block persistence through WMI event subscription'
    '56A863A9-875E-4185-98A7-B882C64B5CE5' = 'Block abuse of exploited vulnerable signed drivers'
  }
  "Configured ASR rules: " + $ids.Count
  for ($i = 0; $i -lt $ids.Count; $i++) {
    $id = ([string]$ids[$i]).ToUpper()
    $name = if ($map.ContainsKey($id)) { $map[$id] } else { '(unknown rule)' }
    $act = if ($i -lt $acts.Count) { [string]$acts[$i] } else { '?' }
    $actName = switch ($act) { '0' { 'disabled' } '1' { 'block' } '2' { 'audit' } '6' { 'warn' } default { $act } }
    "$id | $actName | $name"
  }
  if ($ids.Count -eq 0) { "Finding: no attack surface reduction rules are configured." }
} catch {
  "Unable to read ASR rules: " + $_.Exception.Message
}
"##)
}

fn c_llmnrstatus(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
$p = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -ErrorAction SilentlyContinue
$llmnr = $p.EnableMulticast
$mdns = $p.EnableMDNS
"LLMNR policy EnableMulticast: " + $(if ($null -eq $llmnr) { 'not configured (LLMNR enabled by default)' } else { $llmnr })
"mDNS policy EnableMDNS: " + $(if ($null -eq $mdns) { 'not configured (mDNS enabled by default)' } else { $mdns })
$findings = @()
if ($null -eq $llmnr -or $llmnr -ne 0) { $findings += "LLMNR is not disabled by policy" }
if ($null -eq $mdns -or $mdns -ne 0) { $findings += "mDNS is not disabled by policy" }
if ($findings.Count -eq 0) { "Result: LLMNR and mDNS are disabled by policy." } else { "Findings: " + ($findings -join "; ") }
"##)
}

fn c_ntlmstatus(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
$lsa = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction SilentlyContinue
$msv = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0' -ErrorAction SilentlyContinue
"LmCompatibilityLevel: " + $(if ($null -eq $lsa.LmCompatibilityLevel) { 'not set (default 3)' } else { $lsa.LmCompatibilityLevel })
"NoLmHash: " + $(if ($null -eq $lsa.NoLmHash) { 'not set' } else { $lsa.NoLmHash })
"RestrictSendingNTLMTraffic: " + $(if ($null -eq $msv.RestrictSendingNTLMTraffic) { 'not set' } else { $msv.RestrictSendingNTLMTraffic })
"RestrictReceivingNTLMTraffic: " + $(if ($null -eq $msv.RestrictReceivingNTLMTraffic) { 'not set' } else { $msv.RestrictReceivingNTLMTraffic })
"AuditReceivingNTLMTraffic: " + $(if ($null -eq $msv.AuditReceivingNTLMTraffic) { 'not set' } else { $msv.AuditReceivingNTLMTraffic })
$findings = @()
if ($null -ne $lsa.LmCompatibilityLevel -and $lsa.LmCompatibilityLevel -lt 3) { $findings += "LmCompatibilityLevel below 3 permits weaker NTLM" }
if ($null -eq $lsa.NoLmHash -or $lsa.NoLmHash -ne 1) { $findings += "NoLmHash is not enabled" }
if ($null -eq $msv.RestrictSendingNTLMTraffic -or $msv.RestrictSendingNTLMTraffic -eq 0) { $findings += "outbound NTLM is not restricted" }
if ($findings.Count -eq 0) { "Result: NTLM/LM settings look hardened." } else { "Findings: " + ($findings -join "; ") }
"##)
}

fn c_pslogging(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
$base = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
$sb = Get-ItemProperty "$base\ScriptBlockLogging" -ErrorAction SilentlyContinue
$ml = Get-ItemProperty "$base\ModuleLogging" -ErrorAction SilentlyContinue
$tr = Get-ItemProperty "$base\Transcription" -ErrorAction SilentlyContinue
$sbOn = ($sb.EnableScriptBlockLogging -eq 1)
$mlOn = ($ml.EnableModuleLogging -eq 1)
$trOn = ($tr.EnableTranscripting -eq 1)
"Script block logging: " + $sbOn
"Module logging: " + $mlOn
"Transcription: " + $trOn + $(if ($trOn) { " | output=" + $tr.OutputDirectory } else { "" })
$findings = @()
if (-not $sbOn) { $findings += "PowerShell script block logging is not enabled" }
if (-not $mlOn) { $findings += "PowerShell module logging is not enabled" }
if (-not $trOn) { $findings += "PowerShell transcription is not enabled" }
if ($findings.Count -eq 0) { "Result: PowerShell logging controls are enabled." } else { "Findings: " + ($findings -join "; ") }
"##)
}

fn c_unquotedservices(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
try {
  $svcs = @(Get-CimInstance Win32_Service -ErrorAction Stop | Where-Object { $_.PathName })
  $bad = @()
  foreach ($s in $svcs) {
    $p = [string]$s.PathName
    if ($p -match '^\s*"') { continue }
    $lower = $p.ToLower()
    $idx = $lower.IndexOf('.exe')
    if ($idx -lt 0) { continue }
    $exePart = $p.Substring(0, $idx + 4)
    if ($exePart -match '\s') { $bad += $s }
  }
  "Services inspected: " + $svcs.Count + " | unquoted paths with spaces: " + $bad.Count
  $bad | Select-Object -First 30 | ForEach-Object { "  {0} | {1} | {2}" -f $_.Name, $_.State, $_.PathName }
  if ($bad.Count -gt 0) { "Finding: unquoted service paths with spaces may allow path interception if a parent directory is writable." } else { "Result: no unquoted service paths with spaces found." }
} catch {
  "Unable to inspect service paths: " + $_.Exception.Message
}
"##)
}

fn c_servicepaths(_s: &mut Shell, _a: &[String]) -> Result<(), String> {
    util::ps_print(r##"
try {
  $svcs = @(Get-CimInstance Win32_Service -ErrorAction Stop | Where-Object { $_.PathName })
  $suspicious = @()
  foreach ($s in $svcs) {
    $p = [string]$s.PathName
    if ($p -match '^\s*"([^"]+)"') { $exe = $Matches[1] } else { $exe = ($p -split ' ')[0] }
    if ($exe -match '(?i)\\AppData\\|\\Temp\\|\\Users\\Public\\|\\Recycle') {
      $suspicious += [pscustomobject]@{ Name = $s.Name; State = $s.State; Exe = $exe }
    }
  }
  "Services inspected: " + $svcs.Count + " | running from user-writable locations: " + $suspicious.Count
  $suspicious | Select-Object -First 30 | ForEach-Object { "  {0} | state={1} | {2}" -f $_.Name, $_.State, $_.Exe }
  if ($suspicious.Count -gt 0) { "Finding: services with binaries in user-writable paths should be reviewed." } else { "Result: no service binaries in common user-writable paths." }
} catch {
  "Unable to inspect service paths: " + $_.Exception.Message
}
"##)
}

#[allow(dead_code)]
fn _unused(_p: &Path) {}

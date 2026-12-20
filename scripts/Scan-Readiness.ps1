# Read-only. Does not start a scan or change any security setting.
$ErrorActionPreference='Stop'
$problems=New-Object 'System.Collections.Generic.List[string]'
$admin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if(!$admin){$problems.Add('AdminRequired')}
try{
    $mp=Get-MpComputerStatus
    if(!$mp.AntivirusEnabled -or !$mp.AMServiceEnabled -or $mp.AMRunningMode -ne 'Normal'){$problems.Add('DefenderNotPrimary')}
    if($mp.DefenderSignaturesOutOfDate){$problems.Add('SignaturesOutdated')}
    Get-Command Start-MpWDOScan -ErrorAction Stop | Out-Null
}catch{$problems.Add('DefenderUnknown')}
if($admin){
    try{
        $re=(& "$env:SystemRoot\System32\reagentc.exe" /info | Out-String)
        if($LASTEXITCODE -ne 0 -or $re -notmatch '(?im)Windows RE [^:\r\n]*[:：]\s*(Enabled|已启用)\s*$'){$problems.Add('WinREUnverified')}
    }catch{$problems.Add('WinREUnknown')}
    try{
        $b=Get-BitLockerVolume -MountPoint $env:SystemDrive
        if($b.ProtectionStatus -ne 'Off' -or $b.VolumeStatus -ne 'FullyDecrypted'){$problems.Add('BitLockerReview')}
    }catch{$problems.Add('BitLockerUnknown')}
}else{$problems.Add('WinREUnknown');$problems.Add('BitLockerUnknown')}
try{
    Add-Type -AssemblyName System.Windows.Forms
    if([System.Windows.Forms.SystemInformation]::PowerStatus.PowerLineStatus -ne 'Online'){$problems.Add('ACPowerUnverified')}
}catch{$problems.Add('PowerUnknown')}
try{
    if((Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
       (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')){$problems.Add('BootReview')}
    if((Get-PSDrive -Name $env:SystemDrive.TrimEnd(':')).Free -lt 1GB){$problems.Add('LowDiskSpace')}
}catch{$problems.Add('BootUnknown')}
$log='Microsoft-Windows-Windows Defender/Operational'
$events=@()
try{
    $events=@(Get-WinEvent -FilterHashtable @{LogName=$log;Id=2030,1000,1001,1002,1005;StartTime=(Get-Date).AddDays(-7)} -MaxEvents 16 |
        ForEach-Object { [pscustomobject]@{Id=$_.Id;Utc=$_.TimeCreated.ToUniversalTime().ToString('o')} })
}catch{}
[pscustomobject]@{Blockers=$problems.ToArray();Evidence=$events;Result='Unknown'} | ConvertTo-Json -Depth 4 -Compress

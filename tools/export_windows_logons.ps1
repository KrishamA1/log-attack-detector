<#
.SYNOPSIS
  Export Windows logon events (success 4624, failure 4625, lockout 4740) to a CSV
  file that Log Attack Detector can read.

.DESCRIPTION
  Reading the Security log needs an ADMINISTRATOR PowerShell window.
  Only the fields needed for detection are exported (time, event ID, account,
  source IP, logon type) - no passwords are ever in these events.

.EXAMPLE
  .\tools\export_windows_logons.ps1 -Days 7 -Out my_logons.csv
  python -m logdetect my_logons.csv --html report.html
#>
param(
    [int]$Days = 7,
    [string]$Out = "windows_security.csv"
)

$since = (Get-Date).AddDays(-$Days)
Write-Host "Reading logon events since $since ..."

try {
    $events = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624, 4625, 4740; StartTime = $since } -ErrorAction Stop
} catch [System.Exception] {
    if ($_.Exception.Message -match 'No events were found') {
        Write-Host "No logon events found in the last $Days days."
        exit 0
    }
    Write-Error "Could not read the Security log. Run PowerShell as Administrator. ($($_.Exception.Message))"
    exit 1
}

$rows = foreach ($e in $events) {
    $xml = [xml]$e.ToXml()
    $data = @{}
    foreach ($d in $xml.Event.EventData.Data) { $data[$d.Name] = $d.'#text' }
    [pscustomobject]@{
        TimeCreated    = $e.TimeCreated.ToString('o')
        EventId        = $e.Id
        TargetUserName = $data['TargetUserName']
        IpAddress      = if ($data['IpAddress']) { $data['IpAddress'] } else { '-' }
        LogonType      = $data['LogonType']
    }
}

$rows | Sort-Object TimeCreated | Export-Csv -Path $Out -NoTypeInformation -Encoding UTF8
Write-Host "Exported $($rows.Count) events to $Out"

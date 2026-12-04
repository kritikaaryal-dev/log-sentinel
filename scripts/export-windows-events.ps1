<#
.SYNOPSIS
    Export Windows Security events to a CSV that LogSentinel can analyze.

.DESCRIPTION
    Collects logon (4624, 4625), account creation (4720), group membership (4732)
    and log-cleared (1102) events and writes them with the columns LogSentinel expects:
    TimeCreated, EventID, Computer, User, SourceIP, LogonType, Group, Actor

    Run from an elevated (Administrator) PowerShell: reading the Security log needs admin rights.

.EXAMPLE
    .\export-windows-events.ps1 -Days 3 -OutFile C:\Temp\windows_security.csv
#>
param(
    [int]$Days = 7,
    [string]$OutFile = "windows_security.csv"
)

$ids = 4624, 4625, 4720, 4732, 1102
$filter = @{ LogName = 'Security'; Id = $ids; StartTime = (Get-Date).AddDays(-$Days) }

try {
    $events = Get-WinEvent -FilterHashtable $filter -ErrorAction Stop
} catch {
    Write-Warning "No matching events found (or not running as Administrator): $($_.Exception.Message)"
    $events = @()
}

function Resolve-Sid([string]$sid) {
    if (-not $sid -or $sid -eq '-') { return '' }
    try {
        $account = (New-Object System.Security.Principal.SecurityIdentifier($sid)).Translate(
            [System.Security.Principal.NTAccount]).Value
        return $account.Split('\')[-1]
    } catch {
        return $sid
    }
}

$rows = foreach ($e in $events) {
    $xml = [xml]$e.ToXml()
    $data = @{}
    foreach ($d in $xml.Event.EventData.Data) { $data[$d.Name] = $d.'#text' }

    $row = [ordered]@{
        TimeCreated = $e.TimeCreated.ToString('o')
        EventID     = $e.Id
        Computer    = $e.MachineName
        User        = ''
        SourceIP    = ''
        LogonType   = ''
        Group       = ''
        Actor       = ''
    }

    switch ($e.Id) {
        { $_ -in 4624, 4625 } {
            $row.User      = $data['TargetUserName']
            $row.SourceIP  = $data['IpAddress']
            $row.LogonType = $data['LogonType']
        }
        4720 {
            $row.User  = $data['TargetUserName']
            $row.Actor = $data['SubjectUserName']
        }
        4732 {
            # Local accounts often log MemberName as '-', so fall back to the SID.
            $member = $data['MemberName']
            if (-not $member -or $member -eq '-') { $member = Resolve-Sid $data['MemberSid'] }
            elseif ($member -match '^CN=([^,]+)') { $member = $Matches[1] }
            $row.User  = $member
            $row.Group = $data['TargetUserName']
            $row.Actor = $data['SubjectUserName']
        }
        1102 {
            $row.Actor = $xml.Event.UserData.LogFileCleared.SubjectUserName
        }
    }
    [pscustomobject]$row
}

$rows | Sort-Object TimeCreated | Export-Csv -Path $OutFile -NoTypeInformation -Encoding UTF8
Write-Host "Exported $(@($rows).Count) events to $OutFile"

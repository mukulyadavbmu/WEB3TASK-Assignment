# Export existing Sysmon Event ID 1 (ProcessCreate) and optional Event ID 8 (CreateRemoteThread) records to NDJSON.
# This script does not install Sysmon, change policy, or query remote hosts.
[CmdletBinding()]
param(
    [ValidateRange(1, 168)][int]$Hours = 24,
    [Parameter(Mandatory = $true)][string]$OutputPath,
    [ValidateSet(1, 8)][int[]]$EventIds = @(1),
    [switch]$Redact
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-DataField {
    param([hashtable]$Map, [string]$Key)
    if ($Map.ContainsKey($Key)) { return [string]$Map[$Key] }
    return ''
}

function Protect-SensitiveText {
    param([string]$Value, [switch]$EnableRedact)
    if (-not $EnableRedact -or -not $Value) { return $Value }
    return ($Value -replace '(?i)([A-Z]:\\Users\\)([^\\]+)', '$1<REDACTED>')
}

$logName = 'Microsoft-Windows-Sysmon/Operational'
try {
    Get-WinEvent -ListLog $logName -ErrorAction Stop | Out-Null
} catch {
    throw 'Sysmon Operational log is not available. Configure Sysmon separately with lab-owner approval.'
}
$startTime = (Get-Date).AddHours(-$Hours)
$records = @(
    Get-WinEvent -FilterHashtable @{ LogName = $logName; Id = $EventIds; StartTime = $startTime } -ErrorAction SilentlyContinue
)
$lines = New-Object 'System.Collections.Generic.List[string]'
foreach ($record in $records) {
    [xml]$xml = $record.ToXml()
    $data = @{}
    foreach ($node in $xml.Event.EventData.Data) {
        $nameAttr = $node.GetAttribute('Name')
        if ($nameAttr) {
            # Use InnerText so empty <Data Name="..."/> elements never throw under StrictMode.
            $data[$nameAttr] = [string]$node.InnerText
        }
    }
    $timestamp = Get-DataField -Map $data -Key 'UtcTime'
    if (-not $timestamp) {
        $timeCreated = $xml.Event.System.SelectSingleNode('*[local-name()="TimeCreated"]')
        if ($timeCreated) { $timestamp = [string]$timeCreated.GetAttribute('SystemTime') }
    }
    $eventId = [string]$record.Id
    $userVal = Get-DataField -Map $data -Key 'User'
    if ($Redact -and $userVal) { $userVal = '<REDACTED_USER>' }

    if ($eventId -eq '8') {
        $row = [ordered]@{
            event_id = '8'
            timestamp_utc = $timestamp
            source_image = (Protect-SensitiveText -Value (Get-DataField -Map $data -Key 'SourceImage') -EnableRedact:$Redact)
            target_image = (Protect-SensitiveText -Value (Get-DataField -Map $data -Key 'TargetImage') -EnableRedact:$Redact)
            source_process_guid = (Get-DataField -Map $data -Key 'SourceProcessGuid')
            target_process_guid = (Get-DataField -Map $data -Key 'TargetProcessGuid')
            source_process_id = (Get-DataField -Map $data -Key 'SourceProcessId')
            target_process_id = (Get-DataField -Map $data -Key 'TargetProcessId')
            start_module = (Protect-SensitiveText -Value (Get-DataField -Map $data -Key 'StartModule') -EnableRedact:$Redact)
            start_function = (Get-DataField -Map $data -Key 'StartFunction')
        }
    } else {
        $row = [ordered]@{
            event_id = '1'
            timestamp_utc = $timestamp
            image = (Protect-SensitiveText -Value (Get-DataField -Map $data -Key 'Image') -EnableRedact:$Redact)
            parent_image = (Protect-SensitiveText -Value (Get-DataField -Map $data -Key 'ParentImage') -EnableRedact:$Redact)
            command_line = (Protect-SensitiveText -Value (Get-DataField -Map $data -Key 'CommandLine') -EnableRedact:$Redact)
            process_guid = (Get-DataField -Map $data -Key 'ProcessGuid')
            parent_process_guid = (Get-DataField -Map $data -Key 'ParentProcessGuid')
            process_id = (Get-DataField -Map $data -Key 'ProcessId')
            parent_process_id = (Get-DataField -Map $data -Key 'ParentProcessId')
            integrity_level = (Get-DataField -Map $data -Key 'IntegrityLevel')
            user = $userVal
            hashes = (Get-DataField -Map $data -Key 'Hashes')
        }
    }
    $lines.Add(($row | ConvertTo-Json -Compress -Depth 4))
}
$fullPath = [System.IO.Path]::GetFullPath($OutputPath)
$directory = [System.IO.Path]::GetDirectoryName($fullPath)
if ($directory -and -not (Test-Path -LiteralPath $directory)) {
    New-Item -ItemType Directory -Path $directory -Force | Out-Null
}
$encoding = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllLines($fullPath, $lines, $encoding)
Write-Host "Exported $($lines.Count) Sysmon records to $fullPath"
if (-not $Redact) {
    Write-Warning 'Command lines and usernames may be sensitive. Sanitize before external sharing (or pass -Redact).'
}

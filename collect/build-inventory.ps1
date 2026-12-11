# Read-only Windows and browser inventory for an authorized lab host.
[CmdletBinding()]
param(
    [string]$OutputPath = ".\windows-inventory.json",
    [switch]$Redact
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-OptionalProperty {
    param([object]$Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    $prop = $Object.PSObject.Properties[$Name]
    if ($null -ne $prop) { return $prop.Value }
    return $null
}

function Protect-LocalPath {
    param([string]$PathValue, [switch]$EnableRedact)
    if (-not $EnableRedact -or -not $PathValue) { return $PathValue }
    return ($PathValue -replace '(?i)([A-Z]:\\Users\\)([^\\]+)', '$1<REDACTED>')
}

$os = Get-CimInstance -ClassName Win32_OperatingSystem
$currentVersion = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'

$rawUbr = Get-OptionalProperty -Object $currentVersion -Name 'UBR'
$ubrValue = $null
if ($null -ne $rawUbr -and "$rawUbr" -ne '') { $ubrValue = [int]$rawUbr }

$buildNumber = [string](Get-OptionalProperty -Object $os -Name 'BuildNumber')
$fullBuild = if ($null -ne $ubrValue) { "$buildNumber.$ubrValue" } else { $buildNumber }

$displayVersion = [string](Get-OptionalProperty -Object $currentVersion -Name 'DisplayVersion')
if (-not $displayVersion) {
    $displayVersion = [string](Get-OptionalProperty -Object $currentVersion -Name 'ReleaseId')
}
$productName = [string](Get-OptionalProperty -Object $currentVersion -Name 'ProductName')

$lastBootRaw = Get-OptionalProperty -Object $os -Name 'LastBootUpTime'
$lastBootUtc = if ($lastBootRaw -is [datetime]) { $lastBootRaw.ToUniversalTime().ToString('o') } else { $null }

$hotfixes = @()
try {
    $hotfixes = @(
        Get-HotFix |
            Sort-Object {
                $inst = Get-OptionalProperty -Object $_ -Name 'InstalledOn'
                if ($inst -is [datetime]) { $inst } else { [datetime]::MinValue }
            } -Descending |
            Select-Object -First 30
    )
} catch {
    Write-Warning "Unable to enumerate hotfixes: $($_.Exception.Message)"
}

$programFilesX86 = [Environment]::GetFolderPath('ProgramFilesX86')
$localAppData = $env:LOCALAPPDATA
$browserCandidates = @(
    "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
    "$programFilesX86\Google\Chrome\Application\chrome.exe",
    "$localAppData\Google\Chrome\Application\chrome.exe",
    "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe",
    "$programFilesX86\Microsoft\Edge\Application\msedge.exe",
    "$localAppData\Microsoft\Edge\Application\msedge.exe",
    "$env:ProgramFiles\BraveSoftware\Brave-Browser\Application\brave.exe",
    "$programFilesX86\BraveSoftware\Brave-Browser\Application\brave.exe",
    "$localAppData\BraveSoftware\Brave-Browser\Application\brave.exe",
    "$env:ProgramFiles\Vivaldi\Application\vivaldi.exe",
    "$localAppData\Vivaldi\Application\vivaldi.exe",
    "$env:ProgramFiles\Opera\opera.exe",
    "$localAppData\Programs\Opera\opera.exe"
)
$browsers = @()
foreach ($candidate in ($browserCandidates | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique)) {
    $file = Get-Item -LiteralPath $candidate
    $signature = Get-AuthenticodeSignature -FilePath $candidate
    $signerCert = Get-OptionalProperty -Object $signature -Name 'SignerCertificate'
    $browsers += [ordered]@{
        name = $file.Name
        path = (Protect-LocalPath -PathValue $file.FullName -EnableRedact:$Redact)
        file_version = $file.VersionInfo.FileVersion
        product_version = $file.VersionInfo.ProductVersion
        sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $candidate).Hash.ToLowerInvariant()
        authenticode_status = $signature.Status.ToString()
        signer_subject = if ($signerCert) { $signerCert.Subject } else { $null }
    }
}

$result = [ordered]@{
    schema = 'bluemoon-readonly-inventory-v1'
    captured_utc = (Get-Date).ToUniversalTime().ToString('o')
    host_name = if ($Redact) { '<REDACTED_HOST>' } else { $env:COMPUTERNAME }
    redacted = [bool]$Redact
    windows = [ordered]@{
        caption = [string](Get-OptionalProperty -Object $os -Name 'Caption')
        version = [string](Get-OptionalProperty -Object $os -Name 'Version')
        build_number = $buildNumber
        display_version = $displayVersion
        product_name = $productName
        ubr = $ubrValue
        full_build = $fullBuild
        architecture = [string](Get-OptionalProperty -Object $os -Name 'OSArchitecture')
        last_boot_utc = $lastBootUtc
        recent_hotfixes = @($hotfixes | ForEach-Object {
            [ordered]@{
                hotfix_id = [string](Get-OptionalProperty -Object $_ -Name 'HotFixID')
                installed_on = [string](Get-OptionalProperty -Object $_ -Name 'InstalledOn')
                description = [string](Get-OptionalProperty -Object $_ -Name 'Description')
            }
        })
    }
    browsers = $browsers
    vulnerability_status = 'not_assessed'
    notes = @(
        'This inventory does not determine CVE status by build number alone.'
        'Compare exact product/release/build and cumulative update with the current Microsoft and browser vendor advisories.'
    )
}

# Use the caller-provided path directly; create its parent if needed.
$fullPath = [System.IO.Path]::GetFullPath($OutputPath)
$directory = [System.IO.Path]::GetDirectoryName($fullPath)
if ($directory -and -not (Test-Path -LiteralPath $directory)) {
    New-Item -ItemType Directory -Path $directory -Force | Out-Null
}
$encoding = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($fullPath, ($result | ConvertTo-Json -Depth 8), $encoding)
Write-Host "Wrote read-only inventory: $fullPath"
if (-not $Redact) {
    Write-Warning 'Review and redact host name, local paths and other sensitive fields before sharing (or pass -Redact).'
}

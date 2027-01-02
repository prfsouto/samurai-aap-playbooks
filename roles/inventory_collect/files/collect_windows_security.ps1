# Native observations only. Failed reads terminate instead of publishing absence.
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$versionPath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$cv = Get-ItemProperty -LiteralPath $versionPath
if ($null -eq $cv.UBR -or -not $cv.CurrentBuild -or -not $cv.InstallationType) {
    throw 'Windows build, UBR or installation type was not observed'
}
function Get-RebootObservation {
    $markers = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootInProgress',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\PackagesPending',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    )
    $present = @($markers | Where-Object { Test-Path -LiteralPath $_ })
    $session = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
    $renamePending = $null -ne $session.PendingFileRenameOperations
    [pscustomobject]@{ pending = ($present.Count -gt 0 -or $renamePending) }
}
$rebootBefore = Get-RebootObservation
$bootBefore = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')
$hotfixes = @(Get-HotFix | ForEach-Object { $_.HotFixID } | Sort-Object)
function Get-RuntimeVersions([string]$Name) {
    $versions = @()
    foreach ($base in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) {
        if (-not $base) { continue }
        $path = Join-Path $base "dotnet\shared\$Name"
        if (Test-Path -LiteralPath $path) {
            $versions += @(Get-ChildItem -LiteralPath $path -Directory | ForEach-Object { $_.Name })
        }
    }
    return @($versions | Sort-Object -Unique)
}
function Get-FrameworkFileVersions {
    $versions = [ordered]@{}
    $folders = [ordered]@{ x64 = 'Framework64'; x86 = 'Framework' }
    foreach ($arch in $folders.Keys) {
        $versions[$arch] = [ordered]@{}
        foreach ($file in @('clr.dll', 'mscorlib.dll')) {
            try {
                $path = Join-Path $env:windir "Microsoft.NET\$($folders[$arch])\v4.0.30319\$file"
                $info = (Get-Item -LiteralPath $path).VersionInfo
            } catch {
                # An incomplete set cannot prove the Framework patch level.
                return $null
            }
            $parts = @($info.FileMajorPart, $info.FileMinorPart, $info.FileBuildPart, $info.FilePrivatePart)
            if ($parts -contains $null -or $info.FileMajorPart -le 0) { return $null }
            $versions[$arch][$file] = $parts -join '.'
        }
    }
    return $versions
}
$edge = $null
foreach ($base in @(${env:ProgramFiles(x86)}, $env:ProgramFiles)) {
    if (-not $base) { continue }
    $path = Join-Path $base 'Microsoft\Edge\Application\msedge.exe'
    if (Test-Path -LiteralPath $path) {
        $version = (Get-Item -LiteralPath $path).VersionInfo.ProductVersion
        if (-not $version) { throw 'Edge executable version was not observed' }
        if ($edge -and $edge -ne $version) { throw 'Distinct Edge executable versions require reconciliation' }
        $edge = $version
    }
}
$framework = $null
$frameworkPath = 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full'
if (Test-Path -LiteralPath $frameworkPath) {
    $value = Get-ItemProperty -LiteralPath $frameworkPath
    $framework = [pscustomobject]@{ release = $value.Release; version = [string]$value.Version }
    $filesBefore = Get-FrameworkFileVersions
}
$dotnet = @(Get-RuntimeVersions 'Microsoft.NETCore.App')
$aspnetcore = @(Get-RuntimeVersions 'Microsoft.AspNetCore.App')
$windowsDesktop = @(Get-RuntimeVersions 'Microsoft.WindowsDesktop.App')
function Get-AwsPvObservation {
    try {
        $systems = @(Get-CimInstance -ClassName Win32_ComputerSystem)
        $disks = @(Get-Disk | Where-Object { $_.IsBoot -eq $true })
        if ($systems.Count -ne 1 -or $disks.Count -ne 1) { return $null }
        $components = @('xenbus', 'xeniface', 'xennet', 'xenvbd', 'xenvif')
        $drivers = @(
            foreach ($driver in @(Get-CimInstance -ClassName Win32_SystemDriver)) {
                if ($driver.Name -notin $components) { continue }
                if ($driver.Started -isnot [bool]) { return $null }
                [pscustomobject]@{
                    name = ([string]$driver.Name).ToLowerInvariant()
                    state = [string]$driver.State
                    started = $driver.Started
                }
            }
        )
        return [pscustomobject]@{
            manufacturer = ([string]$systems[0].Manufacturer).Trim()
            instance_type = ([string]$systems[0].Model).Trim().ToLowerInvariant()
            boot_bus = [string]$disks[0].BusType
            boot_model = ([string]$disks[0].FriendlyName).Trim()
            boot_serial = ([string]$disks[0].SerialNumber).Trim().ToLowerInvariant()
            drivers = @($drivers | Sort-Object name)
        }
    } catch {
        # An unavailable guest observation must not certify an unused driver.
        return $null
    }
}
function Get-VisualCppObservation {
    try {
        if (-not [Environment]::Is64BitProcess) { return $null }
        $runtime = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64'
        if ($runtime.Installed -isnot [int] -or $runtime.Installed -ne 1) { return $null }
        $files = @(
            foreach ($name in @('vcruntime140.dll', 'msvcp140.dll')) {
                $path = Join-Path $env:windir "System32\$name"
                $before = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
                $file = (Get-Item -LiteralPath $path).VersionInfo
                $signature = Get-AuthenticodeSignature -LiteralPath $path
                $after = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
                if (-not $before -or $before -ne $after) { return $null }
                [pscustomobject]@{
                    name = $name
                    version = @($file.FileMajorPart, $file.FileMinorPart, $file.FileBuildPart, $file.FilePrivatePart) -join '.'
                    signature = [string]$signature.Status
                    signer = $signature.SignerCertificate.GetNameInfo('SimpleName', $false)
                    sha256 = $after.ToLowerInvariant()
                }
            }
        )
        return [pscustomobject]@{
            installed = $true
            arch = 'x64'
            version = ([string]$runtime.Version) -replace '^v', ''
            files = $files
        }
    } catch {
        # The registry label alone cannot identify the installed runtime.
        return $null
    }
}
$technology = [pscustomobject]@{
    schema = 'samurai.windows_technology/v1'
    aws = Get-AwsPvObservation
    visual_cpp = Get-VisualCppObservation
}
$rebootAfter = Get-RebootObservation
$bootAfter = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')
$hotfixesAfter = @(Get-HotFix | ForEach-Object { $_.HotFixID } | Sort-Object)
$cvAfter = Get-ItemProperty -LiteralPath $versionPath
if ($framework -and $filesBefore) {
    $filesAfter = Get-FrameworkFileVersions
    if ($filesAfter) {
        if (($filesBefore | ConvertTo-Json -Compress) -ne ($filesAfter | ConvertTo-Json -Compress)) {
            throw 'Windows patch/reboot observation changed during collection'
        }
        $framework | Add-Member -NotePropertyName file_versions -NotePropertyValue $filesBefore
    }
}
if ($cv.CurrentBuild -ne $cvAfter.CurrentBuild -or $cv.UBR -ne $cvAfter.UBR -or
    $cv.InstallationType -ne $cvAfter.InstallationType -or
    $rebootBefore.pending -ne $rebootAfter.pending -or $bootBefore -ne $bootAfter -or
    ($hotfixes -join ',') -ne ($hotfixesAfter -join ',')) {
    throw 'Windows patch/reboot observation changed during collection'
}
[pscustomobject]@{
    schema = 'samurai.windows_security_inventory/v1'
    status = 'observed'
    current_build = [string]$cv.CurrentBuild
    ubr = $cv.UBR
    installation_type = [string]$cv.InstallationType
    hotfixes = $hotfixes
    reboot_pending = $rebootAfter.pending
    last_boot_at = $bootAfter
    patch_observation_stable = $true
    edge = $edge
    dotnet = $dotnet
    aspnetcore = $aspnetcore
    windowsdesktop = $windowsDesktop
    dotnet_framework = $framework
    technology_evidence = $technology
} | ConvertTo-Json -Depth 5 -Compress

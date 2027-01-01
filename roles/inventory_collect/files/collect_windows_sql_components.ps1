$ErrorActionPreference = 'Stop'

function Get-SqlComponentRef([string]$Value) {
    $hash = [Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($Value))).Replace('-', '').ToLowerInvariant() }
    finally { $hash.Dispose() }
}

function Read-SqlRegistry($Key, [string]$Name) {
    [string]$Key.GetValue($Name, '', 'DoNotExpandEnvironmentNames')
}

function Open-SqlRegistry([string]$View) {
    [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', $View)
}

function Get-SqlInstallerMetadata {
    New-Object -ComObject WindowsInstaller.Installer
}

function Find-SqlRegistration($Product, $Instance, $Installer) {
    $entries = @(foreach ($view in 'Registry64','Registry32') {
        $arch = if ($view -eq 'Registry64') { 'amd64' } else { 'x86' }
        $base = Open-SqlRegistry $view
        try {
            $arp = $base.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', $false)
            try {
                $keys = @($arp.GetSubKeyNames() | Where-Object { $_ -eq $Product })
                foreach ($name in $keys) {
                    $entry = $arp.OpenSubKey($name, $false)
                    try {
                        $label = Read-SqlRegistry $entry 'DisplayName'
                        $version = Read-SqlRegistry $entry 'DisplayVersion'
                        $publisher = Read-SqlRegistry $entry 'Publisher'
                        $owner = Read-SqlRegistry $entry 'InstanceId'
                        if (!$label -or !$version -or !$publisher -or ($owner -and $owner -ine $Instance) -or
                            (Read-SqlRegistry $entry 'WindowsInstaller') -ne '1' -or
                            $Installer.ProductInfo($Product, 'InstalledProductName') -cne $label -or
                            $Installer.ProductInfo($Product, 'VersionString') -cne $version -or
                            $Installer.ProductInfo($Product, 'Publisher') -cne $publisher) {
                            throw 'unverified SQL product'
                        }
                        [ordered]@{
                            scope = if ($owner) { 'instance' } else { 'shared' }
                            program_id = Get-SqlComponentRef ($label + [char]0 + $version + [char]0 + $arch)
                            registration = Get-SqlComponentRef ($arch + [char]0 + $name)
                            publisher_ref = Get-SqlComponentRef $publisher
                            arch = $arch
                        }
                    } finally { $entry.Dispose() }
                }
            } finally { $arp.Dispose() }
        } finally { $base.Dispose() }
    })
    if ($entries.Count -ne 1) { throw 'missing or ambiguous SQL registration' }
    return $entries[0]
}

function Get-LocalMsiFeatures($Installer, [string]$Code) {
    $features = @($Installer.Features($Code))
    if (!$features.Count -or $features.Count -gt 512) { throw 'incomplete SQL feature inventory' }
    foreach ($name in $features) {
        if (!$name) { throw 'unknown SQL feature' }
        $state = $Installer.FeatureState($Code, $name)
        if ($state -eq 3) { Get-SqlComponentRef $name }
        elseif ($state -notin 1,2) { throw 'unknown or remote SQL feature state' }
    }
}

function Read-SqlProduct($Key, $Component, $Instance, $Installer, $Engine) {
    $product = Read-SqlRegistry $Key 'ProductCode'
    if (!$product) { return }
    if ($product -notmatch '^\{[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\}$') { throw 'bad product code' }
    $package = [string]$Installer.ProductInfo($product, 'PackageCode')
    if ($package -notmatch '^\{[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\}$') { throw 'unknown package code' }
    $program = Find-SqlRegistration $product $Instance $Installer
    $program.package_ref = Get-SqlComponentRef $package.ToUpperInvariant()
    $program.component_ref = Get-SqlComponentRef $Component.ToUpperInvariant()
    $program.engine = ($product -ieq $Engine)
    $program.features = @(Get-LocalMsiFeatures $Installer $product | Sort-Object)
    $program.patch_level = Read-SqlRegistry $Key 'PatchLevel'
    if ($program.patch_level -and $program.patch_level -notmatch '^[0-9]{1,5}(\.[0-9]{1,5}){3}\z') { throw 'invalid patch level' }
    if ($program.engine -and ($program.scope -ne 'instance' -or $program.arch -ne 'amd64' -or !$program.patch_level)) {
        throw 'unknown SQL engine owner'
    }
    if (!$program.features.Count) { throw 'no local SQL feature' }
    return $program
}

function Read-SqlOwner($Service, $Base, $Installer, $Clock) {
    if ($Clock.Elapsed.TotalSeconds -ge 60) { throw 'SQL component observation timed out' }
    $serviceName = $Service.Name.ToUpperInvariant()
    $name = if ($serviceName -eq 'MSSQLSERVER') { $serviceName } else { $serviceName.Substring(6) }
    if ($name -cnotmatch '^[A-Z][A-Z0-9_$#]{0,15}$' -or $Service.State -ne 'Running' -or !$Service.ProcessId) {
        throw 'SQL service unavailable'
    }
    $root = 'SOFTWARE\Microsoft\Microsoft SQL Server'
    $names = $Base.OpenSubKey("$root\Instance Names\SQL", $false)
    try { $id = Read-SqlRegistry $names $name } finally { $names.Dispose() }
    if ($id -notmatch '^MSSQL[0-9]+\.[A-Z0-9_$#-]{1,32}$') { throw 'unknown SQL instance' }
    $setup = $Base.OpenSubKey("$root\$id\Setup", $false)
    try {
        $engine = Read-SqlRegistry $setup 'ProductCode'
        $folder = Read-SqlRegistry $setup 'SQLBinRoot'
        $build = Read-SqlRegistry $setup 'PatchLevel'
        $featureList = Read-SqlRegistry $setup 'FeatureList'
        $processes = @(Get-CimInstance Win32_Process -Property ProcessId,ExecutablePath -Filter ("ProcessId=" + [uint32]$Service.ProcessId))
        $expected = $folder.TrimEnd('\') + '\sqlservr.exe'
        if ($build -notmatch '^[0-9]{1,5}(\.[0-9]{1,5}){3}\z') { throw 'invalid instance build' }
        if (!$engine -or !$featureList -or $expected -notmatch '^[A-Z]:\\[^%:*?"<>|]+$' -or
            $processes.Count -ne 1 -or $processes[0].ProcessId -ne $Service.ProcessId -or
            $processes[0].ExecutablePath -ine $expected) { throw 'SQL service identity changed' }
        $products = @(foreach ($component in $setup.GetSubKeyNames()) {
            if ($Clock.Elapsed.TotalSeconds -ge 60) { throw 'SQL component observation timed out' }
            $key = $setup.OpenSubKey($component, $false)
            try { Read-SqlProduct $key $component $id $Installer $engine } finally { $key.Dispose() }
        })
        if ($products.Count -gt 128 -or @($products | Where-Object { $_.engine }).Count -ne 1) {
            throw 'incomplete SQL engine registration'
        }
        return [ordered]@{
            service_ref = Get-SqlComponentRef $serviceName
            process_ref = Get-SqlComponentRef $expected.ToLowerInvariant()
            instance_ref = Get-SqlComponentRef $id.ToUpperInvariant()
            feature_list_ref = Get-SqlComponentRef $featureList
            patch_level = $build
            products = @($products | Sort-Object { $_.registration })
        }
    } finally { $setup.Dispose() }
}

function Read-SqlComponentOwners {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $base = Open-SqlRegistry 'Registry64'
    try {
        $installer = Get-SqlInstallerMetadata
        $services = @(Get-CimInstance Win32_Service -Property Name,State,ProcessId |
            Where-Object { $_.Name -match '^MSSQL(SERVER|\$.+)$' })
        if (!$services.Count -or $services.Count -gt 50) { throw 'unexpected SQL service count' }
        foreach ($service in $services) { Read-SqlOwner $service $base $installer $clock }
    } finally { $base.Dispose() }
}

try {
    $result = [ordered]@{status='observed'; owners=@(Read-SqlComponentOwners)}
} catch {
    $result = [ordered]@{status='unavailable'; owners=@()}
}
$result | ConvertTo-Json -Depth 8 -Compress

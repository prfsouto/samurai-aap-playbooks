$ErrorActionPreference = 'Stop'
$sqlClock = [Diagnostics.Stopwatch]::StartNew()

function Test-SqlBudget {
    # Leave time for the last bounded call, cleanup, serialization and transport within the 90-second task.
    return $sqlClock.Elapsed.TotalSeconds -lt 60
}

function Assert-SqlBudget {
    if (!(Test-SqlBudget)) { throw 'budget_exhausted' }
}

function Get-SqlReference([string]$Value) {
    $hash = [Security.Cryptography.SHA256]::Create()
    try {
        return [BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($Value))).Replace('-', '').ToLowerInvariant()
    } finally { $hash.Dispose() }
}

function New-LocalSqlSettings([string]$Instance) {
    $settings = [System.Data.SqlClient.SqlConnectionStringBuilder]::new()
    $address = if ($Instance) { "lpc:.\$Instance" } else { 'lpc:.' }
    # Windows PowerShell treats property assignment on this builder as a keyword lookup.
    $settings.set_DataSource($address)
    $settings.set_IntegratedSecurity($true)
    $settings.set_InitialCatalog('master')
    $settings.set_ApplicationIntent('ReadOnly')
    $settings.set_ConnectTimeout(4)
    $settings.set_Pooling($false)
    $settings.set_ConnectRetryCount(0)
    return $settings
}

function Open-LocalSql([string]$Instance) {
    $settings = New-LocalSqlSettings $Instance
    $connection = [System.Data.SqlClient.SqlConnection]::new($settings.get_ConnectionString())
    try { $connection.Open(); return $connection }
    catch { $connection.Dispose(); throw 'local_session_unavailable' }
}

function Read-SqlMetadata($Session, [string]$Query) {
    Assert-SqlBudget
    $command = $Session.CreateCommand()
    try {
        $command.CommandText = $Query
        $command.CommandTimeout = 6
        $reader = $command.ExecuteReader()
        try {
            while ($reader.Read()) {
                Assert-SqlBudget
                $row = @{}
                for ($index = 0; $index -lt $reader.FieldCount; $index++) {
                    $row[$reader.GetName($index)] = if (!$reader.IsDBNull($index)) { $reader.GetValue($index) }
                }
                [pscustomobject]$row
            }
        } finally { $reader.Dispose() }
    } finally { $command.Dispose() }
}

function Read-SqlFileSample($Session) {
    Read-SqlMetadata $Session @'
SELECT TOP (4097) f.database_id, f.file_id, f.type, f.physical_name, io.num_of_writes
FROM sys.master_files AS f
LEFT JOIN sys.dm_io_virtual_file_stats(NULL, NULL) AS io
  ON io.database_id = f.database_id AND io.file_id = f.file_id
ORDER BY f.database_id, f.file_id
'@
}

function Get-SqlSystemDriveRef {
    try {
        Assert-SqlBudget
        $systems = @(Get-CimInstance -ClassName Win32_OperatingSystem -Property SystemDrive -OperationTimeoutSec 6 -ErrorAction Stop)
        if ($systems.Count -eq 1 -and $systems[0].SystemDrive -match '^[A-Z]:\z') {
            return Get-SqlReference ($systems[0].SystemDrive.ToUpperInvariant() + '\')
        }
    } catch { return $null }
    return $null
}

function Get-SqlMounts {
    Assert-SqlBudget
    $partitions = Get-CimInstance -Namespace 'root/Microsoft/Windows/Storage' -ClassName MSFT_Partition -Property Guid,AccessPaths,MbrType -OperationTimeoutSec 6 -ErrorAction Stop
    foreach ($partition in $partitions) {
        Assert-SqlBudget
        $guid = ([string]$partition.Guid).Trim('{}').ToLowerInvariant()
        $partitionRef = if ($guid) { Get-SqlReference $guid } else { $null }
        $volumeRef = $null
        if (!$guid -and $partition.MbrType -eq 7) {
            $links = @($partition.AccessPaths | Where-Object { $_ -like '\\?\Volume{*' })
            if ($links.Count -eq 1 -and $links[0] -match '^\\\\\?\\Volume\{([0-9a-f-]{36})\}\\\z') {
                $id = [guid]::Empty
                if ([guid]::TryParseExact($Matches[1], 'D', [ref]$id) -and $id -ne [guid]::Empty) {
                    $volumeRef = Get-SqlReference ('volume:' + $id.ToString('D'))
                }
            }
        }
        foreach ($access in $partition.AccessPaths) {
            if ($access -notmatch '^[A-Za-z]:\\') { continue }
            $root = ([string]$access).TrimEnd('\').ToUpperInvariant() + '\'
            # Keep an unverified child mount in the lookup so it cannot inherit the parent volume.
            [pscustomobject]@{
                Path=$root; Partition=$partitionRef; Volume=$volumeRef
                Mount=if ($partitionRef -or $volumeRef) { Get-SqlReference $root } else { $null }
            }
        }
    }
}

function Convert-SqlFiles($Before, $After, $Mounts, [string]$ServiceRef) {
    if (!$Before.Count -or $Before.Count -gt 4096 -or $Before.Count -ne $After.Count) { throw 'file_inventory_incomplete' }
    for ($i = 0; $i -lt $Before.Count; $i++) {
        Assert-SqlBudget
        $file = $Before[$i]
        $second = $After[$i]
        if (!$file.physical_name -or $file.physical_name -cne $second.physical_name -or
            $file.database_id -ne $second.database_id -or $file.file_id -ne $second.file_id -or
            $file.type -ne $second.type) { throw 'file_inventory_changed' }
        $path = $file.physical_name.ToUpperInvariant()
        $matchesByDepth = @($Mounts | Where-Object { $path.StartsWith($_.Path, [StringComparison]::Ordinal) } |
            Sort-Object { $_.Path.Length } -Descending)
        $mount = $null
        if ($matchesByDepth.Count -eq 1 -or ($matchesByDepth.Count -gt 1 -and
            $matchesByDepth[0].Path.Length -gt $matchesByDepth[1].Path.Length)) { $mount = $matchesByDepth[0] }
        $database = Get-SqlReference "$ServiceRef|$($file.database_id)"
        $record = [ordered]@{
            database_ref = $database
            file_ref = Get-SqlReference "$database|$($file.file_id)|$path"
            scope = if ($file.database_id -le 4) { 'system' } else { 'user' }
            role = switch ($file.type) { 0 { 'data' } 1 { 'log' } default { 'other' } }
            partition_ref = $mount.Partition
            mount_ref = $mount.Mount
            writes_before = $file.num_of_writes
            writes_after = $second.num_of_writes
        }
        if ($mount.Volume) { $record.volume_ref = $mount.Volume }
        $record
    }
}

function Read-SqlInstance($Service, $Observation) {
    $name = $Service.Name.ToUpperInvariant()
    $instance = if ($name -eq 'MSSQLSERVER') { '' } else { $name.Substring(6) }
    $result = [ordered]@{
        service_ref = Get-SqlReference $name
        kind = if ($instance) { 'named' } else { 'default' }
        status = 'service_inactive'
        metadata = $null
    }
    if ($Service.State -ne 'Running') { return $result }
    if ($instance -and $instance -notmatch '^[A-Z][A-Z0-9_$#]{0,15}$') {
        $result.status = 'unsupported_instance'
        return $result
    }
    $session = $null
    try {
        Assert-SqlBudget
        $result.status = 'session_unavailable'
        $session = Open-LocalSql $instance
        $result.status = 'metadata_unavailable'
        $properties = Read-SqlMetadata $session @'
SELECT SERVERPROPERTY('ProcessID') AS process_id, SERVERPROPERTY('InstanceName') AS instance_name,
       SERVERPROPERTY('Edition') AS edition, SERVERPROPERTY('ProductVersion') AS build,
       SERVERPROPERTY('IsFullTextInstalled') AS full_text, SERVERPROPERTY('FilestreamEffectiveLevel') AS filestream,
       SERVERPROPERTY('IsClustered') AS clustered, SERVERPROPERTY('IsHadrEnabled') AS always_on,
       HAS_PERMS_BY_NAME(NULL, NULL, 'VIEW ANY DATABASE') AS can_list,
       HAS_PERMS_BY_NAME(NULL, NULL, 'VIEW ANY DEFINITION') AS can_describe
'@
        if (!$Service.ProcessId -or $properties.process_id -ne $Service.ProcessId -or
            [string]$properties.instance_name -ine $instance) {
            $result.status = 'session_identity_mismatch'
            return $result
        }
        $edition = switch -Regex ([string]$properties.edition) {
            '\bDeveloper\b' { 'developer'; break }
            '\bExpress\b' { 'express'; break }
            '\bStandard\b' { 'standard'; break }
            '\bEnterprise\b' { 'enterprise'; break }
            default { 'other' }
        }
        if ($properties.build -notmatch '^[0-9]+(\.[0-9]+){3}$') { return $result }
        $metadata = [ordered]@{
            edition = $edition
            build = [string]$properties.build
            features = [ordered]@{
                full_text = $properties.full_text
                filestream = $properties.filestream
                clustered = $properties.clustered
                always_on = $properties.always_on
            }
            files = @()
            first_read = $null
            second_read = $null
        }
        $result.metadata = $metadata
        $result.status = 'file_inventory_unavailable'
        if ($properties.can_list -ne 1 -or $properties.can_describe -ne 1) { return $result }
        $before = @(Read-SqlFileSample $session)
        $first = [DateTimeOffset]::UtcNow.ToString('o')
        try { $mounts = @(Get-SqlMounts) } catch { $mounts = @() }
        Assert-SqlBudget
        $after = @(Read-SqlFileSample $session)
        $second = [DateTimeOffset]::UtcNow.ToString('o')
        $files = @(Convert-SqlFiles $before $after $mounts $result.service_ref)
        if ($files.volume_ref -and !$Observation.Contains('system_drive_ref')) {
            $Observation.system_drive_ref = Get-SqlSystemDriveRef
        }
        $metadata.files = $files
        $metadata.first_read = $first
        $metadata.second_read = $second
        $result.status = 'observed'
    } catch {
        # Only the measurement stage leaves the host. Provider errors may contain instance names or paths.
        if (!(Test-SqlBudget)) {
            $result.status = 'budget_exhausted'
            $result.metadata = $null
        }
    } finally {
        if ($session) { $session.Dispose() }
    }
    return $result
}

try {
    $services = @(Get-CimInstance -ClassName Win32_Service -Property Name,State,ProcessId -OperationTimeoutSec 6 -ErrorAction Stop |
        Where-Object { $_.Name -match '^MSSQL(SERVER|\$.+)$' } | Sort-Object Name)
    if ($services.Count -gt 50) { throw 'instance_limit' }
    $observed = [ordered]@{discovery='observed'; instances=@()}
    $observed.instances = @(foreach ($service in $services) { Read-SqlInstance $service $observed })
} catch { $observed = [ordered]@{discovery='unavailable'; instances=@()} }
$observed | ConvertTo-Json -Depth 9 -Compress

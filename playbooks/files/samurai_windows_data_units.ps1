[CmdletBinding()]
param([Parameter(Mandatory = $true)][string]$CommandJson)

# Starts, proves or stops the SQL Server instances of a server whose data disks travelled. The disks, the
# instance identity and the elevated token were already checked on this same connection.
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$order = $CommandJson | ConvertFrom-Json
$action = [string]$order.scope.action
$onCandidate = [string]$order.parameters.data_unit_host -ceq 'candidate'
$units = @($order.parameters.units)
$mounts = @($order.parameters.volumes | ForEach-Object { ([string]$_.mount_point).TrimEnd('\') + '\' })
$clock = [Diagnostics.Stopwatch]::StartNew()
$budget = if ($action -ceq 'prove_data_units') { 240 } else { 360 }

function Get-SecondsLeft { [int][Math]::Max(1, $budget - $clock.Elapsed.TotalSeconds) }

function Get-SqlKey([string]$Unit) {
    $name = if ($Unit -eq 'MSSQLSERVER') { $Unit } else { $Unit.Substring(6) }
    $root = 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server'
    $id = [string](Get-ItemProperty -LiteralPath "$root\Instance Names\SQL").$name
    if (!$id) { throw "$Unit is not installed on this server." }
    return "$root\$id"
}

function Open-Sql([string]$Unit) {
    $address = if ($Unit -eq 'MSSQLSERVER') { 'lpc:.' } else { 'lpc:.\' + $Unit.Substring(6) }
    $session = [System.Data.SqlClient.SqlConnection]::new("Data Source=$address;Initial Catalog=master;" +
        'Integrated Security=True;Application Name=SamurAI;Connect Timeout=15;Pooling=False')
    $session.Open()
    return $session
}

function Read-Sql($Session, [string]$Text) {
    $query = $Session.CreateCommand()
    $query.CommandText = $Text
    $query.CommandTimeout = Get-SecondsLeft
    $reader = $query.ExecuteReader()
    try {
        while ($reader.Read()) {
            $row = @{}
            for ($index = 0; $index -lt $reader.FieldCount; $index++) { $row[$reader.GetName($index)] = $reader.GetValue($index) }
            [pscustomobject]$row
        }
    } finally { $reader.Dispose() }
}

function Invoke-Sql($Session, [string]$Text) {
    $query = $Session.CreateCommand()
    $query.CommandText = $Text
    $query.CommandTimeout = Get-SecondsLeft
    [void]$query.ExecuteNonQuery()
}

function Wait-Unit([string]$Name, [string]$State) {
    # A service that fails to start goes back to stopped: waiting only for the wanted state would use the whole time.
    $service = Get-Service -Name $Name
    while ($service.Status -in @('StartPending', 'StopPending') -and (Get-SecondsLeft) -gt 1) {
        Start-Sleep -Milliseconds 500
        $service.Refresh()
    }
    if ([string]$service.Status -cne $State) { throw "$Name did not reach the $($State.ToLowerInvariant()) state." }
}

function Stop-Unit([string]$Name) {
    $service = Get-Service -Name $Name
    if ($service.Status -ne 'Stopped') { $service.Stop() }
    Wait-Unit $Name 'Stopped'
}

function Get-StartFailure([string]$Key) {
    # The reason is in the error log of SQL Server; the service manager only says that it stopped.
    if (!$Key) { return '' }
    try {
        $values = Get-ItemProperty -LiteralPath "$Key\MSSQLServer\Parameters"
        $log = @($values.PSObject.Properties | Where-Object { $_.Name -match '^SQLArg' -and [string]$_.Value -cmatch '^-e' })[0].Value.Substring(2)
        $lines = @(Get-Content -LiteralPath $log -Tail 200)
        for ($index = $lines.Count - 2; $index -ge 0; $index--) {
            if ($lines[$index] -match 'Error: ([0-9]+), Severity: (?:1[1-9]|2[0-9])') {
                return " SQL Server error $($Matches[1]): " + ($lines[$index + 1] -replace '^\S+ \S+ \S+\s+', '')
            }
        }
    } catch { return '' }
    return ''
}

function Start-Unit([string]$Name, [string]$Key = '', [string[]]$Options = @()) {
    try {
        $service = Get-Service -Name $Name
        if ($service.Status -eq 'Stopped') { $service.Start($Options) }
        Wait-Unit $Name 'Running'
    } catch { throw "$Name did not start.$(Get-StartFailure $Key)" }
}

function Initialize-Folder([string]$Folder, [string]$Unit) {
    if (!$Folder -or $Folder -notmatch '^[A-Za-z]:\\' -or (Test-Path -LiteralPath $Folder)) { return }
    New-Item -ItemType Directory -Force -Path $Folder | Out-Null
    & icacls.exe $Folder /grant "NT SERVICE\${Unit}:(OI)(CI)F" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "The folder $Folder could not be given to $Unit." }
}

function Set-SqlSettings([string]$Unit, [string]$Key, $Source) {
    $server = "$Key\MSSQLServer"
    $startup = "$server\Parameters"
    $current = Get-ItemProperty -LiteralPath $startup
    $names = @($current.PSObject.Properties.Name | Where-Object { $_ -match '^SQLArg[0-9]+$' })
    # An error log outside the data disks has no folder here: this server keeps the one its setup created.
    $errorLog = [string]$Source.startup.error_log
    if (!(Test-Path -LiteralPath (Split-Path -Parent $errorLog))) {
        $errorLog = @($names | ForEach-Object { [string]$current.$_ } | Where-Object { $_ -cmatch '^-e' })[0].Substring(2)
    }
    $options = @("-d$($Source.startup.data)", "-e$errorLog", "-l$($Source.startup.log)") +
        @($Source.startup.trace_flags | ForEach-Object { "-T$_" })
    for ($index = 0; $index -lt $options.Count; $index++) {
        New-ItemProperty -LiteralPath $startup -Name "SQLArg$index" -Value $options[$index] -PropertyType String -Force | Out-Null
    }
    foreach ($name in $names | Where-Object { [int]$_.Substring(6) -ge $options.Count }) {
        Remove-ItemProperty -LiteralPath $startup -Name $name
    }
    $folders = [ordered]@{DefaultData = $Source.folders.data; DefaultLog = $Source.folders.log; BackupDirectory = $Source.folders.backup}
    foreach ($name in $folders.Keys) {
        if ($folders[$name]) {
            Initialize-Folder $folders[$name] $Unit
            New-ItemProperty -LiteralPath $server -Name $name -Value $folders[$name] -PropertyType String -Force | Out-Null
        } else { Remove-ItemProperty -LiteralPath $server -Name $name -ErrorAction SilentlyContinue }
    }
    $network = "$server\SuperSocketNetLib"
    Set-ItemProperty -LiteralPath $server -Name LoginMode -Value $(if ($Source.login_mode -ceq 'mixed') { 2 } else { 1 })
    Set-ItemProperty -LiteralPath "$network\Tcp" -Name Enabled -Value ([int][bool]$Source.network.tcp)
    Set-ItemProperty -LiteralPath "$network\Tcp\IPAll" -Name TcpPort -Value ([string]$Source.network.port)
    Set-ItemProperty -LiteralPath "$network\Tcp\IPAll" -Name TcpDynamicPorts -Value $(if ($Source.network.dynamic_port) { '0' } else { '' })
    Set-ItemProperty -LiteralPath "$network\Np" -Name Enabled -Value ([int][bool]$Source.network.named_pipes)
}

function Wait-SqlDatabases($Session, [int]$Expected) {
    do {
        $seen = Read-Sql $Session @'
SELECT COUNT(*) AS total, SUM(CASE WHEN state = 0 THEN 1 ELSE 0 END) AS online,
       SUM(CASE WHEN state IN (3, 4, 5) THEN 1 ELSE 0 END) AS failed FROM sys.databases
'@
        if ($seen.failed) { throw "$($seen.failed) of $($seen.total) databases could not be recovered." }
        if ($seen.total -eq $seen.online) { break }
        Start-Sleep -Seconds 2
    } while ((Get-SecondsLeft) -gt 1)
    if ($seen.online -ne $seen.total) { throw "$($seen.total - $seen.online) of $($seen.total) databases are still not online." }
    if ($seen.total -ne $Expected) { throw "This server has $($seen.total) databases and the source had $Expected." }
}

function Test-SqlIntegrity($Session) {
    # A large database does not fit in the time of a replacement: its full check stays with its owner.
    $size = (Read-Sql $Session 'SELECT SUM(CONVERT(bigint, size)) / 131072 AS gigabytes FROM sys.master_files').gigabytes
    if ($size -gt 20) { return @{status = 'unmeasured'; reason = "integrity_not_checked_$($size)_gb"} }
    try {
        foreach ($database in @(Read-Sql $Session 'SELECT QUOTENAME(name) AS name FROM sys.databases WHERE database_id <> 2 ORDER BY database_id')) {
            Invoke-Sql $Session "DBCC CHECKDB ($($database.name)) WITH NO_INFOMSGS, PHYSICAL_ONLY"
        }
    } catch {
        $failure = $_.Exception.GetBaseException()
        if ($failure -is [System.Data.SqlClient.SqlException] -and $failure.Number -eq -2) {
            return @{status = 'unmeasured'; reason = 'integrity_check_did_not_finish'}
        }
        throw
    }
    return @{status = 'verified'}
}

function Start-SqlOnCandidate($Unit) {
    $name = [string]$Unit.unit
    $source = $Unit.settings
    $key = Get-SqlKey $name
    $build = [string](Get-ItemProperty -LiteralPath "$key\Setup").PatchLevel
    # Another build would change the data files at the first start, and the source could no longer open them.
    if ($build -cne [string]$source.build) { throw "$name has build $build and the source has $($source.build)." }
    Set-Service -Name $name -StartupType Manual
    Stop-Unit $name
    Set-SqlSettings $name $key $source
    $session = $null
    try {
        # One connection, and only this application: local administrators are sysadmin just for this start.
        Start-Unit $name $key @('-mSamurAI')
        $session = Open-Sql $name
        Wait-SqlDatabases $session ([int]$source.databases)
        Invoke-Sql $session @'
DECLARE @old sysname = (SELECT name FROM sys.servers WHERE server_id = 0), @new sysname = CONVERT(sysname, SERVERPROPERTY('ServerName'));
IF @old IS NULL OR @old <> @new
BEGIN
    IF @old IS NOT NULL EXEC sp_dropserver @old;
    EXEC sp_addserver @new, 'local';
END
IF EXISTS (SELECT 1 FROM sys.credentials)
   OR EXISTS (SELECT 1 FROM sys.linked_logins WHERE uses_self_credential = 0 AND remote_name IS NOT NULL)
   OR EXISTS (SELECT 1 FROM sys.databases WHERE is_master_key_encrypted_by_server = 1 OR is_encrypted = 1)
    THROW 50000, 'It keeps passwords or keys that only the previous server can open.', 1;
ALTER SERVICE MASTER KEY FORCE REGENERATE;
'@
        $integrity = Test-SqlIntegrity $session
    } catch { throw "$name did not pass the check of its data: $($_.Exception.GetBaseException().Message)" }
    finally {
        if ($session) { $session.Dispose() }
        Stop-Unit $name
    }
    try {
        Start-Unit $name $key
        Start-SqlCompanions $source
    } catch {
        # Nobody writes here while the replacement waits for a person: a rollback would lose those rows.
        Stop-Unit $name
        throw
    }
    Set-Service -Name $name -StartupType $(if ($Unit.enablement -ceq 'enabled') { 'Automatic' } else { 'Manual' })
    return @{unit = $name; active_state = 'active'; enabled = [string]$Unit.enablement; database = $integrity}
}

function Start-SqlCompanions($Source) {
    foreach ($item in @($Source.services)) {
        $service = Get-Service -Name $item.name -ErrorAction SilentlyContinue
        if (!$service) {
            if ($item.running) { throw "$($item.name) ran on the source and is not installed on this server." }
            continue
        }
        if ($onCandidate) {
            Set-Service -Name $item.name -StartupType $(@{Auto = 'Automatic'; Manual = 'Manual'; Disabled = 'Disabled'}[[string]$item.mode])
        }
        if ($item.running) { Start-Unit $item.name }
    }
}

function Test-SqlUnit($Unit) {
    $name = [string]$Unit.unit
    $row = @{unit = $name; enabled = [string]$Unit.enablement}
    $row.active_state = if ((Get-Service -Name $name).Status -eq 'Running') { 'active' } else { 'inactive' }
    if ($row.active_state -ne 'active') { return $row + @{database = @{status = 'failed'; reason = 'the service is not running'}} }
    try { $session = Open-Sql $name }
    catch { return $row + @{database = @{status = 'unmeasured'; reason = 'local_access_refused'}} }
    try {
        Wait-SqlDatabases $session ([int]$Unit.settings.databases)
        $server = Read-Sql $session @'
SELECT CONVERT(nvarchar(128), SERVERPROPERTY('ProductVersion')) AS build, CONVERT(int, SERVERPROPERTY('IsSingleUser')) AS single_user,
       CASE WHEN @@SERVERNAME = CONVERT(sysname, SERVERPROPERTY('ServerName')) THEN 1 ELSE 0 END AS own_name
'@
        if ($server.build -cne [string]$Unit.settings.build) { throw "the build is $($server.build) and the source had $($Unit.settings.build)" }
        if ($server.single_user -or ($onCandidate -and !$server.own_name)) { throw 'the instance is not in normal use under the name of this server' }
        $paths = @(Read-Sql $session 'SELECT physical_name AS path FROM sys.master_files' | ForEach-Object { [string]$_.path })
        $outside = @($paths | Where-Object { $path = $_; !($mounts | Where-Object { $path.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) }) })
        if (!$paths -or $outside) { throw "$($outside.Count) database files are outside the data disks" }
        # tempdb is on the data disk too: a row that goes and comes back proves that the engine writes there.
        $echo = Read-Sql $session 'CREATE TABLE #samurai (value int); INSERT INTO #samurai VALUES (1); SELECT value FROM #samurai'
        if ($echo.value -ne 1) { throw 'a written row did not come back' }
        $row.database = @{status = 'verified'}
        $row.volumes = 'verified'
    } catch { $row.database = @{status = 'failed'; reason = $_.Exception.GetBaseException().Message} }
    finally { $session.Dispose() }
    return $row
}

$instance = '(?:\$[A-Z][A-Z0-9_$#]{0,15})'
$companion = "^(?:SQLSERVERAGENT|SQLBROWSER|SQLWRITER|SQLAGENT$instance|(?:SQLTELEMETRY|MSSQLFDLAUNCHER)${instance}?)`$"
if (!$units -or @($units | Where-Object { [string]$_.unit -notmatch "^MSSQL(?:SERVER|$instance)`$" -or !$_.settings -or
        @($_.settings.services | Where-Object { [string]$_.name -notmatch $companion }) })) {
    throw 'The data unit order does not describe a SQL Server instance.'
}
$rows = @(foreach ($unit in $units) {
    if ($action -ceq 'start_data_units' -and $onCandidate) { Start-SqlOnCandidate $unit }
    elseif ($action -ceq 'start_data_units') {
        Start-Unit $unit.unit (Get-SqlKey $unit.unit)
        Start-SqlCompanions $unit.settings
        @{unit = [string]$unit.unit; active_state = 'active'; enabled = [string]$unit.enablement}
    } elseif ($action -ceq 'stop_data_units') {
        Stop-Unit $unit.unit
        # A restart of this server must not open the data after the source is back.
        Set-Service -Name $unit.unit -StartupType Manual
        @{unit = [string]$unit.unit; active_state = 'inactive'}
    } else { Test-SqlUnit $unit }
})
$answers = @($rows | ForEach-Object { if ($_.database) { [string]$_.database.status } })
$state = switch -CaseSensitive ($action) {
    'start_data_units' { 'UNITS_RUNNING' }
    'stop_data_units' { 'UNITS_STOPPED' }
    default { if ($answers -contains 'failed') { 'UNITS_FAILED' } elseif ($answers -contains 'unmeasured') { 'UNITS_UNMEASURED' } else { 'UNITS_VERIFIED' } }
}
$Ansible.Changed = $action -cne 'prove_data_units'
$Ansible.Result = @{state = $state; units = $rows}

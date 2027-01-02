$ErrorActionPreference = 'Stop'
$portabilityClock = [Diagnostics.Stopwatch]::StartNew()

function Get-SqlPortabilityRef([string]$Value) {
    $hash = [Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($Value))).Replace('-', '').ToLowerInvariant() }
    finally { $hash.Dispose() }
}

function Read-SqlKey([string]$Path) {
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    try {
        $key = $base.OpenSubKey('SOFTWARE\Microsoft\Microsoft SQL Server\' + $Path, $false)
        if (!$key) { throw 'registry_unavailable' }
        try {
            $values = @{}
            foreach ($name in $key.GetValueNames()) { $values[$name] = $key.GetValue($name, $null, 'DoNotExpandEnvironmentNames') }
            return $values
        } finally { $key.Dispose() }
    } finally { $base.Dispose() }
}

function Get-SqlMachineSid {
    # The built-in administrator has RID 500 under any name; the rest of its SID identifies this machine.
    $account = @(Get-CimInstance -ClassName Win32_UserAccount -Filter 'LocalAccount=True' -Property SID -OperationTimeoutSec 6 -ErrorAction Stop |
        Where-Object { $_.SID -match '^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-500$' })
    if ($account.Count -ne 1) { throw 'machine_unidentified' }
    $machine = [Security.Principal.SecurityIdentifier]::new($account[0].SID).AccountDomainSid
    $bytes = [byte[]]::new($machine.BinaryLength)
    $machine.GetBinaryForm($bytes, 0)
    return ,$bytes
}

function Read-SqlServerState([string]$Instance) {
    $address = if ($Instance) { "lpc:.\$Instance" } else { 'lpc:.' }
    $session = [System.Data.SqlClient.SqlConnection]::new(
        "Data Source=$address;Initial Catalog=master;Integrated Security=True;ApplicationIntent=ReadOnly;Connect Timeout=4;Pooling=False")
    try {
        $session.Open()
        $command = $session.CreateCommand()
        $command.CommandTimeout = 6
        $command.CommandText = @'
SELECT CONVERT(int, SERVERPROPERTY('ProcessID')) AS process_id,
       HAS_PERMS_BY_NAME(NULL, NULL, 'VIEW ANY DEFINITION') AS can_describe,
       CONVERT(int, SERVERPROPERTY('IsIntegratedSecurityOnly')) AS integrated_only,
       (SELECT COUNT(*) FROM sys.credentials) AS credentials,
       (SELECT COUNT(*) FROM sys.linked_logins WHERE uses_self_credential = 0 AND remote_name IS NOT NULL) AS linked_logins,
       (SELECT COUNT(*) FROM sys.databases WHERE is_master_key_encrypted_by_server = 1) AS service_keys,
       (SELECT COUNT(*) FROM sys.databases WHERE is_encrypted = 1) AS encrypted_databases,
       (SELECT COUNT(*) FROM sys.server_principals WHERE type IN ('U', 'G') AND DATALENGTH(sid) = 28
            AND SUBSTRING(sid, 3, 22) = SUBSTRING(@machine, 3, 22)) AS local_logins,
       (SELECT COUNT(*) FROM sys.databases WHERE is_published = 1 OR is_subscribed = 1 OR is_merge_published = 1 OR is_distributor = 1)
            + (SELECT COUNT(*) FROM sys.database_mirroring WHERE mirroring_guid IS NOT NULL) AS partners,
       (SELECT COUNT(*) FROM sys.databases WHERE state = 0) AS online,
       (SELECT COUNT(*) FROM sys.databases WHERE state <> 0) AS other
'@
        $command.Parameters.Add('@machine', [Data.SqlDbType]::VarBinary, 24).Value = Get-SqlMachineSid
        $reader = $command.ExecuteReader()
        try {
            if (!$reader.Read()) { throw 'server_state_unavailable' }
            $row = @{}
            for ($index = 0; $index -lt $reader.FieldCount; $index++) { $row[$reader.GetName($index)] = [int]$reader.GetValue($index) }
            return $row
        } finally { $reader.Dispose() }
    } finally { $session.Dispose() }
}

function Convert-SqlStartup($Values) {
    $startup = [ordered]@{data = ''; log = ''; error_log = ''; trace_flags = @(); others = 0}
    foreach ($name in @($Values.Keys | Where-Object { $_ -match '^SQLArg[0-9]+$' } | Sort-Object { [int]$_.Substring(6) })) {
        $argument = ([string]$Values[$name]).Trim()
        $field = switch -CaseSensitive -Regex ($argument) { '^-d.' { 'data' } '^-l.' { 'log' } '^-e.' { 'error_log' } }
        if ($field -and !$startup[$field]) { $startup[$field] = $argument.Substring(2).Trim().Trim('"') }
        elseif ($argument -cmatch '^-T([0-9]{1,5})$') { $startup.trace_flags += [int]$Matches[1] }
        else { $startup.others++ }
    }
    return $startup
}

function Convert-SqlNetwork([string]$Root, [string]$Instance) {
    $shared = Read-SqlKey "$Root\SuperSocketNetLib"
    $tcp = Read-SqlKey "$Root\SuperSocketNetLib\Tcp"
    $all = Read-SqlKey "$Root\SuperSocketNetLib\Tcp\IPAll"
    $pipes = Read-SqlKey "$Root\SuperSocketNetLib\Np"
    $pipe = if ($Instance) { "\\.\pipe\MSSQL`$$Instance\sql\query" } else { '\\.\pipe\sql\query' }
    return [ordered]@{
        tcp = $tcp.Enabled -eq 1
        port = ([string]$all.TcpPort) -replace '\s', ''
        dynamic_port = [bool]([string]$all.TcpDynamicPorts).Trim()
        named_pipes = $pipes.Enabled -eq 1
        # A certificate, forced encryption, one port per address or another pipe name needs its own decision.
        custom = [bool]([string]$shared.Certificate).Trim() -or $shared.ForceEncryption -eq 1 -or $shared.ForceStrict -eq 1 -or
            $shared.HideInstance -eq 1 -or $tcp.ListenOnAllIPs -eq 0 -or ($pipes.Enabled -eq 1 -and $pipes.PipeName -ine $pipe)
    }
}

function Read-SqlPortability($Service) {
    if ($portabilityClock.Elapsed.TotalSeconds -gt 60) { throw 'budget_exhausted' }
    $name = $Service.Name.ToUpperInvariant()
    $instance = if ($name -eq 'MSSQLSERVER') { '' } else { $name.Substring(6) }
    $id = [string](Read-SqlKey 'Instance Names\SQL')[$(if ($instance) { $instance } else { 'MSSQLSERVER' })]
    if ($id -notmatch '^MSSQL[0-9]{2}(?:_50)?\.[A-Za-z][A-Za-z0-9_$#]{0,15}$') { throw 'instance_unregistered' }
    $settings = Read-SqlKey "$id\MSSQLServer"
    $state = Read-SqlServerState $instance
    if (!$Service.ProcessId -or $state.process_id -ne $Service.ProcessId -or $state.can_describe -ne 1) { throw 'session_unverified' }
    return [ordered]@{
        service_ref = Get-SqlPortabilityRef $name
        account = if ([string]$Service.StartName -ieq "NT SERVICE\$name") { 'virtual' } else { 'other' }
        startup = Convert-SqlStartup (Read-SqlKey "$id\MSSQLServer\Parameters")
        folders = [ordered]@{data = [string]$settings.DefaultData; log = [string]$settings.DefaultLog; backup = [string]$settings.BackupDirectory}
        login_mode = if ($state.integrated_only -eq 1) { 'windows' } else { 'mixed' }
        network = Convert-SqlNetwork "$id\MSSQLServer" $instance
        secrets = [ordered]@{credentials = $state.credentials; linked_logins = $state.linked_logins
                             service_keys = $state.service_keys; encrypted_databases = $state.encrypted_databases}
        ties = [ordered]@{local_logins = $state.local_logins; partners = $state.partners}
        databases = [ordered]@{online = $state.online; other = $state.other}
    }
}

try {
    $services = @(Get-CimInstance -ClassName Win32_Service -Property Name,State,ProcessId,StartName -OperationTimeoutSec 6 -ErrorAction Stop |
        Where-Object { $_.Name -match '^MSSQL(SERVER|\$[A-Za-z][A-Za-z0-9_$#]{0,15})$' -and $_.State -eq 'Running' } | Sort-Object Name)
    $portability = [ordered]@{status = 'observed'; instances = @(foreach ($service in $services) { Read-SqlPortability $service })}
} catch { $portability = [ordered]@{status = 'unavailable'; instances = @()} }
$portability | ConvertTo-Json -Depth 6 -Compress

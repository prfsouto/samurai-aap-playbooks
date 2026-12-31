$ErrorActionPreference = 'Stop'

function Get-IdentityHash([string]$Text) {
    if ([string]::IsNullOrWhiteSpace($Text)) { throw 'Missing Windows identity' }
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($Text.Trim().ToLowerInvariant())
        return [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant()
    } finally { $sha.Dispose() }
}

function Read-ServiceCapabilities {
    $processes = @{}
    foreach ($process in Get-CimInstance Win32_Process -Property ProcessId,ParentProcessId,CreationDate,ExecutablePath -ErrorAction Stop) {
        if ($processes.ContainsKey([int]$process.ProcessId)) { throw 'Ambiguous process identity' }
        $processes[[int]$process.ProcessId] = $process
    }
    $ancestors = @{}
    $winrmHost = $false
    $current = $processes[[int]$PID]
    while ($current -and $current.CreationDate -and $ancestors.Count -lt 32) {
        if ($ancestors.ContainsKey([int]$current.ProcessId)) { break }
        $ancestors[[int]$current.ProcessId] = $true
        if ($current.ExecutablePath -in @("$env:windir\System32\wsmprovhost.exe", "$env:windir\System32\winrshost.exe")) {
            $winrmHost = $true
        }
        $parent = $processes[[int]$current.ParentProcessId]
        if (!$parent -or !$parent.CreationDate -or $parent.CreationDate -gt $current.CreationDate) { break }
        $current = $parent
    }
    $services = @(Get-CimInstance Win32_Service -Property Name,State,StartMode,StartName,ProcessId -ErrorAction Stop)
    if (!$services.Count -or !$env:windir) { throw 'Missing service inventory' }
    $sshHost = $false
    $rows = @(foreach ($service in $services) {
        if (!$service.Name -or !$service.State -or !$service.StartMode) { throw 'Missing service identity' }
        $owner = [int]$service.ProcessId
        if ($service.Name -eq 'sshd' -and $owner -gt 0 -and $ancestors.ContainsKey($owner)) { $sshHost = $true }
        $path = if ($owner -gt 0) { [string]$processes[$owner].ExecutablePath }
        $executable = $null
        $systemPath = $false
        if ($path -and $path -match '^[A-Za-z]:\\[^:*?"<>|%]+\.exe$' -and $path -notmatch '(?:^|\\)\.{1,2}(?:\\|$)') {
            $executable = Get-IdentityHash $path
            foreach ($directory in 'System32', 'SysWOW64', 'servicing') {
                if ($path.StartsWith("$env:windir\$directory\", [StringComparison]::OrdinalIgnoreCase)) { $systemPath = $true }
            }
        }
        [ordered]@{
            name = [string]$service.Name
            state = [string]$service.State
            mode = [string]$service.StartMode
            account_sha256 = Get-IdentityHash $service.StartName
            executable_path_sha256 = $executable
            system_path = $systemPath
        }
    })
    return [ordered]@{
        platform = [System.Environment]::OSVersion.Platform.ToString()
        ssh_host = $sshHost
        winrm_host = $winrmHost
        services = $rows
    }
}

Read-ServiceCapabilities | ConvertTo-Json -Depth 4 -Compress

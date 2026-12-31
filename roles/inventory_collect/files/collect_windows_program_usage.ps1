$ErrorActionPreference = 'Stop'

function Get-UsageDigest([string]$Text) {
    $hash = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))).Replace('-', '').ToLowerInvariant() }
    finally { $hash.Dispose() }
}

function Get-ProgramRegistrations([string]$View) {
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', $View)
    try {
        $root = $base.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', $false)
        if (!$root) { throw 'registry_view_unavailable' }
        try {
            foreach ($name in $root.GetSubKeyNames()) {
                $entry = $root.OpenSubKey($name, $false)
                if (!$entry) { throw 'registry_entry_unavailable' }
                try {
                    $display = $entry.GetValue('DisplayName', '', 'DoNotExpandEnvironmentNames')
                    if (!$display) { continue }
                    [pscustomobject]@{
                        Key = $name
                        Name = $display
                        Version = [string]$entry.GetValue('DisplayVersion', '', 'DoNotExpandEnvironmentNames')
                        Publisher = [string]$entry.GetValue('Publisher', '', 'DoNotExpandEnvironmentNames')
                        Location = [string]$entry.GetValue('InstallLocation', '', 'DoNotExpandEnvironmentNames')
                    }
                } finally { $entry.Dispose() }
            }
        } finally { $root.Dispose() }
    } finally { $base.Dispose() }
}

function Get-TaskExecutables {
    $scheduler = New-Object -ComObject Schedule.Service
    $scheduler.Connect()
    $queue = New-Object System.Collections.Queue
    $queue.Enqueue($scheduler.GetFolder('\'))
    while ($queue.Count) {
        $folder = $queue.Dequeue()
        foreach ($child in $folder.GetFolders(0)) { $queue.Enqueue($child) }
        foreach ($task in $folder.GetTasks(1)) {
            $actions = $task.Definition.Actions
            if (!$actions.Count) { throw 'task_actions_unavailable' }
            foreach ($action in $actions) {
                $path = if ($action.Type -eq 0) { $action.Path }
                [pscustomobject]@{ Id = $task.Path; Executable = $path }
            }
        }
    }
}

function Get-LocalPath([string]$Path) {
    if ($Path -notmatch '^[a-z]:\\[^:*?"<>|%\x00-\x1f]+$' -or $Path -match '(?:^|\\)\.{1,2}(?:\\|$)') { return }
    return $Path.TrimEnd('\').ToLowerInvariant()
}

function Find-Program([string]$Executable, $Roots) {
    $path = Get-LocalPath $Executable
    if (!$path -or !$path.EndsWith('.exe')) { return }
    $match = $null
    while ($path.LastIndexOf('\') -gt 2) {
        $path = $path.Substring(0, $path.LastIndexOf('\'))
        if ($Roots.ContainsKey($path)) {
            if ($match -or !$Roots[$path]) { return }
            $match = $Roots[$path]
        }
    }
    return $match
}

function Read-UsageSource($Source, [scriptblock]$Read, [scriptblock]$Attribute) {
    try {
        & $Read | ForEach-Object {
            if ($Source.observed -ge 8192) { throw 'observation_limit' }
            $Source.observed++
            $Source.unresolved++
            if (& $Attribute $_) { $Source.unresolved-- }
        }
        $Source.status = if (!$Source.observed) { 'empty' } elseif ($Source.unresolved) { 'partial' } else { 'observed' }
    } catch {
        $Source.status = if ($Source.observed) { 'partial' } else { 'unavailable' }
    }
}

function Get-ProgramUsage {
    $coverage = [ordered]@{}
    foreach ($source in 'registry64','registry32','processes','services','tasks','dependencies') {
        $coverage[$source] = [ordered]@{ status = 'unavailable'; observed = 0; unresolved = 0 }
    }
    $roots = @{}
    $programs = New-Object System.Collections.ArrayList
    foreach ($view in 'Registry64','Registry32') {
        $arch = if ($view -eq 'Registry64') { 'amd64' } else { 'x86' }
        Read-UsageSource $coverage[$view] { Get-ProgramRegistrations $view } {
            param($entry)
            $directory = Get-LocalPath $entry.Location
            $publisher = if ($entry.Publisher) { Get-UsageDigest $entry.Publisher } else { $null }
            $program = [ordered]@{
                id = Get-UsageDigest ($entry.Name + [char]0 + $entry.Version + [char]0 + $arch)
                registration = Get-UsageDigest ($arch + [char]0 + $entry.Key)
                publisher = $publisher
                arch = $arch
                location_known = [bool]$directory
                processes = @(); services = @(); tasks = @(); required_by = @()
            }
            [void]$programs.Add($program)
            if (!$directory) { return $false }
            if ($roots.ContainsKey($directory)) {
                $roots[$directory] = $null
                return $false
            }
            $roots[$directory] = $program
            return $true
        }
    }
    $processOwners = @{}
    Read-UsageSource $coverage.processes { Get-CimInstance Win32_Process -Property ProcessId,ExecutablePath -ErrorAction Stop } {
        param($process)
        $owner = Find-Program $process.ExecutablePath $roots
        if (!$owner -or !$process.ProcessId) { return $false }
        $processOwners[[string]$process.ProcessId] = $owner
        $owner.processes += Get-UsageDigest (Get-LocalPath $process.ExecutablePath)
        return $true
    }
    $serviceOwners = @{}
    Read-UsageSource $coverage.services { Get-CimInstance Win32_Service -Property Name,ProcessId -ErrorAction Stop } {
        param($service)
        $owner = $processOwners[[string]$service.ProcessId]
        if (!$owner -or !$service.Name) { return $false }
        $serviceOwners[$service.Name] = $owner
        $owner.services += Get-UsageDigest $service.Name
        return $true
    }
    Read-UsageSource $coverage.tasks { Get-TaskExecutables } {
        param($task)
        $owner = Find-Program $task.Executable $roots
        if (!$owner -or !$task.Id) { return $false }
        $owner.tasks += Get-UsageDigest $task.Id
        return $true
    }
    Read-UsageSource $coverage.dependencies {
        Get-CimInstance Win32_DependentService -Property Antecedent,Dependent -ErrorAction Stop
    } {
        param($edge)
        $provider = $serviceOwners[[string]$edge.Antecedent.Name]
        $consumer = $serviceOwners[[string]$edge.Dependent.Name]
        if (!$provider -or !$consumer) { return $false }
        $provider.required_by += $consumer.id
        return $true
    }
    return [ordered]@{ coverage = $coverage; programs = @($programs) }
}

Get-ProgramUsage | ConvertTo-Json -Depth 6 -Compress

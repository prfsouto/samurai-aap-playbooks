[CmdletBinding()]
param([Parameter(Mandatory = $true)][string]$CommandJson)

$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$command = $CommandJson | ConvertFrom-Json
$record = $command.record

function Find-IisDisk($Volume) {
    $wanted = ([string]$Volume.destination_volume_stable_id).Replace('-', '')
    if ($wanted -notmatch '^vol[0-9a-f]+$' -or $Volume.source_volume_stable_id -eq $Volume.destination_volume_stable_id -or
        $Volume.mount_point -notmatch '^[A-Z]:\\$') { throw 'IIS volume identity is missing' }
    $found = @(Get-Disk | Where-Object {
        $serial = ([string]$_.SerialNumber).Trim() -replace '_00000001\.$', ''
        $serial.Replace('-', '') -eq $wanted
    })
    if ($found.Count -ne 1 -or $found[0].IsSystem -isnot [bool] -or $found[0].IsSystem -or
        $found[0].IsBoot -isnot [bool] -or $found[0].IsBoot -or
        $found[0].IsReadOnly -isnot [bool] -or $found[0].IsOffline -isnot [bool] -or
        [long]$found[0].Size -ne [long]$Volume.size_bytes) { throw 'IIS candidate disk is not isolated' }
    return $found[0]
}

function Get-IisProtectedDisk($Volume, [bool]$Offline) {
    if ($Volume.access.disk_read_only -isnot [bool] -or !$Volume.access.disk_read_only -or
        $Volume.access.disk_offline -isnot [bool] -or $Volume.access.disk_offline -or
        $Volume.access.partition_read_only -isnot [bool] -or $Volume.access.partition_size_bytes -le 0 -or
        $Volume.access.partition_number -le 0) { throw 'IIS source access is not proven read-only' }
    $disk = Find-IisDisk $Volume
    if (!$disk.IsReadOnly -or $disk.IsOffline -ne $Offline) { throw 'IIS candidate disk is not isolated' }
    return $disk
}

function Get-IisServingDisk($Volume) {
    if (!$command.owned) { return Get-IisProtectedDisk $Volume $false }
    # After the switch the data belongs to this server, which already writes to it.
    $disk = Find-IisDisk $Volume
    if ($disk.IsReadOnly -or $disk.IsOffline) { throw 'IIS data disk does not belong to this server yet' }
    return $disk
}

function Mount-IisReadOnlyVolume($Volume) {
    $number = (Get-IisProtectedDisk $Volume $true).Number
    $drive = $Volume.mount_point.Substring(0,1)
    Set-Disk -Number $number -IsOffline $false
    $Ansible.Changed = $true
    $disk = Get-IisProtectedDisk $Volume $false
    if ($disk.Number -ne $number -or $disk.PartitionStyle -ne 'GPT') { throw 'IIS requires read-only GPT' }
    $part = @(Get-Partition -DiskNumber $number | Where-Object {
        ([string]$_.Guid).Trim('{}') -eq ([string]$Volume.source_partition_guid).Trim('{}')
    })
    if ($part.Count -ne 1 -or $part[0].PartitionNumber -ne $Volume.access.partition_number -or
        $part[0].Size -ne $Volume.access.partition_size_bytes -or $part[0].IsReadOnly -isnot [bool] -or
        $part[0].IsReadOnly -ne $Volume.access.partition_read_only -or ($part[0] | Get-Volume).FileSystemType -ne 'NTFS') {
        throw 'IIS partition identity differs from the approved NTFS plan'
    }
    if ($part[0].DriveLetter -ne $drive) {
        if (Get-PSDrive -Name $drive -ErrorAction SilentlyContinue) { throw "IIS drive $drive is occupied" }
        Set-Partition -DiskNumber $number -PartitionNumber $part[0].PartitionNumber -NewDriveLetter $drive
        $Ansible.Changed = $true
    }
    $actual = Get-Partition -DriveLetter $drive
    $disk = Get-IisProtectedDisk $Volume $false
    if ($disk.Number -ne $number -or $actual.DiskNumber -ne $number -or $actual.Guid -ne $part[0].Guid -or
        $actual.PartitionNumber -ne $Volume.access.partition_number -or $actual.Size -ne $Volume.access.partition_size_bytes -or
        $actual.IsReadOnly -isnot [bool] -or $actual.IsReadOnly -ne $Volume.access.partition_read_only -or
        $actual.DriveLetter -ne $drive -or $disk.PartitionStyle -ne 'GPT') {
        throw 'IIS candidate mount did not remain read-only'
    }
    return @{
        destination_volume_stable_id = $Volume.destination_volume_stable_id
        source_volume_stable_id = $Volume.source_volume_stable_id
        source_partition_guid = $Volume.source_partition_guid
        size_bytes = [long]$disk.Size
        mount_point = [string]$actual.DriveLetter + ':\'
        offline = [bool]$disk.IsOffline
        readonly = [bool]$disk.IsReadOnly
        access = @{disk_read_only=$disk.IsReadOnly; disk_offline=$disk.IsOffline
                   partition_read_only=$actual.IsReadOnly; partition_number=[int]$actual.PartitionNumber
                   partition_size_bytes=[long]$actual.Size}
    }
}

function Confirm-IisFolder($Directory, $Drives) {
    $path = [string]$Directory.physical_path
    if ($path -eq '%SystemDrive%\inetpub\wwwroot') {
        $path = Join-Path $env:SystemDrive '\inetpub\wwwroot'
    } elseif ($path -notmatch '^[A-Za-z]:\\' -or $path.Substring(0,3) -notin $Drives) {
        throw 'IIS folder is outside the approved volumes'
    }
    if (!$Directory.acl_sddl -or $Directory.access.pool_read -isnot [bool] -or !$Directory.access.pool_read -or
        $Directory.access.anonymous_read -isnot [bool] -or !$Directory.access.anonymous_read -or
        $Directory.access.anonymous -notin @('pool', 'iusr')) { throw 'IIS folder access is unverified' }
    if ($Directory.account -or $path.Substring(2) -match '[:%]' -or $path -match '\\\.\.?\\') {
        throw 'IIS folder requires a credential or path outside the approved scope'
    }
    $folder = Get-Item -LiteralPath $path -Force
    if (!$folder.PSIsContainer) { throw 'IIS folder is missing' }
    while ($folder) {
        if ($folder.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'IIS folder traverses a link' }
        $folder = $folder.Parent
    }
    $acl = Get-Acl -LiteralPath $path
    if ($acl.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]'Owner,Group,Access') -cne
        $Directory.acl_sddl) { throw 'IIS folder permissions differ from the source' }
}

function Set-IisPool($Manager, $Spec) {
    if ($Spec.identity_type -eq 'SpecificUser' -or $Spec.account) { throw 'Missing IIS pool credential reference' }
    $pool = $Manager.ApplicationPools[$Spec.name]
    if (!$pool) { $pool = $Manager.ApplicationPools.Add($Spec.name) }
    $pool.AutoStart = $Spec.auto_start
    $pool.StartMode = $Spec.start_mode
    $pool.ManagedRuntimeVersion = $Spec.runtime
    $pool.ManagedPipelineMode = $Spec.pipeline_mode
    $pool.Enable32BitAppOnWin64 = $Spec.enable_32_bit
    $pool.ProcessModel.IdentityType = $Spec.identity_type
    $pool.ProcessModel.LoadUserProfile = $Spec.load_user_profile
    if ($null -ne $Spec.manual_group_membership) {
        $pool.ProcessModel.SetAttributeValue('manualGroupMembership', $Spec.manual_group_membership)
    }
}

function Set-IisSite($Manager, $Spec) {
    if ($Spec.auto_start -isnot [bool] -or $Spec.state -ne 'Started') { throw 'Unverified IIS site state' }
    $site = $Manager.Sites[$Spec.name]
    if (!$site) {
        $root = $Spec.applications | Where-Object path -eq '/'
        $folder = $root.virtual_directories | Where-Object path -eq '/'
        $first = $Spec.bindings[0]
        $site = $Manager.Sites.Add($Spec.name, $first.protocol, $first.bindingInformation, $folder.physical_path)
    } elseif ((Get-Service -Name W3SVC).Status -eq 'Running') {
        if ($site.State -eq 'Started') { $null = $site.Stop() }
        if ($site.State -ne 'Stopped') { throw 'IIS site could not be isolated' }
    }
    $site.Id = [long]$Spec.id
    $site.ServerAutoStart = $false
    if ($Spec.log_drive -eq 'disabled') { $site.LogFile.Enabled = $false }
    $site.Bindings.Clear()
    foreach ($item in $Spec.bindings) {
        if ($item.protocol -eq 'https') {
            $cert = $item.certificate
            if ($cert.store -notin @('My','WebHosting') -or $cert.thumbprint -notmatch '^[a-f0-9]{40}$') {
                throw 'Missing IIS certificate reference'
            }
            $local = Get-Item -LiteralPath "Cert:\LocalMachine\$($cert.store)\$($cert.thumbprint)"
            if (!$local.HasPrivateKey) { throw 'IIS certificate is unavailable for TLS' }
            $binding = $site.Bindings.Add($item.bindingInformation, $local.GetCertHash(), $cert.store)
            $binding.SslFlags = [int]$item.ssl_flags
        } elseif ($item.protocol -eq 'http') {
            $null = $site.Bindings.Add($item.bindingInformation, 'http')
        } else { throw 'IIS protocol is not supported' }
    }
    foreach ($appSpec in $Spec.applications) {
        $app = $site.Applications[$appSpec.path]
        if (!$app) {
            $root = $appSpec.virtual_directories | Where-Object path -eq '/'
            $app = $site.Applications.Add($appSpec.path, $root.physical_path)
        }
        $app.ApplicationPoolName = $appSpec.application_pool
        $app.EnabledProtocols = $appSpec.enabled_protocols
        foreach ($dir in $appSpec.virtual_directories) {
            $folder = $app.VirtualDirectories[$dir.path]
            if (!$folder) { $folder = $app.VirtualDirectories.Add($dir.path, $dir.physical_path) }
            $folder.PhysicalPath = $dir.physical_path
            $folder.LogonMethod = $dir.logon_method
        }
    }
}

function Confirm-IisCandidate {
    if ((Read-SamuraiInstance).instanceId -cne $record.candidate_instance_id) { throw 'IIS candidate changed' }
    foreach ($volume in $volumes) {
        $disk = Get-IisServingDisk $volume
        $partition = Get-Partition -DriveLetter $volume.mount_point.Substring(0,1)
        if ($partition.DiskNumber -ne $disk.Number -or
            ([string]$partition.Guid).Trim('{}') -ne ([string]$volume.source_partition_guid).Trim('{}')) {
            throw 'IIS mount changed'
        }
    }
}

function Set-IisAuthentication($Manager, $Spec, [switch]$Verify) {
    $site = $Manager.Sites[$Spec.name]
    if (!$site -or $site.Id -ne [long]$Spec.id -or $site.ServerAutoStart -isnot [bool] -or $site.ServerAutoStart -or
        $site.Applications.Count -ne $Spec.applications.Count -or
        ((Get-Service -Name W3SVC).Status -eq 'Running' -and $site.State -ne 'Stopped')) {
        throw 'IIS site registration differs'
    }
    foreach ($appSpec in $Spec.applications) {
        $app = $site.Applications[$appSpec.path]
        if (!$app -or $app.ApplicationPoolName -cne $appSpec.application_pool -or
            $app.VirtualDirectories.Count -ne $appSpec.virtual_directories.Count) { throw 'IIS application differs' }
        foreach ($dir in $appSpec.virtual_directories) {
            $folder = $app.VirtualDirectories[$dir.path]
            if (!$folder -or $folder.UserName -or $folder.PhysicalPath -ine $dir.physical_path) {
                throw 'IIS physical directory differs'
            }
            Confirm-IisFolder $dir @($volumes.mount_point)
            $location = $Spec.name + $appSpec.path.TrimEnd('/') + $dir.path.TrimEnd('/')
            $auth = $Manager.GetApplicationHostConfiguration().GetSection(
                'system.webServer/security/authentication/anonymousAuthentication', $location)
            $user = if ($dir.access.anonymous -eq 'iusr') { 'IUSR' } else { '' }
            if ($Verify) {
                $enabled = $auth.GetAttributeValue('enabled')
                if ($enabled -isnot [bool] -or !$enabled -or $auth.GetAttributeValue('userName') -ine $user) {
                    throw 'IIS anonymous identity differs'
                }
            } else {
                $auth.SetAttributeValue('enabled', $true)
                $auth.SetAttributeValue('userName', $user)
            }
        }
    }
}

function Get-IisFirewallPlan($Configuration) {
    $expected = $Configuration.firewall
    $ports = @(Get-IisTcpPorts $Configuration.sites)
    $seen = Read-IisFirewall $Configuration.sites -BeforeApply
    if (!$expected -or !$expected.rules.Count -or $expected.rules.Count -gt 128 -or
        ($expected.active_profiles -join ',') -cne ($seen.active_profiles -join ',')) {
        throw 'IIS firewall profile changed'
    }
    $required = @{}
    foreach ($rule in $expected.rules) {
        if (($rule.port -isnot [int] -and $rule.port -isnot [long]) -or $rule.port -notin $ports -or
            $rule.profiles -isnot [array] -or !$rule.profiles.Count -or
            @($rule.profiles | Where-Object { $_ -cnotin @('Domain','Private','Public') }).Count -or
            $rule.program -cnotin @('Any','System') -or $rule.service -cnotin @('Any','HTTP','W3SVC') -or
            $rule.readers -isnot [array] -or !$rule.readers.Count -or $rule.readers.Count -gt 128 -or
            ($rule.readers.Count -gt 1 -and 'Any' -in $rule.readers)) { throw 'Invalid IIS firewall permission' }
        foreach ($reader in $rule.readers) {
            if ($reader -isnot [string] -or (Get-IisReader $reader) -cne $reader) { throw 'Invalid IIS reader' }
        }
        $key = Get-IisRuleKey $rule
        if ($required.ContainsKey($key)) { throw 'Duplicate IIS firewall permission' }
        $required[$key] = $rule
    }
    foreach ($port in $ports) {
        foreach ($profile in $seen.active_profiles) {
            if (!@($expected.rules | Where-Object { $_.port -eq $port -and $profile -in $_.profiles }).Count) {
                throw 'IIS firewall permission is missing'
            }
        }
    }
    foreach ($rule in $seen.rules) {
        $key = Get-IisRuleKey $rule
        if (!$required.ContainsKey($key)) { throw 'Unexpected IIS firewall permission on candidate' }
        $required.Remove($key)
    }
    foreach ($missing in $required.Values) {
        if ($missing.origin -cne 'Local') { throw 'Managed firewall rules must already be present' }
        if ('Any' -in $missing.readers) { throw 'Cannot create an unrestricted IIS firewall rule' }
    }
    return $required.Values
}

function Confirm-IisFirewall($Configuration, [string]$InstanceId) {
    $missing = @(Get-IisFirewallPlan $Configuration)
    foreach ($rule in $missing) { Assert-IisListener $rule.port }
    foreach ($rule in $missing) {
        if ((Read-SamuraiInstance).instanceId -cne $InstanceId) { throw 'IIS candidate changed' }
        $params = @{
            DisplayName = "Samurai IIS TCP $($rule.port)"
            PolicyStore = 'PersistentStore'; Action = 'Allow'; Direction = 'Inbound'; Enabled = 'True'
            Protocol = 'TCP'; LocalPort = $rule.port; Profile = $rule.profiles
            RemoteAddress = $rule.readers; EdgeTraversalPolicy = 'Block'
        }
        if ($rule.program -ne 'Any') { $params.Program = $rule.program }
        if ($rule.service -ne 'Any') { $params.Service = $rule.service }
        $null = New-NetFirewallRule @params -ErrorAction Stop
        $Ansible.Changed = $true
    }
    $actual = Read-IisFirewall $Configuration.sites
    $before = @($Configuration.firewall.rules | ForEach-Object { Get-IisRuleKey $_ } | Sort-Object)
    $after = @($actual.rules | ForEach-Object { Get-IisRuleKey $_ } | Sort-Object)
    if (($Configuration.firewall.active_profiles -join ',') -cne ($actual.active_profiles -join ',') -or
        ($before -join ';') -cne ($after -join ';')) { throw 'IIS firewall did not converge' }
}

$failure = 'IIS candidate or source identity is missing'
$registered = $false
try {
    if ($record.schema -ne 'samurai.windows_iis_replacement/v1' -or
        $record.candidate_instance_id -cne $command.instance_id -or !$command.instance_id -or
        $record.source_instance_id -eq $command.instance_id -or $record.execution_id -cne $command.attempt_id -or
        !$record.source_instance_id -or !$command.attempt_id -or !$command.organization_id -or
        $record.organization_id -ne $command.organization_id -or
        (Read-SamuraiInstance).instanceId -cne $record.candidate_instance_id) { throw $failure }
    $failure = 'IIS firewall is incomplete or would grant different access on the candidate'
    $null = Get-IisFirewallPlan $record.configuration
    if ($command.owned) {
        $failure = 'IIS data volumes are not in use by this server yet'
        $volumes = @($record.volumes)
        Confirm-IisCandidate
    } else {
        $failure = 'IIS candidate data volumes could not be mounted read-only'
        foreach ($volume in $record.volumes) {
            $null = Get-IisProtectedDisk $volume $true
            if (Get-PSDrive -Name $volume.mount_point.Substring(0,1) -ErrorAction SilentlyContinue) {
                throw 'IIS drive is occupied before mounting the data disk'
            }
        }
        $volumes = @(foreach ($volume in $record.volumes) { Mount-IisReadOnlyVolume $volume })
    }
    $configuration = $record.configuration
    foreach ($site in $configuration.sites) {
        foreach ($app in $site.applications) {
            foreach ($folder in $app.virtual_directories) {
                $failure = "IIS folder or permissions unavailable for $($site.name) at $($folder.physical_path)"
                Confirm-IisFolder $folder @($volumes.mount_point)
            }
        }
    }
    foreach ($service in $configuration.service_accounts) {
        if (!$service.startup_mode) { continue }
        $failure = 'IIS service identity or startup mode differs from the approved candidate'
        if ($service.name -notin @('W3SVC','WAS') -or $service.state -ne 'Running' -or
            $service.startup_mode -notin @('Manual','Auto')) { throw $failure }
        $actual = Get-CimInstance Win32_Service -Filter "Name='$($service.name)'"
        if (!$actual -or $actual.StartName -ine $service.account) { throw $failure }
        if ($actual.StartMode -ne $service.startup_mode) {
            $mode = if ($service.startup_mode -eq 'Auto') { 'Automatic' } else { 'Manual' }
            Set-Service -Name $service.name -StartupType $mode
            $Ansible.Changed = $true
        }
    }
    $failure = 'IIS management API missing on the candidate'
    Add-Type -Path (Join-Path $env:windir 'System32\inetsrv\Microsoft.Web.Administration.dll')
    $manager = New-Object Microsoft.Web.Administration.ServerManager
    try {
        $failure = 'IIS application pool or account cannot be reproduced'
        foreach ($pool in $configuration.application_pools) { Set-IisPool $manager $pool }
        $default = $manager.Sites['Default Web Site']
        if ($default -and 'Default Web Site' -notin @($configuration.sites.name)) {
            if ($default.Id -ne 1 -or $default.Applications.Count -ne 1 -or $default.Bindings.Count -ne 1 -or
                $default.Bindings[0].BindingInformation -ne '*:80:' -or
                $default.Applications['/'].VirtualDirectories['/'].PhysicalPath -ne '%SystemDrive%\inetpub\wwwroot') {
                throw 'Candidate default site has unexpected configuration'
            }
            $manager.Sites.Remove($default)
        }
        foreach ($site in $configuration.sites) {
            $failure = "IIS site $($site.name) needs its bindings and locally provisioned certificate references"
            Set-IisSite $manager $site
        }
        $failure = 'IIS candidate configuration could not be committed'
        Confirm-IisCandidate
        $manager.CommitChanges()
        $registered = $true
        $Ansible.Changed = $true
    } finally { $manager.Dispose() }

    # IIS resolves location paths only after the site and applications have been persisted.
    $failure = 'IIS candidate authentication could not be applied'
    Confirm-IisCandidate
    $manager = New-Object Microsoft.Web.Administration.ServerManager
    try {
        foreach ($spec in $configuration.sites) { Set-IisAuthentication $manager $spec }
        Confirm-IisCandidate
        $manager.CommitChanges()
    } finally { $manager.Dispose() }

    $failure = 'IIS candidate authentication or permissions differ from the approved inventory'
    Confirm-IisCandidate
    $manager = New-Object Microsoft.Web.Administration.ServerManager
    try {
        foreach ($spec in $configuration.application_pools) {
            $pool = $manager.ApplicationPools[$spec.name]
            if (!$pool -or $pool.ProcessModel.UserName -or [string]$pool.ProcessModel.IdentityType -ine $spec.identity_type -or
                ($null -ne $spec.manual_group_membership -and
                 $pool.ProcessModel.GetAttributeValue('manualGroupMembership') -ne $spec.manual_group_membership)) {
                throw 'IIS pool identity differs'
            }
        }
        foreach ($spec in $configuration.sites) { Set-IisAuthentication $manager $spec -Verify }
        foreach ($name in 'WAS','W3SVC') {
            if ($configuration.service_accounts | Where-Object { $_.name -eq $name -and $_.state -eq 'Running' }) {
                if ((Get-Service -Name $name).Status -ne 'Running') { Start-Service -Name $name }
            }
        }
        $failure = 'IIS candidate site or application pool could not enter its measured state'
        foreach ($spec in $configuration.application_pools) {
            $pool = $manager.ApplicationPools[$spec.name]
            if ($spec.state -eq 'Started' -and $pool.State -eq 'Stopped') { $null = $pool.Start() }
            if ($spec.state -eq 'Stopped' -and $pool.State -eq 'Started') { $null = $pool.Stop() }
            if ($pool.State -ne $spec.state) { throw $failure }
        }
        foreach ($spec in $configuration.sites) {
            Confirm-IisCandidate
            $site = $manager.Sites[$spec.name]
            if ($site.State -eq 'Stopped') { $null = $site.Start() }
            if ($site.State -ne 'Started') { throw $failure }
        }
        $failure = 'IIS firewall permissions or listening ports could not be verified on the candidate'
        Confirm-IisFirewall $configuration $record.candidate_instance_id
        Confirm-IisCandidate
        $failure = 'IIS candidate automatic startup could not be restored'
        foreach ($spec in $configuration.sites) { $manager.Sites[$spec.name].ServerAutoStart = $spec.auto_start }
        $manager.CommitChanges()
    } finally { $manager.Dispose() }
    $Ansible.Result = @{volumes=$volumes}
} catch {
    if ($registered) {
        try {
            if ((Read-SamuraiInstance).instanceId -cne $record.candidate_instance_id) { throw $failure }
            $manager = New-Object Microsoft.Web.Administration.ServerManager
            try {
                $isolated = $true
                $commit = $false
                foreach ($spec in $configuration.sites) {
                    try {
                        $site = $manager.Sites[$spec.name]
                        if (!$site -or $site.Id -ne [long]$spec.id) { throw $failure }
                        if ($site.ServerAutoStart) { $site.ServerAutoStart = $false; $commit = $true }
                        if ($site.State -eq 'Started') { $null = $site.Stop() }
                        if ($site.State -ne 'Stopped') { $isolated = $false }
                    } catch { $isolated = $false }
                }
                if ($commit) { $manager.CommitChanges() }
                if (!$isolated) { throw $failure }
            } finally { $manager.Dispose() }
        } catch { $failure += '. Candidate isolation could not be confirmed' }
    }
    $Ansible.Result = @{failure=$failure}
}

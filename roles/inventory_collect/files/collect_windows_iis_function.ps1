$ErrorActionPreference = 'Stop'

function Assert-IisLocalFolder([string]$Path) {
    if ($Path -notmatch '^(?:[a-z]:|%SystemDrive%)\\(.+?)\\?\z') { throw 'Unsupported IIS directory' }
    $relative = $Matches[1]
    foreach ($part in $relative.Split('\')) {
        if (!$part -or $part -match '[\x00-\x1F\x7F/<>:"|?*%=]|[. ]\z' -or
            $part -match '^(?:CON|CONIN\$|CONOUT\$|PRN|AUX|NUL|(?:COM|LPT)[1-9\u00B9\u00B2\u00B3]) *(?:\.|\z)') {
            throw 'Unsupported IIS directory'
        }
    }
}

function Read-IisFolderAcl([string]$Path) {
    # Do not resolve arbitrary environment variables or access remote shares as the collector.
    $local = $Path -replace '^%SystemDrive%(?=\\)', $env:SystemDrive
    if ($local -notmatch '^[A-Za-z]:\\' -or $local.Substring(2) -match '[:%]') {
        return $null
    }
    try {
        $drive = Get-PSDrive -Name $local.Substring(0,1) -PSProvider FileSystem -ErrorAction Stop
        if ($drive.Root -notmatch '^[a-z]:\\$' -or $drive.DisplayRoot -like '\\*') { return $null }
        $folder = Get-Item -LiteralPath $local -Force -ErrorAction Stop
        if (!$folder.PSIsContainer) { return $null }
        while ($folder) {
            if ($folder.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $null }
            $folder = $folder.Parent
        }
        return Get-Acl -LiteralPath $local -ErrorAction Stop
    } catch { return $null }
}

function Test-IisReadGrant($Acl, [string[]]$Sids, [int]$Required = 0x200a9, [switch]$RejectDeny) {
    # Only positive grants to known principals count. Unresolved denials cannot prove access.
    $mask = 0
    foreach ($rule in $Acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ([int]$rule.PropagationFlags -band 2) { continue }
        if ($RejectDeny -and $rule.AccessControlType -ne 'Allow') { return $false }
        $bits = [int]$rule.FileSystemRights -band $required
        if (!$bits) { continue }
        if ($rule.AccessControlType -ne 'Allow') { return $false }
        if ($rule.IdentityReference.Value -in $Sids) { $mask = $mask -bor $bits }
    }
    return $mask -eq $required
}

function Test-IisDefaultEndpoint($Manager, $Site, $App, $Dir) {
    if ($Site.Name -cne 'Default Web Site' -or $Site.Id -ne 1 -or $Site.State -ne 'Started' -or
        $Site.Applications.Count -ne 1 -or $App.Path -ne '/' -or $App.VirtualDirectories.Count -ne 1 -or
        $Dir.Path -ne '/' -or $Dir.PhysicalPath -ne '%SystemDrive%\inetpub\wwwroot' -or $Dir.UserName -or
        $Manager.ApplicationPools[$App.ApplicationPoolName].State -ne 'Started' -or
        $Site.Bindings.Count -ne 1 -or $Site.Bindings[0].Protocol -ne 'http' -or
        $Site.Bindings[0].BindingInformation -ne '*:80:') { return $false }
    $matchesRoot = 0
    foreach ($other in $Manager.Sites) {
        foreach ($binding in $other.Bindings) {
            if ($binding.Protocol -ne 'http') { continue }
            if ($binding.BindingInformation -notmatch '^(.+):(\d+):([^:]*)\z') { return $false }
            if ([int]$Matches[2] -ne 80) { continue }
            if ($binding.BindingInformation -eq '*:80:' -and $other.Id -eq $Site.Id) { $matchesRoot++; continue }
            # Only distinct DNS names can share this wildcard service without claiming the loopback Host.
            if ($Matches[1] -ne '*' -or [Uri]::CheckHostName($Matches[3]) -ne 'Dns') { return $false }
        }
    }
    return $matchesRoot -eq 1
}

function Read-IisDefaultDocument($Config, [string]$Root) {
    $defaults = $Config.GetSection('system.webServer/defaultDocument')
    if ($defaults.GetAttributeValue('enabled') -isnot [bool] -or !$defaults.GetAttributeValue('enabled')) { return $null }
    $entries = @(Get-ChildItem -LiteralPath $Root -Force -ErrorAction Stop)
    if ($entries.Name -contains 'web.config') { return $null }
    foreach ($candidate in $defaults.GetCollection('files')) {
        $name = [string]$candidate.GetAttributeValue('value')
        if ($name -notmatch '^[a-z0-9_-]+\.[a-z0-9]+\z') { return $null }
        $found = @($entries | Where-Object { $_.Name -eq $name })
        if (!$found.Count) { continue }
        $file = $found[0]
        if ($found.Count -ne 1 -or $name -notmatch '\.html?\z' -or $file.PSIsContainer -ne $false -or
            $file.FullName -ne "$Root\$name" -or $file.Length -lt 1 -or $file.Length -gt 4MB -or
            ($file.Attributes -band [IO.FileAttributes]'ReparsePoint,Encrypted,Hidden,System')) { return $null }
        return $file
    }
}

function Test-IisStaticHandler($HostConfig, [string]$Location, [string]$Name) {
    $active = @(foreach ($module in $HostConfig.GetSection('system.webServer/modules', $Location).GetCollection()) {
        $module.GetAttributeValue('name')
    })
    if ('AnonymousAuthenticationModule' -notin $active -or 'DefaultDocumentModule' -notin $active -or
        'StaticFileModule' -notin $active -or ($active -match 'Rewrite|RequestRouting')) { return $false }
    foreach ($handler in $HostConfig.GetSection('system.webServer/handlers', $Location).GetCollection()) {
        $verbs = $handler.GetAttributeValue('verb') -split ','
        if ('GET' -notin $verbs -and '*' -notin $verbs) { continue }
        $pattern = $handler.GetAttributeValue('path')
        if ($Name -notlike $pattern -and '/' -notlike $pattern -and '' -notlike $pattern) { continue }
        $modules = $handler.GetAttributeValue('modules') -split ','
        return $pattern -eq '*' -and 'StaticFileModule' -in $modules -and 'DefaultDocumentModule' -in $modules -and
            !($modules | Where-Object { $_ -notin 'StaticFileModule','DefaultDocumentModule','DirectoryListingModule' })
    }
    return $false
}

function New-IisAnonymousRequest {
    # A unique query keeps this read out of the HTTP.sys response cache.
    $request = [Net.HttpWebRequest]::Create('http://127.0.0.1/?iis_read=' + [guid]::NewGuid().ToString('N'))
    $request.Method = 'GET'
    $request.Proxy = $null
    $request.UseDefaultCredentials = $false
    $request.Credentials = $null
    $request.PreAuthenticate = $false
    $request.CookieContainer = $null
    $request.AllowAutoRedirect = $false
    $request.AutomaticDecompression = [Net.DecompressionMethods]::None
    $request.Headers['Accept-Encoding'] = 'identity'
    $request.CachePolicy = [Net.Cache.RequestCachePolicy]::new([Net.Cache.RequestCacheLevel]::BypassCache)
    $request.Headers['Cache-Control'] = 'no-cache, no-store'
    $request.Headers['Pragma'] = 'no-cache'
    $request.KeepAlive = $false
    $request.Timeout = 5000
    $request.ReadWriteTimeout = 5000
    return $request
}

function Test-IisAnonymousDocument($File) {
    $request = New-IisAnonymousRequest
    $stream = $response = $null
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        # Keep a shared read handle open across the GET so the document cannot be replaced or written.
        $stream = $File.OpenRead()
        if ($stream.Length -ne $File.Length) { return $false }
        $expected = [BitConverter]::ToString($sha.ComputeHash($stream))
        $response = $request.GetResponse()
        if ([int]$response.StatusCode -ne 200 -or $response.ResponseUri -ne $request.RequestUri -or
            $response.IsFromCache -ne $false -or $response.ContentLength -ne $File.Length -or
            $response.ContentType -notmatch '^text/html(?:;|$)') { return $false }
        foreach ($header in 'Location','Content-Encoding','Content-Range','Transfer-Encoding','Via','Age','X-Cache','WWW-Authenticate') {
            if ($response.Headers[$header]) { return $false }
        }
        return $expected -ceq [BitConverter]::ToString($sha.ComputeHash($response.GetResponseStream()))
    } finally {
        if ($response) { $response.Close() }
        if ($stream) { $stream.Dispose() }
        $sha.Dispose()
    }
}

function Test-IisDefaultAnonymousRead($Acl, $Manager, $Site, $App, $Dir, $Config, $Principals) {
    try {
        if (!(Test-IisDefaultEndpoint $Manager $Site $App $Dir) -or
            !(Test-IisReadGrant $Acl $Principals -RejectDeny)) { return $false }
        $root = "$env:SystemDrive\inetpub\wwwroot"
        $file = Read-IisDefaultDocument $Config $root
        if (!$file) { return $false }
        $hostConfig = $Manager.GetApplicationHostConfiguration()
        $location = "$($Site.Name)/$($file.Name)"
        if (!(Test-IisStaticHandler $hostConfig $Site.Name $file.Name) -or
            !(Test-IisStaticHandler $hostConfig $location $file.Name)) { return $false }
        $auth = $hostConfig.GetSection('system.webServer/security/authentication/anonymousAuthentication', $location)
        if ($auth.GetAttributeValue('enabled') -isnot [bool] -or !$auth.GetAttributeValue('enabled') -or
            $auth.GetAttributeValue('userName') -ne 'IUSR') { return $false }
        $fileAcl = Get-Acl -LiteralPath $file.FullName -ErrorAction Stop
        if (!(Test-IisReadGrant $fileAcl $Principals 0x20089 -RejectDeny)) { return $false }
        $sections = [Security.AccessControl.AccessControlSections]'Owner,Group,Access'
        $before = $Acl.GetSecurityDescriptorSddlForm($sections)
        $fileBefore = $fileAcl.GetSecurityDescriptorSddlForm($sections)
        if (!$before -or !$fileBefore -or !(Test-IisAnonymousDocument $file)) { return $false }
        $after = Read-IisFolderAcl $Dir.PhysicalPath
        $same = Read-IisDefaultDocument $Config $root
        return $after -and $same -and $same.FullName -ceq $file.FullName -and
            $same.Length -eq $file.Length -and $same.LastWriteTimeUtc -eq $file.LastWriteTimeUtc -and
            $after.GetSecurityDescriptorSddlForm($sections) -ceq $before -and
            (Get-Acl -LiteralPath $same.FullName -ErrorAction Stop).GetSecurityDescriptorSddlForm($sections) -ceq $fileBefore
    } catch { return $false }
}

function Read-IisAccess($Acl, $Manager, $Site, $App, $Dir) {
    if (!$Acl -or $Dir.UserName) { return $null }
    try {
        $model = $Manager.ApplicationPools[$App.ApplicationPoolName].ProcessModel
        $sid = switch ([string]$model.IdentityType) {
            'ApplicationPoolIdentity' {
                $user = [Security.Principal.NTAccount]::new('IIS APPPOOL', $App.ApplicationPoolName)
                $user.Translate([Security.Principal.SecurityIdentifier]).Value
            }
            'LocalSystem' { 'S-1-5-18' }
            'LocalService' { 'S-1-5-19' }
            'NetworkService' { 'S-1-5-20' }
        }
        $manual = $model.GetAttributeValue('manualGroupMembership')
        if (!$sid -or $manual -isnot [bool]) { return $null }
        $principals = @($sid, 'S-1-1-0')
        if (!$manual) { $principals += 'S-1-5-32-568' }
        $poolRead = Test-IisReadGrant $Acl $principals
        $path = if ($Dir.Path -eq '/') { $App.Path } else { $App.Path.TrimEnd('/') + $Dir.Path }
        $config = $Manager.GetWebConfiguration($Site.Name, $path)
        $section = $config.GetSection('system.webServer/security/authentication/anonymousAuthentication')
        if ($section.GetAttributeValue('enabled') -isnot [bool]) { return $null }
        $anonymous = if (!$section.GetAttributeValue('enabled')) { 'disabled' }
            elseif (!$section.GetAttributeValue('userName')) { 'pool' }
            elseif ($section.GetAttributeValue('userName') -eq 'IUSR') { 'iusr' } else { 'external' }
        return [ordered]@{
            pool_sid = $sid
            pool_read = $poolRead
            anonymous = $anonymous
            anonymous_read = if ($anonymous -eq 'iusr') {
                    if ($Dir.PhysicalPath -eq '%SystemDrive%\inetpub\wwwroot') {
                        $poolRead -and (Test-IisDefaultAnonymousRead $Acl $Manager $Site $App $Dir $config $principals)
                    } else { Test-IisReadGrant $Acl @('S-1-5-17','S-1-1-0') }
                }
                elseif ($anonymous -eq 'pool') { $poolRead } else { $null }
        }
    } catch { return $null }
}

function Read-IisStaticContent([string]$Path, $Access, [bool]$Manual) {
    if (!$Access.pool_read -or !$Access.anonymous_read -or $Access.anonymous -notin 'pool','iusr') { return $null }
    $pool = @($Access.pool_sid, 'S-1-1-0')
    if (!$Manual) { $pool += 'S-1-5-32-568' }
    $pending = [Collections.Generic.Stack[string]]::new()
    $pending.Push($Path)
    $proofs = [Collections.Generic.List[string]]::new()
    $files = 0
    $bytes = 0L
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        while ($pending.Count) {
            $parent = $pending.Pop()
            foreach ($child in [IO.Directory]::EnumerateFileSystemEntries($parent)) {
                $entry = Get-Item -LiteralPath $child -Force -ErrorAction Stop
                if (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                    ($entry.Attributes -band [IO.FileAttributes]::Encrypted)) {
                    return $null
                }
                $acl = Get-Acl -LiteralPath $entry.FullName -ErrorAction Stop
                $rights = if ($entry.PSIsContainer) { 0x200a9 } else { 0x20089 }
                if (!(Test-IisReadGrant $acl $pool $rights)) { return $null }
                if ($Access.anonymous -eq 'iusr' -and !(Test-IisReadGrant $acl @('S-1-5-17','S-1-1-0') $rights)) {
                    return $null
                }
                $descriptor = $acl.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]'Owner,Group,Access')
                $digest = 'directory'
                if ($entry.PSIsContainer) { $pending.Push($entry.FullName) }
                else {
                    if ($entry.Extension -notmatch '^\.(html?|css|js|txt|json|xml|csv|png|jpe?g|gif|ico|svg|webp|woff2?|pdf)$') {
                        return $null
                    }
                    $digest = (Get-FileHash -LiteralPath $entry.FullName -Algorithm SHA256 -ErrorAction Stop).Hash
                    if ($digest -notmatch '^[0-9a-f]{64}$') { return $null }
                    $files++
                    $bytes += [long]$entry.Length
                }
                $item = @($entry.FullName.Substring($Path.Length), $descriptor, $digest) -join [char]0
                $proofs.Add([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($item))))
            }
        }
        if (!$files) { return $null }
        $proofs.Sort([StringComparer]::Ordinal)
        $payload = [Text.Encoding]::UTF8.GetBytes(($proofs -join [char]10))
        return [ordered]@{files=$files; entries=$proofs.Count; bytes=$bytes
            sha256=[BitConverter]::ToString($sha.ComputeHash($payload)).Replace('-', '').ToLowerInvariant()}
    } catch { return $null }
    finally { $sha.Dispose() }
}

function Read-IisLogDrive($Site) {
    if ($Site.LogFile.Enabled -isnot [bool]) { return 'unknown' }
    if (!$Site.LogFile.Enabled) { return 'disabled' }
    $path = $Site.LogFile.Directory -replace '^%SystemDrive%(?=\\)', $env:SystemDrive
    if ($path -match '^[a-z]:\\') { return $path.Substring(0,1).ToUpperInvariant() }
    return 'unknown'
}

function Read-IisBinding($Binding) {
    $reference = $null
    $flags = 0
    if ($Binding.Protocol -eq 'https') {
        $flags = [int]$Binding.SslFlags
        $thumbprint = $null
        if ($Binding.CertificateHash) {
            $thumbprint = [BitConverter]::ToString($Binding.CertificateHash).Replace('-', '').ToLowerInvariant()
        }
        $store = [string]$Binding.CertificateStoreName
        $available = $null
        if ($thumbprint -and $store -in @('My','WebHosting')) {
            try {
                $cert = Get-Item -LiteralPath "Cert:\LocalMachine\$store\$thumbprint" -ErrorAction Stop
                $now = [DateTime]::UtcNow
                $available = $cert.HasPrivateKey -and $cert.Thumbprint -eq $thumbprint -and
                    $cert.NotBefore.ToUniversalTime() -le $now -and $cert.NotAfter.ToUniversalTime() -gt $now
            } catch { $available = $false }
        }
        $reference = [ordered]@{store=$store; thumbprint=$thumbprint; usable_locally=$available}
    }
    return [ordered]@{
        protocol = [string]$Binding.Protocol
        bindingInformation = [string]$Binding.BindingInformation
        ssl_flags = $flags
        certificate = $reference
    }
}

function Read-IisApplication($Application, $Manager, $Site) {
    return [ordered]@{
        path = [string]$Application.Path
        application_pool = [string]$Application.ApplicationPoolName
        enabled_protocols = [string]$Application.EnabledProtocols
        virtual_directories = @(foreach ($directory in $Application.VirtualDirectories) {
            Assert-IisLocalFolder $directory.PhysicalPath
            $acl = Read-IisFolderAcl $directory.PhysicalPath
            $access = Read-IisAccess $acl $Manager $Site $Application $directory
            $content = $null
            if ($access -and $directory.PhysicalPath -match '^[a-z]:\\' -and
                $directory.PhysicalPath.Substring(0,2) -ine $env:SystemDrive) {
                $manual = $Manager.ApplicationPools[$Application.ApplicationPoolName].ProcessModel.GetAttributeValue('manualGroupMembership')
                $content = Read-IisStaticContent $directory.PhysicalPath $access $manual
            }
            [ordered]@{
                path = [string]$directory.Path
                physical_path = [string]$directory.PhysicalPath
                account = [string]$directory.UserName
                logon_method = [string]$directory.LogonMethod
                acl_sddl = if ($acl) { $acl.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]'Owner,Group,Access') } else { $null }
                access = $access
                static_content = $content
            }
        })
    }
}

function Read-IisConfiguration($Manager, $Services, $Diagnostic) {
    $configuration = [ordered]@{
        schema_version = 'samurai.windows_iis_configuration/v1'
        service_accounts = @(foreach ($service in $Services) {
            [ordered]@{name = [string]$service.Name; account = [string]$service.StartName
                       startup_mode = [string]$service.StartMode; state = [string]$service.State}
        })
        application_pools = @(foreach ($pool in $Manager.ApplicationPools) {
            [ordered]@{
                name = [string]$pool.Name
                state = [string]$pool.State
                auto_start = [bool]$pool.AutoStart
                start_mode = [string]$pool.StartMode
                runtime = [string]$pool.ManagedRuntimeVersion
                pipeline_mode = [string]$pool.ManagedPipelineMode
                enable_32_bit = [bool]$pool.Enable32BitAppOnWin64
                identity_type = [string]$pool.ProcessModel.IdentityType
                account = [string]$pool.ProcessModel.UserName
                load_user_profile = [bool]$pool.ProcessModel.LoadUserProfile
                manual_group_membership = $pool.ProcessModel.GetAttributeValue('manualGroupMembership')
            }
        })
        sites = @(foreach ($site in $Manager.Sites) {
            [ordered]@{
                name = [string]$site.Name
                id = [string]$site.Id
                state = [string]$site.State
                auto_start = [bool]$site.ServerAutoStart
                log_drive = Read-IisLogDrive $site
                bindings = @(foreach ($binding in $site.Bindings) { Read-IisBinding $binding })
                applications = @(foreach ($application in $site.Applications) { Read-IisApplication $application $Manager $site })
            }
        })
    }
    $configuration.firewall = Read-IisFirewall $configuration.sites -Diagnostic $Diagnostic
    $directories = @($configuration.sites.applications.virtual_directories)
    if (!($directories | Where-Object { $_.physical_path -ne '%SystemDrive%\inetpub\wwwroot' })) {
        foreach ($site in $configuration.sites) { $site.Remove('log_drive') }
        foreach ($folder in $directories) { $folder.Remove('static_content') }
    }
    return $configuration
}

$firewallDiagnostic = [ordered]@{}
$result = [ordered]@{
    schema_version = 'samurai.windows_iis_function_observation/v1'
    observed_at = [DateTimeOffset]::UtcNow.ToString('o')
    scope = 'IIS default local endpoint and service configuration'
    complete_application_function=$false
    configuration_writes = 0
    service_mutations = 0
    services = @()
    http = [ordered]@{measured=$false; uri='http://127.0.0.1/'; status=$null; body_sha256=$null; error=$null}
}
try {
    $feature = Get-WindowsFeature -Name 'Web-Server' -ErrorAction Stop
    if ($feature.Installed -isnot [bool]) { throw 'IIS feature status unavailable' }
    $result.feature_installed = [bool]$feature.Installed
    if ($feature.Installed) {
        $result.configuration = $null
        $services = @(Get-CimInstance Win32_Service -Filter "Name='W3SVC' OR Name='WAS'" -ErrorAction Stop |
            Select-Object Name, State, StartMode, StartName)
        $result.services = @($services | Select-Object Name, State, StartMode)
        $path = Join-Path $env:windir 'System32\inetsrv'
        $configPath = Join-Path $path 'config\applicationHost.config'
        $result.configuration_sha256 = (Get-FileHash -LiteralPath $configPath -Algorithm SHA256).Hash.ToLowerInvariant()
        Add-Type -Path (Join-Path $path 'Microsoft.Web.Administration.dll') -ErrorAction Stop
        $manager = New-Object Microsoft.Web.Administration.ServerManager
        try {
            $configuration = Read-IisConfiguration $manager $services $firewallDiagnostic
        } finally { $manager.Dispose() }
        if ($result.configuration_sha256 -ne (Get-FileHash -LiteralPath $configPath -Algorithm SHA256).Hash.ToLowerInvariant()) {
            throw 'IIS configuration changed while collecting'
        }
        $result.configuration = $configuration
        if ($firewallDiagnostic.unbound_tunnels) {
            $result.firewall_unbound_tunnels = [int]$firewallDiagnostic.unbound_tunnels
        }
        if ($firewallDiagnostic.inactive_profile_tunnels) {
            $result.firewall_inactive_profile_tunnels = [int]$firewallDiagnostic.inactive_profile_tunnels
        }
        # Preserve the existing static-site observation for references frozen before this collection.
        $result.sites = @(foreach ($site in $configuration.sites) {
            [ordered]@{
                name = $site.name
                id = $site.id
                bindings = @(foreach ($binding in $site.bindings) {
                    [ordered]@{protocol=$binding.protocol; bindingInformation=$binding.bindingInformation}
                })
                paths = @(foreach ($app in $site.applications) {
                    foreach ($folder in $app.virtual_directories) { $folder.physical_path }
                })
            }
        })
        try {
            $response = Invoke-WebRequest -Uri 'http://127.0.0.1/' -UseBasicParsing -TimeoutSec 10 -MaximumRedirection 0 -ErrorAction Stop
            $result.http.measured = $true
            $result.http.status = [int]$response.StatusCode
            $sha = [System.Security.Cryptography.SHA256]::Create()
            try {
                $bytes = [System.Text.Encoding]::UTF8.GetBytes([string]$response.Content)
                $result.http.body_sha256 = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant()
            } finally { $sha.Dispose() }
        } catch {
            if ($_.Exception.Response -and $_.Exception.Response.StatusCode) {
                $result.http.measured = $true
                $result.http.status = [int]$_.Exception.Response.StatusCode
            }
            $result.http.error = $_.Exception.GetType().Name
        }
    }
    $result.observation_state = 'observed'
} catch {
    $result.observation_state = 'unavailable'
    $result.error = $_.Exception.GetType().Name
    $result.error_line = [int]$_.InvocationInfo.ScriptLineNumber
    if ($firewallDiagnostic.rejected) { $result.firewall_failure = $firewallDiagnostic }
}
$result | ConvertTo-Json -Depth 12 -Compress

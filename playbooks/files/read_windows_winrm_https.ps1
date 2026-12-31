$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Read-SamuraiInstance {
    $endpoint = 'http://169.254.169.254/latest'
    $request = [Net.WebRequest]::Create("$endpoint/api/token")
    $request.Proxy = $null
    $request.Method = 'PUT'
    $request.Timeout = 5000
    $request.Headers.Add('X-aws-ec2-metadata-token-ttl-seconds', '60')
    $reader = [IO.StreamReader]::new($request.GetResponse().GetResponseStream())
    try { $token = $reader.ReadToEnd() } finally { $reader.Dispose() }
    if (!$token) { throw 'IMDSv2 is unavailable' }
    $request = [Net.WebRequest]::Create("$endpoint/dynamic/instance-identity/document")
    $request.Proxy = $null
    $request.Timeout = 5000
    $request.Headers.Add('X-aws-ec2-metadata-token', $token)
    $reader = [IO.StreamReader]::new($request.GetResponse().GetResponseStream())
    try { return ($reader.ReadToEnd() | ConvertFrom-Json) } finally { $reader.Dispose() }
}

function Get-SamuraiIPv4Range([string]$Value) {
    # An unresolved firewall keyword or address range may intersect any reader.
    $unknown = @(0L, 4294967295L)
    if ($Value -notmatch '^(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?$') { return $unknown }
    $prefix = if ($Matches[2]) { [int]$Matches[2] } else { 32 }
    if ($prefix -gt 32) { return $unknown }
    $number = 0L
    foreach ($octet in $Matches[1].Split('.')) {
        if ([int]$octet -gt 255) { return $unknown }
        $number = $number * 256 + [int]$octet
    }
    $width = [long][Math]::Pow(2, 32 - $prefix)
    $first = [long][Math]::Floor($number / $width) * $width
    return @($first, ($first + $width - 1))
}

function Read-SamuraiWinRMFirewall {
    $names = @('Domain', 'Private', 'Public')
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
    if ($profiles.Count -ne 3 -or @($names | Where-Object { $_ -notin $profiles.Name }).Count) {
        throw 'Incomplete Windows Firewall profiles'
    }
    $blocked = @()
    $allowed = @()
    foreach ($rule in @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Enabled True)) {
        $filter = $rule | Get-NetFirewallPortFilter
        if ($filter.Protocol -notin @('TCP', '6', 'Any', '256')) { continue }
        $covers = $false
        foreach ($port in @($filter.LocalPort)) {
            if ($port -in @('Any','5986') -or
                ($port -match '^(\d+)-(\d+)$' -and [int]$Matches[1] -le 5986 -and [int]$Matches[2] -ge 5986)) {
                $covers = $true
            }
        }
        if (!$covers) { continue }
        $service = ($rule | Get-NetFirewallServiceFilter).Service
        if ($service -and $service -notin @('Any', 'WinRM')) { continue }
        $application = $rule | Get-NetFirewallApplicationFilter
        $program = $application.Program
        if ($program -and $program -notin @('Any','System','%SystemRoot%\system32\svchost.exe',"$env:SystemRoot\system32\svchost.exe")) { continue }
        $address = $rule | Get-NetFirewallAddressFilter
        $scope = if ($rule.Profile -eq 'Any') { $names } else { ([string]$rule.Profile) -split ',\s*' }
        if (!$scope -or @($scope | Where-Object { $_ -notin $names }).Count -or !$address.RemoteAddress) {
            throw 'Unverified Windows firewall scope'
        }
        $entry = [pscustomobject]@{ Profiles = @($scope); Readers = @($address.RemoteAddress) }
        if ($rule.Action -eq 'Block') {
            $blocked += $entry
            continue
        }
        $interface = $rule | Get-NetFirewallInterfaceFilter
        $kind = $rule | Get-NetFirewallInterfaceTypeFilter
        $security = $rule | Get-NetFirewallSecurityFilter
        if ($rule.Action -ne 'Allow' -or $filter.Protocol -notin @('TCP','6') -or
            [string]$filter.LocalPort -ne '5986' -or [string]$filter.RemotePort -ne 'Any' -or
            [string]$address.LocalAddress -ne 'Any' -or $service -ne 'Any' -or $program -ne 'Any' -or
            ($application.Package -and $application.Package -ne 'Any') -or $rule.EdgeTraversalPolicy -ne 'Block' -or
            ($rule.Platform -and [string]$rule.Platform -ne 'Any') -or $rule.PolicyAppId -or $rule.RemoteDynamicKeywordAddresses -or
            [string]$interface.InterfaceAlias -ne 'Any' -or [string]$kind.InterfaceType -ne 'Any' -or
            $security.Authentication -ne 'NotRequired' -or $security.Encryption -ne 'NotRequired' -or
            [string]$security.OverrideBlockRules -ne 'False' -or $security.LocalUser -ne 'Any' -or
            $security.RemoteUser -ne 'Any' -or $security.RemoteMachine -ne 'Any') {
            throw 'A restricted firewall rule cannot be reproduced safely'
        }
        $allowed += $entry
    }
    if ($allowed.Count -gt 1) { throw 'Ambiguous WinRM firewall rules' }
    $relevant = if ($allowed.Count) { $allowed[0].Profiles } else { $names }
    foreach ($profile in $profiles) {
        if ($profile.Enabled -ne 'True' -or $profile.DefaultInboundAction -notin @('Block','NotConfigured') -or
            ($profile.Name -in $relevant -and (
                $profile.AllowInboundRules -notin @('True','NotConfigured') -or
                $profile.AllowLocalFirewallRules -notin @('True','NotConfigured'))) -or
            ($profile.DisabledInterfaceAliases -and [string]$profile.DisabledInterfaceAliases -ne 'NotConfigured')) {
            throw 'Windows Firewall profile cannot reproduce the local rule'
        }
    }
    foreach ($block in $blocked) {
        if (!@($block.Profiles | Where-Object { $_ -in $relevant }).Count) { continue }
        if (!$allowed.Count) { throw 'WinRM access may be blocked on the candidate' }
        foreach ($deny in $block.Readers) {
            $denied = Get-SamuraiIPv4Range $deny
            foreach ($reader in $allowed[0].Readers) {
                $range = Get-SamuraiIPv4Range $reader
                if ($denied[0] -le $range[1] -and $range[0] -le $denied[1]) {
                    throw 'An inbound Block rule intersects the WinRM readers'
                }
            }
        }
    }
    if ($allowed.Count) { return $allowed[0] }
}

function Read-SamuraiWinRM {
    $instance = Read-SamuraiInstance
    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='WinRM'"
    if ($service.State -ne 'Running' -or $service.StartMode -ne 'Auto') {
        throw 'Automatic WinRM service is not running'
    }
    if ([bool]::Parse((Get-Item -LiteralPath 'WSMan:\localhost\Service\AllowUnencrypted').Value) -or
        [bool]::Parse((Get-Item -LiteralPath 'WSMan:\localhost\Service\Auth\Basic').Value)) {
        throw 'Insecure WinRM settings'
    }
    $firewall = Read-SamuraiWinRMFirewall
    $listeners = @(Get-ChildItem -LiteralPath 'WSMan:\localhost\Listener' | Where-Object {
        $_.Keys -contains 'Transport=HTTPS'
    })
    if ($listeners.Count -eq 0 -and $null -eq $firewall) {
        return @{ present = $false; instance_id = $instance.instanceId; private_ip = $instance.privateIp }
    }
    if ($listeners.Count -ne 1 -or $null -eq $firewall) { throw 'WinRM listener or firewall coverage is ambiguous' }
    $listener = $listeners[0].PSPath
    if ($listeners[0].Keys -notcontains 'Address=*' -or
        ![bool]::Parse((Get-Item -LiteralPath "$listener\Enabled").Value) -or
        [int](Get-Item -LiteralPath "$listener\Port").Value -ne 5986) {
        throw 'WinRM HTTPS is not enabled on port 5986'
    }
    $thumb = (Get-Item -LiteralPath "$listener\CertificateThumbprint").Value
    if ($thumb -notmatch '^[a-f0-9]{40}$') { throw 'Missing WinRM certificate reference' }
    $cert = Get-Item -LiteralPath "Cert:\LocalMachine\My\$thumb"
    if (!$cert.HasPrivateKey -or $cert.Thumbprint -ne $thumb -or $cert.Issuer -ne $cert.Subject) {
        throw 'The WinRM listener does not have its own local certificate'
    }
    $key = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
    try {
        if ($key -isnot [Security.Cryptography.RSACng] -or $key.Key.ExportPolicy -ne 'None') {
            throw 'Windows requires a non-exportable local key'
        }
    } finally { if ($key) { $key.Dispose() } }
    return @{
        present = $true; instance_id = $instance.instanceId; private_ip = $instance.privateIp
        hostname = $env:COMPUTERNAME; port = 5986; non_exportable = $true
        readers = $firewall.Readers
        firewall_profiles = $firewall.Profiles; certificate_der = [Convert]::ToBase64String($cert.RawData)
    }
}

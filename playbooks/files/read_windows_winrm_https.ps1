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
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
    if ($profiles.Count -ne 3 -or @($profiles | Where-Object {
        $_.Enabled -ne 'True' -or $_.DefaultInboundAction -eq 'Allow'
    }).Count) { throw 'Windows Firewall does not protect the host' }
    $rules = @(foreach ($rule in @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Action Allow -Enabled True)) {
        $filter = $rule | Get-NetFirewallPortFilter
        if ($filter.Protocol -notin @('TCP', '6', 'Any', '256')) { continue }
        foreach ($port in @($filter.LocalPort)) {
            $covers = $port -in @('Any','5986') -or
                ($port -match '^(\d+)-(\d+)$' -and [int]$Matches[1] -le 5986 -and [int]$Matches[2] -ge 5986)
            if (!$covers) { continue }
            $serviceFilter = $rule | Get-NetFirewallServiceFilter
            if ($serviceFilter.Service -notin @('Any', 'WinRM')) { continue }
            $program = ($rule | Get-NetFirewallApplicationFilter).Program
            if ($program -notin @('Any','System','%SystemRoot%\system32\svchost.exe',"$env:SystemRoot\system32\svchost.exe")) { continue }
            if ($filter.Protocol -notin @('TCP','6') -or $port -ne '5986' -or @($filter.LocalPort).Count -ne 1) {
                throw 'An overlapping firewall rule prevents verification'
            }
            $address = $rule | Get-NetFirewallAddressFilter
            if ($address.LocalAddress -ne 'Any' -or $filter.RemotePort -ne 'Any' -or
                $serviceFilter.Service -ne 'Any' -or $program -ne 'Any' -or $rule.EdgeTraversalPolicy -ne 'Block') {
                throw 'A restricted firewall rule cannot be reproduced safely'
            }
            $rule
        }
    })
    $listeners = @(Get-ChildItem -LiteralPath 'WSMan:\localhost\Listener' | Where-Object {
        $_.Keys -contains 'Transport=HTTPS'
    })
    if ($listeners.Count -eq 0 -and $rules.Count -eq 0) {
        return @{ present = $false; instance_id = $instance.instanceId; private_ip = $instance.privateIp }
    }
    if ($listeners.Count -ne 1 -or $rules.Count -ne 1) { throw 'WinRM listener or firewall coverage is ambiguous' }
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
    $firewall = $rules[0]
    $names = if ($firewall.Profile -eq 'Any') { 'Domain','Private','Public' } else { ([string]$firewall.Profile) -split ',\s*' }
    return @{
        present = $true; instance_id = $instance.instanceId; private_ip = $instance.privateIp
        hostname = $env:COMPUTERNAME; port = 5986; non_exportable = $true
        readers = @(($firewall | Get-NetFirewallAddressFilter).RemoteAddress)
        firewall_profiles = @($names); certificate_der = [Convert]::ToBase64String($cert.RawData)
    }
}

$Ansible.Changed = $false
$record = $CommandJson | ConvertFrom-Json
$before = Read-SamuraiWinRM
if ($record.schema -cne 'samurai.windows_winrm_https/v1' -or $record.port -ne 5986 -or
    $record.source_instance_id -eq $record.candidate_instance_id -or
    $before.instance_id -cne $record.candidate_instance_id -or $before.private_ip -cne $record.candidate_private_ip -or
    $env:COMPUTERNAME -ine $ExpectedName -or $record.readers.Count -lt 1 -or $record.firewall_profiles.Count -lt 1) {
    throw 'WinRM configuration is outside the authorized candidate'
}
if ($before.present) { return }
$limit = [DateTimeOffset]::Parse($record.source_certificate_not_after).UtcDateTime
if ($limit -le [DateTime]::UtcNow) { throw 'The source certificate has expired' }
$ruleName = 'Samurai-WinRM-HTTPS-' + $before.instance_id
$cert = $null
$created = $false
$stage = 'certificate'
try {
    $certOptions = @{
        DnsName = $env:COMPUTERNAME; CertStoreLocation = 'Cert:\LocalMachine\My'
        KeyExportPolicy = 'NonExportable'; KeyAlgorithm = 'RSA'; KeyLength = 2048; HashAlgorithm = 'SHA256'
        Provider = 'Microsoft Software Key Storage Provider'; NotAfter = $limit
    }
    $cert = New-SelfSignedCertificate @certOptions -ErrorAction Stop
    $stage = 'listener'
    if (@(Get-ChildItem -LiteralPath 'WSMan:\localhost\Listener' -ErrorAction Stop | Where-Object {
        $_.Keys -contains 'Transport=HTTPS'
    }).Count) { throw 'WinRM HTTPS already exists' }
    # WSMan asks for confirmation even under a noninteractive PowerShell host.
    $listener = New-Item WSMan:\localhost\Listener -Transport HTTPS -Address '*' -CertificateThumbprint $cert.Thumbprint -Force -ErrorAction Stop
    $created = $true
    $stage = 'firewall'
    $firewall = @{
        Name = $ruleName; DisplayName = 'Samurai WinRM HTTPS'; Direction = 'Inbound'; Action = 'Allow'
        Profile = $record.firewall_profiles; LocalPort = 5986; Protocol = 'TCP'; RemoteAddress = $record.readers
    }
    New-NetFirewallRule @firewall -ErrorAction Stop | Out-Null
    $Ansible.Changed = $true
} catch {
    try {
        if ($created) {
            if (!$listener.PSPath -or (Get-Item -LiteralPath "$($listener.PSPath)\CertificateThumbprint" -ErrorAction Stop).Value -ne $cert.Thumbprint) {
                throw 'Listener identity changed'
            }
            Remove-Item -LiteralPath $listener.PSPath -Recurse -Force -ErrorAction Stop
        }
        if ($cert) { Remove-Item -LiteralPath "Cert:\LocalMachine\My\$($cert.Thumbprint)" -DeleteKey -ErrorAction Stop }
    } catch {
        throw "WinRM HTTPS setup failed at $stage and cleanup could not be verified on the candidate"
    }
    throw "WinRM HTTPS setup failed at $stage on the candidate"
}

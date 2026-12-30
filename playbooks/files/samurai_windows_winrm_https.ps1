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
try {
    $certOptions = @{
        DnsName = $env:COMPUTERNAME; CertStoreLocation = 'Cert:\LocalMachine\My'
        KeyExportPolicy = 'NonExportable'; KeyAlgorithm = 'RSA'; KeyLength = 2048; HashAlgorithm = 'SHA256'
        Provider = 'Microsoft Software Key Storage Provider'; NotAfter = $limit
    }
    $cert = New-SelfSignedCertificate @certOptions
    $listener = New-Item WSMan:\localhost\Listener -Transport HTTPS -Address '*' -CertificateThumbprint $cert.Thumbprint
    $created = $true
    $firewall = @{
        Name = $ruleName; DisplayName = 'Samurai WinRM HTTPS'; Direction = 'Inbound'; Action = 'Allow'
        Profile = $record.firewall_profiles; LocalPort = 5986; Protocol = 'TCP'; RemoteAddress = $record.readers
    }
    New-NetFirewallRule @firewall | Out-Null
    $Ansible.Changed = $true
} catch {
    if ($created -and (Get-Item -LiteralPath "$($listener.PSPath)\CertificateThumbprint").Value -eq $cert.Thumbprint) {
        Remove-Item -LiteralPath $listener.PSPath -Recurse
    }
    if ($cert) { Remove-Item -LiteralPath "Cert:\LocalMachine\My\$($cert.Thumbprint)" -DeleteKey }
    throw 'Failed to create the protected WinRM endpoint on the candidate'
}

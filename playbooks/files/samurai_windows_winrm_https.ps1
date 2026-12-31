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
function Get-SamuraiHttpsBinding([string]$Thumbprint) {
    $items = @(Get-ChildItem -LiteralPath 'WSMan:\localhost\Listener' -ErrorAction Stop | Where-Object {
        $_.Keys -contains 'Transport=HTTPS'
    })
    if (!$items.Count) { return }
    if ($items.Count -ne 1 -or $items[0].Keys -notcontains 'Address=*' -or !$items[0].PSPath) {
        throw 'Ambiguous listener identity'
    }
    $path = $items[0].PSPath
    if (!$Thumbprint -or (Get-Item -LiteralPath "$path\CertificateThumbprint" -ErrorAction Stop).Value -ne $Thumbprint) {
        throw 'Listener identity changed'
    }
    return $path
}

function Remove-SamuraiUnusedCertificate([string]$Thumbprint) {
    foreach ($entry in Get-ChildItem -LiteralPath 'WSMan:\localhost\Listener' -ErrorAction Stop) {
        if (!$entry.PSPath -or (Get-Item -LiteralPath "$($entry.PSPath)\CertificateThumbprint" -ErrorAction Stop).Value -eq $Thumbprint) {
            throw 'Cannot confirm certificate is unused'
        }
    }
    Remove-Item -LiteralPath "Cert:\LocalMachine\My\$Thumbprint" -DeleteKey -ErrorAction Stop
}

$cert = $null
$attempted = $false
$ruleName = $null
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
    $attempted = $true
    New-Item WSMan:\localhost\Listener -Transport HTTPS -Address '*' -CertificateThumbprint $cert.Thumbprint -Force -ErrorAction Stop | Out-Null
    $path = Get-SamuraiHttpsBinding $cert.Thumbprint
    if (!$path -or [int](Get-Item -LiteralPath "$path\Port" -ErrorAction Stop).Value -ne 5986 -or
        ![bool]::Parse((Get-Item -LiteralPath "$path\Enabled" -ErrorAction Stop).Value)) {
        throw 'The HTTPS listener is not enabled on the required port'
    }
    $stage = 'firewall'
    $ruleName = 'Samurai-WinRM-HTTPS-' + [guid]::NewGuid().ToString('N')
    $firewall = @{
        Name = $ruleName; DisplayName = 'Samurai WinRM HTTPS'; Direction = 'Inbound'; Action = 'Allow'
        Profile = $record.firewall_profiles; LocalPort = 5986; Protocol = 'TCP'; RemoteAddress = $record.readers
    }
    New-NetFirewallRule @firewall -ErrorAction Stop | Out-Null
    if ((Get-SamuraiHttpsBinding $cert.Thumbprint) -ne $path) {
        throw 'The listener changed during firewall configuration'
    }
    $Ansible.Changed = $true
} catch {
    try {
        if ($ruleName) {
            $rules = @(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction Stop | Where-Object { $_.Name -eq $ruleName })
            if ($rules.Count -gt 1) { throw 'Ambiguous firewall rule' }
            if ($rules.Count) {
                Remove-NetFirewallRule -InputObject $rules[0] -ErrorAction Stop
                if (Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction Stop | Where-Object { $_.Name -eq $ruleName }) {
                    throw 'Firewall rule still present'
                }
            }
        }
        if ($attempted) {
            $path = Get-SamuraiHttpsBinding $cert.Thumbprint
            if ($path) { Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction Stop }
        }
        if ($cert) { Remove-SamuraiUnusedCertificate $cert.Thumbprint }
    } catch {
        throw "WinRM HTTPS setup failed at $stage and cleanup could not be verified on the candidate"
    }
    throw "WinRM HTTPS setup failed at $stage on the candidate"
}

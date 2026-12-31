$Ansible.Changed = $false
$identity = Read-SamuraiInstance
if (!$identity.instanceId -or !$identity.privateIp) { throw 'EC2 identity is incomplete' }
$service = Get-CimInstance -ClassName Win32_Service -Filter "Name='WinRM'"
if ($service.State -ne 'Running') { throw 'WinRM listener enumeration is unavailable' }
$transports = @(foreach ($listener in @(Get-ChildItem -LiteralPath 'WSMan:\localhost\Listener' -ErrorAction Stop)) {
    $transport = @($listener.Keys | Where-Object { $_ -like 'Transport=*' })
    if ($transport.Count -ne 1 -or $transport[0] -notin @('Transport=HTTP', 'Transport=HTTPS')) {
        throw 'Unrecognized WinRM listener'
    }
    $transport[0]
})
if ($transports -contains 'Transport=HTTPS') {
    $guest = Read-SamuraiWinRM
    if ($guest.present -ne $true -or $guest.instance_id -cne $identity.instanceId -or
        $guest.private_ip -cne $identity.privateIp) { throw 'WinRM observation changed during inventory' }
    $Ansible.Result = $guest
} else {
    $Ansible.Result = @{
        schema = 'samurai.windows_winrm_observation/v1'
        instance_id = $identity.instanceId
        private_ip = $identity.privateIp
        present = $false
        observed_at = [DateTime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'")
    }
}

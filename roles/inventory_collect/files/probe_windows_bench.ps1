function Test-BenchAdministrator([string]$ExpectedLogin) {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal = [Security.Principal.WindowsPrincipal]::new($identity)
        return ($identity.IsAuthenticated -and $identity.Name -ieq "$env:COMPUTERNAME\$ExpectedLogin" -and
            $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))
    } finally { $identity.Dispose() }
}

function Read-BenchChecks([string]$Login) {
    $instance = Read-SamuraiInstance
    if (!$instance.instanceId -or !$instance.privateIp) { throw 'Missing validation instance identity' }
    $access = $null
    try { $access = Test-BenchAdministrator $Login } catch { $access = $null }
    $listener = 'unavailable'
    try {
        $reading = Read-SamuraiWinRM
        if ($reading.instance_id -ceq $instance.instanceId -and $reading.private_ip -ceq $instance.privateIp -and
            $reading.present -is [bool]) {
            $listener = if ($reading.present) { 'https' } else { 'no_https' }
        }
    } catch { $listener = 'unavailable' }
    return @{
        instance_id = $instance.instanceId
        private_ip = $instance.privateIp
        administrator = $access
        winrm = $listener
    }
}

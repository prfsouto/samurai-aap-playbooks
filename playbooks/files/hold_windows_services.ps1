# Keeps services stopped while the data they use belongs to another server, also after a restart of this one.
[CmdletBinding()]
param([Parameter(Mandatory = $true)][string[]]$Services)

$ErrorActionPreference = 'Stop'
$waiting = foreach ($name in $Services) {
    $service = Get-Service -Name $name
    # A dependent service, such as SQL Server Agent, would start this one again.
    foreach ($item in @($service) + @($service.DependentServices)) { Set-Service -Name $item.Name -StartupType Manual }
    Stop-Service -Name $name -Force
    $service = Get-Service -Name $name
    if ($service.Status -ne 'Stopped' -or $service.StartType -ne 'Manual') { throw "$name did not stop on this server." }
    @{ name = $name; state = [string]$service.Status; mode = [string]$service.StartType }
}
$Ansible.Changed = $true
$Ansible.Result = @{ services = @($waiting) }

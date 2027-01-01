# Only observations from ActiveStore. Rule names and display groups vary by language.
function Get-IisTcpPorts($Sites) {
    $ports = @(foreach ($site in $Sites) {
        foreach ($binding in $site.bindings) {
            if ($binding.protocol -notin @('http','https') -or
                $binding.bindingInformation -notmatch '^(?:\*|0\.0\.0\.0|\[::\]):([0-9]{1,5}):[^:]*$' -or
                [int]$Matches[1] -lt 1 -or [int]$Matches[1] -gt 65535) { throw 'IIS binding is not portable' }
            [int]$Matches[1]
        }
    })
    if (!$ports.Count) { throw 'IIS has no TCP bindings' }
    $ports | Sort-Object -Unique
}

function Get-IisReader([string]$Value) {
    if ($Value -eq 'Any') { return 'Any' }
    if ($Value -match '^(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,3}(?:\.\d{1,3}){3})$') {
        $address, $mask = $Matches[1], $Matches[2]
        $bits = (([Net.IPAddress]::Parse($mask)).GetAddressBytes() |
            ForEach-Object { [Convert]::ToString($_,2).PadLeft(8, '0') }) -join ''
        if ($bits -notmatch '^1*0*$') { throw 'Invalid IIS firewall mask' }
        $Value = $address + '/' + $bits.TrimEnd('0').Length
    }
    if ($Value -notmatch '^(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?$') { throw 'Unsupported IIS firewall address' }
    $ip = [Net.IPAddress]::Parse($Matches[1])
    $width = if ($Matches[2]) { [int]$Matches[2] } else { 32 }
    if ($ip.ToString() -cne $Value.Split('/')[0] -or $width -gt 32) { throw 'Invalid IIS firewall address' }
    $b = $ip.GetAddressBytes()
    if (!(($b[0] -eq 10 -and $width -ge 8) -or
          ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31 -and $width -ge 12) -or
          ($b[0] -eq 192 -and $b[1] -eq 168 -and $width -ge 16))) {
        throw 'IIS readers must be explicit private networks'
    }
    $number = 0L
    foreach ($byte in $b) { $number = $number * 256 + $byte }
    if ($number % [long][Math]::Pow(2, 32 - $width)) { throw 'Invalid network address' }
    return "$ip/$width"
}

function Get-IisRuleKey($Rule) {
    return "$($Rule.origin)|$($Rule.port)|$($Rule.profiles -join ',')|$($Rule.program)|$($Rule.service)|$($Rule.readers -join ',')"
}

function Read-IisFirewall($Sites, [switch]$BeforeApply) {
    $ports = @(Get-IisTcpPorts $Sites)
    $names = @('Domain','Private','Public')
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
    if ($profiles.Count -ne 3 -or @($names | Where-Object { $_ -notin $profiles.Name }).Count) {
        throw 'Incomplete IIS firewall profiles'
    }
    foreach ($profile in $profiles) {
        if ($profile.Enabled -ne 'True' -or $profile.DefaultInboundAction -notin @('Block','NotConfigured') -or
            $profile.AllowInboundRules -notin @('True','NotConfigured') -or
            $profile.AllowLocalFirewallRules -notin @('True','NotConfigured') -or
            ($profile.DisabledInterfaceAliases -and [string]$profile.DisabledInterfaceAliases -ne 'NotConfigured')) {
            throw 'IIS firewall policy cannot be reproduced'
        }
    }
    $active = @(Get-NetConnectionProfile -ErrorAction Stop | ForEach-Object {
        if ($_.NetworkCategory -eq 'DomainAuthenticated') { 'Domain' } else { [string]$_.NetworkCategory }
    } | Sort-Object -Unique)
    if (!$active.Count -or @($active | Where-Object { $_ -notin $names }).Count) { throw 'Missing IIS network profile' }
    $rows = @{}
    $tunnelKeys = @{}
    foreach ($rule in @(Get-NetFirewallRule -PolicyStore ActiveStore -TracePolicyStore -Direction Inbound -Enabled True -ErrorAction Stop)) {
        $filter = $rule | Get-NetFirewallPortFilter -ErrorAction Stop
        if (!$filter.Protocol) { throw 'Missing firewall port filter' }
        if ($filter.Protocol -notin @('TCP','6','Any','256')) { continue }
        if (!$filter.LocalPort) { throw 'Missing firewall local port' }
        $covers = $false
        foreach ($port in @($filter.LocalPort)) {
            if ($port -eq 'Any') { $covers = $true }
            elseif ($port -match '^[0-9]+$') { if ([int]$port -in $ports) { $covers = $true } }
            elseif ($port -match '^(\d+)-(\d+)$') {
                foreach ($number in $ports) {
                    if ($number -ge [int]$Matches[1] -and $number -le [int]$Matches[2]) { $covers = $true }
                }
            } else { $covers = $true }
        }
        if (!$covers) { continue }
        $service = ($rule | Get-NetFirewallServiceFilter -ErrorAction Stop).Service
        $app = $rule | Get-NetFirewallApplicationFilter -ErrorAction Stop
        if (!$service -or !$app.Program) { throw 'Missing firewall service or application filter' }
        if ($service -notin @('Any','HTTP','W3SVC') -or $app.Program -notin @('Any','System')) { continue }
        $tunnel = $app.Program -eq 'System' -and $service -eq 'Any' -and
            !@($filter.LocalPort | Where-Object { $_ -notin @('IPTLSIn','IPHTTPSIn') }).Count
        $address = $rule | Get-NetFirewallAddressFilter -ErrorAction Stop
        $interface = $rule | Get-NetFirewallInterfaceFilter -ErrorAction Stop
        $kind = $rule | Get-NetFirewallInterfaceTypeFilter -ErrorAction Stop
        $security = $rule | Get-NetFirewallSecurityFilter -ErrorAction Stop
        if ($rule.PolicyStoreSourceType -notin @('Local','GroupPolicy','Generated','Hardcoded') -or
            $rule.PrimaryStatus -ne 'OK' -or $rule.Action -ne 'Allow' -or $filter.Protocol -notin @('TCP','6') -or
            (!$tunnel -and [string]$filter.LocalPort -notmatch '^\d+$') -or [string]$filter.RemotePort -ne 'Any' -or
            [string]$address.LocalAddress -ne 'Any' -or !$address.RemoteAddress -or
            ($app.Package -and $app.Package -ne 'Any') -or $rule.EdgeTraversalPolicy -ne 'Block' -or
            ($rule.Platform -and [string]$rule.Platform -ne 'Any') -or $rule.PolicyAppId -or $rule.RemoteDynamicKeywordAddresses -or
            [string]$interface.InterfaceAlias -ne 'Any' -or [string]$kind.InterfaceType -ne 'Any' -or
            $security.Authentication -ne 'NotRequired' -or $security.Encryption -ne 'NotRequired' -or
            [string]$security.OverrideBlockRules -ne 'False' -or $security.LocalUser -ne 'Any' -or
            $security.RemoteUser -ne 'Any' -or $security.RemoteMachine -ne 'Any') {
            throw 'IIS firewall has a blocking or unsupported rule'
        }
        $scope = @(([string]$rule.Profile) -split ',\s*' | Sort-Object -Unique)
        if ([string]$rule.Profile -eq 'Any') { $scope = $names }
        if (!$scope.Count -or @($scope | Where-Object { $_ -notin $names }).Count) { throw 'Invalid firewall profile' }
        $readers = @($address.RemoteAddress | ForEach-Object { Get-IisReader $_ } | Sort-Object -Unique)
        if (!$readers.Count -or ($readers.Count -gt 1 -and 'Any' -in $readers)) { throw 'Ambiguous IIS readers' }
        # An inbound tunnel could use any binding. Require an identical explicit grant on every IIS port.
        $targets = if ($tunnel) { $ports } else { [int][string]$filter.LocalPort }
        foreach ($target in $targets) {
            $entry = [ordered]@{origin=[string]$rule.PolicyStoreSourceType; port=$target; profiles=$scope
                                program=[string]$app.Program; service=[string]$service; readers=$readers}
            $key = Get-IisRuleKey $entry
            if ($tunnel) { $tunnelKeys[$key] = $true }
            else { $rows[$key] = $entry }
        }
    }
    foreach ($key in $tunnelKeys.Keys) {
        if (!$rows.ContainsKey($key)) { throw 'IIS cannot prove the scope of an inbound tunnel rule' }
    }
    if (!$BeforeApply) {
        foreach ($port in $ports) {
            Assert-IisListener $port
            foreach ($name in $active) {
                if (!@($rows.Values | Where-Object { $_.port -eq $port -and $name -in $_.profiles }).Count) {
                    throw 'IIS has no inbound permission for the active network'
                }
            }
        }
    }
    return [ordered]@{active_profiles=$active; rules=@($rows.Keys | Sort-Object | ForEach-Object { $rows[$_] })}
}

function Assert-IisListener([int]$Port) {
    $listeners = @(Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction Stop)
    if (!$listeners.Count -or @($listeners | Where-Object { $_.OwningProcess -ne 4 }).Count) {
        throw 'An IIS port is not exclusively served by HTTP.sys'
    }
}

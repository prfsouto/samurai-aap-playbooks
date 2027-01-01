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

function Get-IisFilterShape($Value) {
    if ($null -eq $Value) { return 'missing' }
    if (@($Value).Count -gt 1) { return 'multiple' }
    if ([string]::IsNullOrWhiteSpace([string]$Value)) { return 'empty' }
    if ([string]$Value -eq 'NotConfigured') { return 'not_configured' }
    if ([string]$Value -eq 'Any') { return 'any' }
    return 'value'
}

function Test-IisInactiveProfile($Rule, [string[]]$ActiveProfiles) {
    if ($null -eq $Rule.CimInstanceProperties) { return $false }
    $mask = $Rule.CimInstanceProperties['Profiles'].Value
    if ($mask -isnot [uint16] -or $mask -gt 7 -or !$ActiveProfiles.Count) { return $false }
    # MSFT_NetFirewallRule.Profiles uses zero for Any and one bit per network profile.
    $bits = [ordered]@{Domain=1; Private=2; Public=4}
    $scope = @(foreach ($name in $bits.Keys) { if (!$mask -or ($mask -band $bits[$name])) { $name } })
    $projected = @(([string]$Rule.Profile) -split ',\s*' | Sort-Object -Unique)
    if ([string]$Rule.Profile -eq 'Any') { $projected = @($bits.Keys) }
    return (($scope -join ',') -eq ($projected -join ',') -and
        !@($ActiveProfiles | Where-Object { $_ -notin $scope }).Count -and
        @($scope | Where-Object { $_ -notin $ActiveProfiles }).Count -gt 0)
}

function Get-IisTunnelStatus($Rule, [string[]]$ActiveProfiles) {
    $properties = $Rule.CimInstanceProperties
    if ($null -eq $properties) { return 'unmeasured' }
    $primary = $properties['PrimaryStatus'].Value
    $reasons = $properties['EnforcementStatus'].Value
    # NetSecurity projects CIM status 2 as Inactive. Only reason 8 proves an empty local port set.
    if ($primary -isnot [uint16] -or $primary -ne 2 -or [string]$Rule.PrimaryStatus -ne 'Inactive') {
        return 'not_inactive'
    }
    if ($reasons -isnot [uint16[]]) { return 'inactive_ambiguous' }
    # MS-FASP 2.2.27 reports reasons for the rule without assigning positions to profiles.
    if ($reasons.Length -eq 2 -and $reasons -contains 5 -and $reasons -contains 8 -and
        [string]$properties['EnforcementStatus'].CimType -eq 'UInt16Array' -and
        (Test-IisInactiveProfile $Rule $ActiveProfiles)) { return 'no_local_port_with_inactive_profile' }
    if ($reasons.Length -ne 1) { return 'inactive_ambiguous' }
    if ($reasons[0] -eq 8) { return 'no_local_port' }
    if ($reasons[0] -le 23) { return "inactive_reason_$($reasons[0])" }
    return 'inactive_other'
}

function Get-IisEnforcementEvidence($Rule, $ActiveProfiles) {
    $properties = $Rule.CimInstanceProperties
    $primary = $field = $null
    if ($null -ne $properties) {
        $primary = $properties['PrimaryStatus'].Value
        $field = $properties['EnforcementStatus']
    }
    $raw = $field.Value
    $profiles = @(([string]$Rule.Profile) -split ',\s*' | Sort-Object -Unique)
    if ($profiles.Count -eq 1 -and $profiles[0] -eq 'Any') { $profiles = @('Domain','Private','Public') }
    if (@($profiles | Where-Object { $_ -notin @('Domain','Private','Public') }).Count) { $profiles = @() }
    $proof = [ordered]@{
        primary = if ($primary -is [uint16] -and $primary -le 3) { [int]$primary } else { $null }
        field = if ($null -eq $field) { 'absent' } elseif ([string]$field.CimType -eq 'UInt16Array') { 'uint16_array' } else { 'other' }
        shape = 'other'; count = $null; codes = @()
        rule_profiles = $profiles; active_profiles = @($ActiveProfiles)
    }
    # MS-FASP 2.2.28 bounds the native vector at 100 and does not assign reasons to profiles by index.
    if ($null -eq $field) { $proof.shape = 'absent' }
    elseif ($null -eq $raw) { $proof.shape = 'null' }
    elseif ($raw -is [uint16[]]) {
        $proof.count = $raw.Length
        if ($raw.Length -gt 100) { $proof.shape = 'oversized' }
        else {
            $proof.shape = 'vector'
            $proof.codes = @(foreach ($code in $raw) { if ($code -le 24) { [int]$code } else { -1 } })
        }
    }
    return $proof
}

function Read-IisFirewall($Sites, [switch]$BeforeApply, [System.Collections.IDictionary]$Diagnostic) {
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
    $unverifiedProfiles = @{}
    $unboundTunnels = 0
    $inactiveProfileTunnels = 0
    $refusedTunnels = @()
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
        $failed = [ordered]@{}
        $paired = $false
        if ($rule.PolicyStoreSourceType -notin @('Local','GroupPolicy','Generated','Hardcoded')) {
            $failed.origin = Get-IisFilterShape $rule.PolicyStoreSourceType
        }
        if ($rule.PrimaryStatus -ne 'OK') {
            $status = if ($tunnel) { Get-IisTunnelStatus $rule $active } else { Get-IisFilterShape $rule.PrimaryStatus }
            if ($tunnel -and $status -eq 'no_local_port_with_inactive_profile') {
                $paired = $true
                $inactiveProfileTunnels++
            }
            elseif ($tunnel -and $status -eq 'no_local_port') { $unboundTunnels++ }
            else { $failed.status = $status }
        }
        if ($rule.Action -ne 'Allow') { $failed.action = Get-IisFilterShape $rule.Action }
        if ($filter.Protocol -notin @('TCP','6')) { $failed.protocol = Get-IisFilterShape $filter.Protocol }
        if (!$tunnel -and [string]$filter.LocalPort -notmatch '^\d+$') { $failed.local_port = Get-IisFilterShape $filter.LocalPort }
        if ([string]$filter.RemotePort -ne 'Any') { $failed.remote_port = Get-IisFilterShape $filter.RemotePort }
        if ([string]$address.LocalAddress -ne 'Any') { $failed.local_address = Get-IisFilterShape $address.LocalAddress }
        if (!$address.RemoteAddress) { $failed.remote_address = Get-IisFilterShape $address.RemoteAddress }
        if ($app.Package -and $app.Package -ne 'Any') { $failed.package = Get-IisFilterShape $app.Package }
        if ($rule.EdgeTraversalPolicy -ne 'Block') { $failed.edge = Get-IisFilterShape $rule.EdgeTraversalPolicy }
        if ($rule.Platform -and [string]$rule.Platform -ne 'Any') { $failed.platform = Get-IisFilterShape $rule.Platform }
        if ($rule.PolicyAppId) { $failed.app_id = Get-IisFilterShape $rule.PolicyAppId }
        if ($rule.RemoteDynamicKeywordAddresses) { $failed.dynamic = Get-IisFilterShape $rule.RemoteDynamicKeywordAddresses }
        if ([string]$interface.InterfaceAlias -ne 'Any') { $failed.interface = Get-IisFilterShape $interface.InterfaceAlias }
        if ([string]$kind.InterfaceType -ne 'Any') { $failed.interface_type = Get-IisFilterShape $kind.InterfaceType }
        if ($security.Authentication -ne 'NotRequired') { $failed.authentication = Get-IisFilterShape $security.Authentication }
        if ($security.Encryption -ne 'NotRequired') { $failed.encryption = Get-IisFilterShape $security.Encryption }
        if ([string]$security.OverrideBlockRules -ne 'False') { $failed.override_block = Get-IisFilterShape $security.OverrideBlockRules }
        if ($security.LocalUser -ne 'Any') { $failed.local_user = Get-IisFilterShape $security.LocalUser }
        if ($security.RemoteUser -ne 'Any') { $failed.remote_user = Get-IisFilterShape $security.RemoteUser }
        if ($security.RemoteMachine -ne 'Any') { $failed.remote_machine = Get-IisFilterShape $security.RemoteMachine }
        if ($failed.Count) {
            if ($null -ne $Diagnostic) {
                $Diagnostic.rejected = $failed
                $Diagnostic.port_kind = if ($tunnel) { 'tunnel' }
                    elseif (@($filter.LocalPort).Count -gt 1) { 'multiple' }
                    elseif ([string]$filter.LocalPort -match '^\d+$') { 'numeric' }
                    elseif ([string]$filter.LocalPort -match '^\d+-\d+$') { 'range' }
                    elseif ([string]$filter.LocalPort -eq 'Any') { 'any' }
                    else { 'symbolic' }
            }
            if (!$tunnel -or $null -eq $Diagnostic -or !$failed.status -or $failed.Count -ne 1 -or $refusedTunnels.Count -ge 32) {
                throw 'IIS firewall has a blocking or unsupported rule'
            }
            # Complete the independent numeric check for diagnostics only. The refusal is unconditional.
            $refusedTunnels += Get-IisEnforcementEvidence $rule $active
            $Diagnostic.enforcement = $refusedTunnels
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
            if ($tunnel) { $tunnelKeys[$key] = $paired -or $tunnelKeys[$key] }
            else {
                $rows[$key] = $entry
                # A missing native mask can be displayed as Any by the NetSecurity formatter.
                if (!(Test-IisInactiveProfile $rule $active)) { $unverifiedProfiles[$key] = $true }
            }
        }
    }
    $missing = @($tunnelKeys.Keys | Where-Object {
        !$rows.ContainsKey($_) -or ($tunnelKeys[$_] -and $unverifiedProfiles.ContainsKey($_))
    })
    if ($refusedTunnels.Count) {
        $Diagnostic.numeric_coverage = !$missing.Count
        throw 'IIS firewall has a blocking or unsupported rule'
    }
    if ($missing.Count) { throw 'IIS cannot prove the scope of an inbound tunnel rule' }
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
    if ($null -ne $Diagnostic -and ($unboundTunnels + $inactiveProfileTunnels)) {
        $Diagnostic.unbound_tunnels = $unboundTunnels + $inactiveProfileTunnels
        if ($inactiveProfileTunnels) { $Diagnostic.inactive_profile_tunnels = $inactiveProfileTunnels }
    }
    return [ordered]@{active_profiles=$active; rules=@($rows.Keys | Sort-Object | ForEach-Object { $rows[$_] })}
}

function Assert-IisListener([int]$Port) {
    $listeners = @(Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction Stop)
    if (!$listeners.Count -or @($listeners | Where-Object { $_.OwningProcess -ne 4 }).Count) {
        throw 'An IIS port is not exclusively served by HTTP.sys'
    }
}

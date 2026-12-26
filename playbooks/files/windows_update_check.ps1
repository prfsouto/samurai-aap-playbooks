param(
    [ValidateSet('default', 'managed_server', 'windows_update')][string]$ServerSelection,
    [string[]]$Categories,
    [string[]]$ExcludeKB
)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$report = @{
    status = 'incomplete'
    reason = 'host_unobserved'
    hresult = $null
    selection = $ServerSelection
}
try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -Property CSName,Caption,Version,OSArchitecture,ProductType
    $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $report.computer = $os.CSName
    $report.host = @{
        product = $os.Caption
        version = $os.Version
        architecture = $os.OSArchitecture
        build = $cv.CurrentBuild
        ubr = $cv.UBR
        installation_type = $cv.InstallationType
    }
    if ($os.ProductType -notin @(2, 3)) { return }

    $report.status = 'unavailable'
    $report.reason = 'search_failed'
    $report.reboot_required = (New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    $searcher.ServerSelection = @{default = 0; managed_server = 1; windows_update = 2}[$ServerSelection]
    $searcher.Online = $true
    $search = $searcher.Search('IsInstalled = 0')
    if ($search.ResultCode -eq 5) {
        $report.status = 'cancelled'
        $report.reason = 'search_cancelled'
        return
    }
    if ($search.ResultCode -eq 4) { return }
    $report.status = 'incomplete'
    $report.reason = 'search_partial'
    if ($search.ResultCode -ne 2 -or $null -eq $search.Warnings -or $search.Warnings.Count -ne 0) { return }

    $report.reason = 'incomplete_metadata'
    if ($null -eq $search.Updates) { return }
    $report.update_count = $search.Updates.Count
    if ($report.update_count -gt 512) {
        $report.reason = 'payload_too_large'
        return
    }
    # Keep the category aliases and case-insensitive title/KB exclusion of win_updates.
    $aliases = @{
        CriticalUpdates = 'Critical Updates'; DefinitionUpdates = 'Definition Updates'
        DeveloperKits = 'Developer Kits'; FeaturePacks = 'Feature Packs'
        SecurityUpdates = 'Security Updates'; ServicePacks = 'Service Packs'; UpdateRollups = 'Update Rollups'
    }
    $wanted = @($Categories | ForEach-Object { if ($aliases.ContainsKey($_)) { $aliases[$_] } else { $_ } })
    $report.updates = @(foreach ($update in $search.Updates) {
        $updateCategories = @($update.Categories)
        $kb = @($update.KBArticleIDs)
        $match = !$wanted.Count -or $wanted -contains '*' -or @($updateCategories | Where-Object { $_.Name -in $wanted }).Count -gt 0
        # win_updates adds its KB array to a string before Test-InList applies anchored patterns.
        $filterValue = $update.Title + @($kb | ForEach-Object { "KB$_" })
        foreach ($pattern in $ExcludeKB) {
            if ($filterValue -imatch $pattern) { $match = $false; break }
        }
        @{
            update_id = $update.Identity.UpdateID
            revision_number = $update.Identity.RevisionNumber
            title = $update.Title
            kb_ids = $kb
            categories = @($updateCategories | ForEach-Object { @{id = $_.CategoryID; type = $_.Type} })
            is_driver = $(if ($update.Type -in @(1, 2)) { $update.Type -eq 2 })
            browse_only = $update.BrowseOnly
            is_beta = $update.IsBeta
            is_hidden = $update.IsHidden
            selected = $match -and !$update.IsHidden
        }
    })
    $report.status = 'complete'
    $report.reason = $null
} catch {
    $report.hresult = '0x{0:X8}' -f $_.Exception.GetBaseException().HResult
    if ($report.hresult -eq '0x8024000B') {
        $report.status = 'cancelled'
        $report.reason = 'search_cancelled'
    } elseif ($report.hresult -in @('0x80072EE2','0x80072EE7','0x80072EFD','0x8024402C')) {
        $report.status = 'unavailable'
        $report.reason = 'connection_failed'
    }
} finally {
    $Ansible.Result = $report
}

# Gives each SQL Server instance prepared on the image its own configuration. Setup needs this once per machine.
# An instance that already exists is only read, so a source server never changes.

function Find-SqlSetup {
    $files = @(Get-ChildItem -Path "$env:ProgramFiles\Microsoft SQL Server\160\Setup Bootstrap\SQL*\setup.exe" -ErrorAction SilentlyContinue)
    if ($files.Count -ne 1) { throw 'The SQL Server Setup left by the image was not found' }
    $signature = Get-AuthenticodeSignature -LiteralPath $files[0].FullName
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '(^|, )O=Microsoft Corporation(,|$)') {
        throw 'The SQL Server Setup left by the image has no valid Microsoft signature'
    }
    return $files[0].FullName
}

function Invoke-SqlSetup([string]$Path, [string[]]$Options) {
    return (Start-Process -FilePath $Path -ArgumentList $Options -Wait -PassThru -WindowStyle Hidden).ExitCode
}

function Read-SqlSetupSummary {
    $folder = "$env:ProgramFiles\Microsoft SQL Server\160\Setup Bootstrap\Log"
    $lines = Get-ChildItem -LiteralPath $folder -Filter 'Summary*.txt' -Recurse -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime | Select-Object -Last 1 | Get-Content | Where-Object { $_ -match 'Exit|Final result|Error' }
    return $lines -join ' | '
}

function Complete-SqlInstance([string]$Service) {
    $configured = !(Get-Service -Name $Service -ErrorAction SilentlyContinue)
    if ($configured) {
        $name = $Service -replace '^MSSQL\$'
        $agent = if ($name -eq 'MSSQLSERVER') { 'SQLSERVERAGENT' } else { 'SQLAgent$' + $name }
        # This public key comes in x64\DefaultSetup.ini of the Developer media. Without it Setup selects Evaluation.
        $code = Invoke-SqlSetup (Find-SqlSetup) @(
            '/Q', '/ACTION=CompleteImage', '/IACCEPTSQLSERVERLICENSETERMS', "/INSTANCENAME=$name", "/INSTANCEID=$name",
            '/PID="22222-00000-00000-00000-00000"', "/SQLSVCACCOUNT=`"NT Service\$Service`"",
            "/AGTSVCACCOUNT=`"NT Service\$agent`"", '/SQLSYSADMINACCOUNTS="BUILTIN\Administrators"')
        if ($code -notin 0, 3010) { throw "SQL Server Setup ended with code $code on $Service. $(Read-SqlSetupSummary)" }
    }
    $state = [string](Get-Service -Name $Service).Status
    if ($state -ne 'Running') { throw "The SQL Server service $Service is $state" }
    return @{ service = $Service; state = $state; configured = $configured }
}

function Complete-SqlInstances([string]$InstanceId, [string[]]$Services) {
    try {
        if ((Read-SamuraiInstance).instanceId -cne $InstanceId) { throw 'The SQL Server instances belong to another machine' }
        return @{ instances = @(foreach ($service in $Services) { Complete-SqlInstance $service }) }
    } catch {
        return @{ failure = $_.Exception.Message }
    }
}

$ErrorActionPreference = 'Stop'
$disks = @(Get-Disk)
$physicalDisks = @(Get-CimInstance -ClassName Win32_DiskDrive)
if ($disks.Count -eq 0 -or $physicalDisks.Count -eq 0) {
    throw 'No disk inventory was observed.'
}
if (Compare-Object @($physicalDisks.Index | Sort-Object) @($disks.Number | Sort-Object)) {
    throw 'Disk enumeration is incomplete; dynamic or unsupported storage requires review.'
}
$partitions = @(Get-Partition)
$volumes = @(Get-Volume)
$msrType = 'e3c9e316-0b5c-4db8-817d-f92df00215ae'
$integerTypes = @([byte], [sbyte], [uint16], [int16], [uint32], [int32], [uint64], [int64])
$observed = @(
    foreach ($disk in $disks) {
        if ($disk.IsReadOnly -isnot [bool] -or $disk.IsOffline -isnot [bool]) {
            throw 'Windows disk access mode was not observed.'
        }
        if ([string]::IsNullOrWhiteSpace($disk.Path)) {
            throw 'An observed disk has no native device path.'
        }
        $style = ([string]$disk.PartitionStyle).ToUpperInvariant()
        if ($style -notin 'GPT','MBR','RAW') {
            throw "Unknown Windows partition style (disk $($disk.Number))."
        }
        [pscustomobject]@{
            path = [string]$disk.Path
            serial_number = ([string]$disk.SerialNumber).Trim()
            size = [long]$disk.Size
            number = [int]$disk.Number
            is_read_only = $disk.IsReadOnly
            is_offline = $disk.IsOffline
            partition_style = $style
            bus_type = [string]$disk.BusType
            clustered = [bool]$disk.IsClustered
            partitions = @(
                foreach ($partition in @($partitions | Where-Object DiskNumber -eq $disk.Number)) {
                    $accessPaths = @($partition.AccessPaths | Where-Object { $_ })
                    $location = "disk $($disk.Number), partition $($partition.PartitionNumber)"
                    if ($style -eq 'RAW' -or ($partition.PartitionStyle -and [string]$partition.PartitionStyle -ne $style)) {
                        throw "Partition incompatible with $style style ($location)."
                    }
                    # Prefer the native CIM value over the display name of a PowerShell enum.
                    $native = $partition.CimInstanceProperties
                    $fields = @{}
                    foreach ($field in 'MbrType','GptType','Guid','IsReadOnly') {
                        $property = $partition.PSObject.Properties[$field]
                        if ($null -ne $native -and $null -ne $native[$field]) { $property = $native[$field] }
                        if ($null -ne $property) { $fields[$field] = $property.Value }
                    }
                    if ($style -eq 'GPT') {
                        if ($null -ne $fields.MbrType) {
                            throw "Unexpected MbrType on a GPT partition ($location)."
                        }
                        foreach ($field in 'GptType','Guid') {
                            $value = $fields[$field]
                            $code = [guid]::Empty
                            if (($value -isnot [string] -and $value -isnot [guid]) -or
                                !([guid]::TryParseExact([string]$value, 'B', [ref]$code) -or
                                  [guid]::TryParseExact([string]$value, 'D', [ref]$code)) -or $code -eq [guid]::Empty) {
                                throw "Missing or invalid GPT $field ($location)."
                            }
                            if ($field -eq 'GptType') { $gptType = $code.ToString('D') }
                        }
                        $metadata = $gptType -eq $msrType
                        $description = "GPT $gptType"
                    } else {
                        if ([string]$fields.GptType -or [string]$fields.Guid) {
                            throw "Unexpected GPT type or GUID on an MBR partition ($location)."
                        }
                        $mbrType = $fields.MbrType
                        if ($mbrType -is [enum]) { $mbrType = $mbrType.value__ }
                        if ($null -eq $mbrType -or $mbrType.GetType() -notin $integerTypes -or
                            $mbrType -lt 1 -or $mbrType -gt 255) {
                            throw "Missing or invalid MBR MbrType ($location)."
                        }
                        $metadata = $mbrType -in 0x05,0x0F
                        $description = 'MBR 0x{0:X2}' -f [int]$mbrType
                    }
                    $linkedVolumes = @($volumes | Where-Object { $accessPaths -contains $_.Path })
                    if ($metadata -and ($accessPaths.Count -or $linkedVolumes.Count -or
                        ($partition.DriveLetter -and $partition.DriveLetter -ne [char]0))) {
                        throw "Unexpected mount on $description metadata ($location)."
                    }
                    if (!$fields.ContainsKey('IsReadOnly') -or ($fields.IsReadOnly -isnot [bool] -and
                        !($metadata -and $null -eq $fields.IsReadOnly))) {
                        throw "Windows partition IsReadOnly was not observed for $description ($location)."
                    }
                    $observation = [ordered]@{
                        number = [int]$partition.PartitionNumber
                        is_read_only = $fields.IsReadOnly
                        guid = [string]$fields.Guid
                        size = [long]$partition.Size
                        access_paths = $accessPaths
                        volumes = @(
                            foreach ($volume in $linkedVolumes) {
                                [pscustomobject]@{
                                    path = [string]$volume.Path
                                    type = [string]$volume.FileSystemType
                                    size = [long]$volume.Size
                                }
                            }
                        )
                    }
                    if ($style -eq 'GPT') { $observation.gpt_type = $gptType }
                    else { $observation.mbr_type = [int]$mbrType }
                    [pscustomobject]$observation
                }
            )
        }
    }
)
ConvertTo-Json -InputObject @{ schema_version = 2; disks = $observed } -Depth 8 -Compress

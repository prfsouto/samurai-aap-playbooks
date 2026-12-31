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
$observed = @(
    foreach ($disk in $disks) {
        if ($disk.IsReadOnly -isnot [bool] -or $disk.IsOffline -isnot [bool]) {
            throw 'Windows disk access mode was not observed.'
        }
        if ([string]::IsNullOrWhiteSpace($disk.Path)) {
            throw 'An observed disk has no native device path.'
        }
        [pscustomobject]@{
            path = [string]$disk.Path
            serial_number = ([string]$disk.SerialNumber).Trim()
            size = [long]$disk.Size
            number = [int]$disk.Number
            is_read_only = $disk.IsReadOnly
            is_offline = $disk.IsOffline
            partition_style = [string]$disk.PartitionStyle
            bus_type = [string]$disk.BusType
            clustered = [bool]$disk.IsClustered
            partitions = @(
                foreach ($partition in @($partitions | Where-Object DiskNumber -eq $disk.Number)) {
                    $accessPaths = @($partition.AccessPaths | Where-Object { $_ })
                    $location = "disk $($disk.Number), partition $($partition.PartitionNumber)"
                    $reserved = ([string]$partition.GptType).Trim('{}') -eq $msrType
                    if ($reserved -and ($disk.PartitionStyle -ne 'GPT' -or $accessPaths.Count -or
                        ($partition.DriveLetter -and $partition.DriveLetter -ne [char]0))) {
                        throw "Invalid Microsoft reserved partition ($location)."
                    }
                    if ($partition.IsReadOnly -isnot [bool] -and !($reserved -and $null -eq $partition.IsReadOnly)) {
                        throw "Windows partition access mode was not observed ($location)."
                    }
                    $observation = [ordered]@{
                        number = [int]$partition.PartitionNumber
                        is_read_only = $partition.IsReadOnly
                        guid = [string]$partition.Guid
                        size = [long]$partition.Size
                        access_paths = $accessPaths
                        volumes = @(
                            foreach ($volume in @($volumes | Where-Object { $accessPaths -contains $_.Path })) {
                                [pscustomobject]@{
                                    path = [string]$volume.Path
                                    type = [string]$volume.FileSystemType
                                    size = [long]$volume.Size
                                }
                            }
                        )
                    }
                    if ($reserved) { $observation.gpt_type = $msrType }
                    [pscustomobject]$observation
                }
            )
        }
    }
)
ConvertTo-Json -InputObject @{ schema_version = 2; disks = $observed } -Depth 8 -Compress

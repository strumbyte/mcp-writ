$ErrorActionPreference = 'Stop'
$encoding = [Text.UTF8Encoding]::new($false)
$inputStream = [IO.StreamReader]::new($lease,$encoding)
$outputStream = [IO.StreamWriter]::new($lease,$encoding)
$settings = ConvertFrom-Json -InputObject $inputStream.ReadLine()
$pipeName = $settings.pipe
$daemon = $settings.daemon
$unit = $settings.name
$token = $settings.token
$id = $null
$submitted = $false

function Open-Origin {
    $connection = [WritDockerPipe]::new($pipeName)
    try {
        $reply = $connection.Request('GET', '/info', '', 5)
        $info = ConvertFrom-Json -InputObject $reply
        if ($connection.Status -ne 200 -or $info.ID -cne $daemon -or $info.OSType -cne 'windows') {
            throw 'Original Windows Docker daemon did not answer'
        }
        return @{ Pipe = $connection; Info = $info }
    } catch {
        $connection.Dispose()
        throw
    }
}
function Signal-Parent([string] $message) {
    # A vanished frontend must still enter the cleanup below.
    try { $outputStream.WriteLine($message); $outputStream.Flush() } catch {}
}
function Owned-Id($record, [bool]$checkName) {
    if ($record.Id -cnotmatch '^[a-f0-9]{64}$' -or
        $record.Config.Labels.'org.mcp-writ.launch' -cne $token -or
        ($checkName -and $record.Name -cne ('/' + $unit))) { throw 'Docker container ownership did not match' }
    return $record.Id
}

# No create is possible until all the original directory and executable
# handles have been duplicated and the sender has received our acknowledgement.
Signal-Parent 'R'
$request = $inputStream.ReadLine()
if ([string]::IsNullOrEmpty($request)) { exit 0 }
try {
    $spec = ConvertFrom-Json -InputObject $request
    $origin = Open-Origin
    try {
        $api = $origin.Pipe
        $query = '/images/' + [Uri]::EscapeDataString($spec.image) + '/json'
        $bytes = $api.Request('GET', $query, '', 10)
        if ($api.Status -ne 200) { throw 'Authorized Docker image is unavailable' }
        $image = ConvertFrom-Json -InputObject $bytes
        if ($image.Id -cnotmatch '^sha256:[a-f0-9]{64}$' -or $image.Os -cne 'windows' -or
            $image.Architecture -cne 'amd64' -or $image.OsVersion -cne $spec.version) { throw 'Authorized Windows image changed' }
        $guest = [version]::Parse($image.OsVersion)
        $hostVersion = [version]::Parse($origin.Info.OSVersion)
        if ([version]::new($guest.Major,$guest.Minor,$guest.Build) -gt
            [version]::new($hostVersion.Major,$hostVersion.Minor,$hostVersion.Build)) { throw 'Guest build is newer than host' }
        if ($spec.image -cmatch '@(sha256:[a-f0-9]{64})$') {
            $digest = $Matches[1]
            if ($spec.digest -and $spec.digest -cne $digest) { throw 'Authorized descriptor differs from image reference' }
            if (@($image.RepoDigests | Where-Object { $_.EndsWith('@' + $digest,[StringComparison]::Ordinal) }).Count -eq 0) {
                throw 'Authorized repository digest changed'
            }
        } elseif ($spec.digest -or ($image.Id -cne $spec.image -and $image.Id.Substring(7) -cne $spec.image)) {
            throw 'Authorized image ID changed'
        }
        $spec.config.Image = $image.Id
        $json = ConvertTo-Json -InputObject $spec.config -Depth 12 -Compress
        $path = '/containers/create?name=' + [Uri]::EscapeDataString($unit)
        # After entering the write, even a disconnected client and no cidfile
        # cannot establish that the daemon did not receive the request.
        $submitted = $true
        $reply = $api.Request('POST', $path, $json, 60)
        if ($api.Status -ne 201) {
            if ($api.Status -in @(400,403,404,409)) { $submitted = $false }
            throw ('Docker create returned ' + $api.Status)
        }
        $candidate = (ConvertFrom-Json -InputObject $reply).Id
        if ($candidate -cnotmatch '^[a-f0-9]{64}$') { throw 'Invalid Docker create response' }
        $id = $candidate
        $record = ConvertFrom-Json -InputObject ($api.Request('GET', ('/containers/' + $id + '/json'), '', 10))
        if ($api.Status -ne 200 -or (Owned-Id $record $true) -cne $id -or
            $record.Image -cne $image.Id) { throw 'Created unit did not match authorized Hyper-V launch' }
    } finally { $origin.Pipe.Dispose() }
    Signal-Parent ('C ' + $id + ' ' + $record.HostConfig.Isolation)
    # An explicit stop and frontend EOF both close the lease.
    $null = $inputStream.ReadLine()
} catch {
    $detail = $_.Exception.Message.Replace([char]13,' ').Replace([char]10,' ')
    if (-not $submitted) { Signal-Parent ('F ' + $detail); exit 0 }
    Signal-Parent ('U ' + $detail)
}

while ($true) {
    try {
        $origin = Open-Origin
        try {
            $api = $origin.Pipe
            $lookup = if ($id) { $id } else { [Uri]::EscapeDataString($unit) }
            $reply = $api.Request('GET', ('/containers/' + $lookup + '/json'), '', 5)
            if ($api.Status -eq 404 -and $id) { exit 0 }
            if ($api.Status -eq 200) {
                $owned = Owned-Id (ConvertFrom-Json -InputObject $reply) (-not $id)
                if ($id -and $id -cne $owned) { throw 'Owned container ID changed' }
                $id = $owned
                $null = $api.Request('DELETE', ('/containers/' + $id + '?force=1&v=1'), '', 10)
                if ($api.Status -eq 204 -or $api.Status -eq 404) {
                    $null = $api.Request('GET', ('/containers/' + $id + '/json'), '', 5)
                    if ($api.Status -eq 404) { exit 0 }
                }
            }
        } finally { $origin.Pipe.Dispose() }
    } catch {
        # A failed transport or mismatched owner supplies no removal proof.
    }
    [Threading.Thread]::Sleep(500)
}

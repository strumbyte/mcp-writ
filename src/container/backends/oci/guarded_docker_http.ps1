# A new authenticated action uses one Windows pipe instance throughout. This
# transport never redirects, retries a request, or reconnects under the same
# WritDockerPipe object. All Docker Engine API targets are fixed by the owner.
class WritDockerPipe : System.IDisposable {
    [IO.Pipes.NamedPipeClientStream] $Stream
    [IO.StreamReader] $Reader
    [int] $Status
    WritDockerPipe([string]$name) {
        $this.Stream = [IO.Pipes.NamedPipeClientStream]::new('.', $name,
            [IO.Pipes.PipeDirection]::InOut, [IO.Pipes.PipeOptions]::Asynchronous)
        try {
            $this.Stream.Connect(3000)
            $this.Reader = [IO.StreamReader]::new($this.Stream, [Text.Encoding]::GetEncoding(28591), $false, 4096, $true)
        } catch {
            $this.Stream.Dispose()
            throw
        }
    }
    [void] Dispose() {
        if ($this.Reader) { $this.Reader.Dispose() }
        $this.Stream.Dispose()
    }
    static [void] Wait([Threading.Tasks.Task]$operation, [datetime]$end) {
        $remaining = [int][Math]::Max(0, ($end - [datetime]::UtcNow).TotalMilliseconds)
        if (-not $operation.Wait($remaining)) { throw 'Docker API response timed out' }
    }
    [string] Line([datetime]$end) {
        $operation = $this.Reader.ReadLineAsync()
        [WritDockerPipe]::Wait($operation, $end)
        if ($null -eq $operation.Result -or $operation.Result.Length -gt 16384) { throw 'Invalid Docker HTTP header' }
        return $operation.Result
    }
    [void] ReadBytes([Text.StringBuilder]$body,[int]$length,[datetime]$end) {
        if ($length -lt 0 -or $length -gt (4194304 - $body.Length)) { throw 'Docker response exceeds limit' }
        $buf = [char[]]::new(4096)
        while ($length -gt 0) {
            $operation = $this.Reader.ReadAsync($buf, 0, [Math]::Min($length, $buf.Length))
            [WritDockerPipe]::Wait($operation,$end)
            $read = $operation.Result
            if ($read -le 0) { throw 'Docker closed its response' }
            $null = $body.Append($buf,0,$read)
            $length -= $read
        }
    }
    [string] Request([string]$method,[string]$path,[string]$json,[int]$seconds) {
        $end = [datetime]::UtcNow.AddSeconds($seconds)
        $data = [Text.Encoding]::UTF8.GetBytes($json)
        $crlf = [string][char]13 + [char]10
        $head = (@($method + ' /v1.44' + $path + ' HTTP/1.1'
             'Host: docker'
             'Connection: keep-alive'
             'Content-Type: application/json'
             ('Content-Length: ' + $data.Length)
             ''
             '') -join $crlf)
        $bytes = [Text.Encoding]::ASCII.GetBytes($head)
        [WritDockerPipe]::Wait($this.Stream.WriteAsync($bytes,0,$bytes.Length),$end)
        if ($data.Length) { [WritDockerPipe]::Wait($this.Stream.WriteAsync($data,0,$data.Length),$end) }
        $first = $this.Line($end)
        if ($first -cnotmatch '^HTTP/1\.1 ([0-9]{3})( |$)') { throw 'Invalid Docker HTTP status' }
        $this.Status = [int]$Matches[1]
        $length = -1
        $chunked = $false
        for ($i = 0; ; $i++) {
            $header = $this.Line($end)
            if ($header.Length -eq 0) { break }
            if ($i -ge 128 -or $header.IndexOf(':') -lt 1) { throw 'Invalid Docker HTTP headers' }
            if ($header -match '^Content-Length:\s*([0-9]+)\s*$') { $length = [int]$Matches[1] }
            if ($header -match '^Transfer-Encoding:\s*(.+?)\s*$') {
                if ($Matches[1] -ine 'chunked') { throw 'Unsupported Docker response encoding' }
                $chunked = $true
            }
        }
        if ($this.Status -in @(204,304)) { return '' }
        $body = [Text.StringBuilder]::new()
        if ($chunked -and $length -lt 0) {
            while ($true) {
                $line = $this.Line($end)
                $count = [Convert]::ToInt32($line.Split(';')[0],16)
                if ($count -eq 0) {
                    for ($i=0; $this.Line($end).Length; $i++) {
                        if ($i -ge 128) { throw 'Too many Docker trailers' }
                    }
                    break
                }
                $this.ReadBytes($body,$count,$end)
                if ($this.Line($end).Length) { throw 'Invalid Docker HTTP chunk' }
            }
        } elseif (-not $chunked -and $length -ge 0) {
            $this.ReadBytes($body,$length,$end)
        } else { throw 'Missing Docker response framing' }
        $raw = [Text.Encoding]::GetEncoding(28591).GetBytes($body.ToString())
        return [Text.Encoding]::UTF8.GetString($raw)
    }
}

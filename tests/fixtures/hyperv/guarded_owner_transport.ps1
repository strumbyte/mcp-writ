# In-memory Engine API model. Each constructed object represents one connected
# pipe and keeps the origin selected at its creation for every request.
class WritDockerPipe : System.IDisposable {
    [string] $Root
    [string] $Origin
    [string] $Connection
    [int] $Status
    WritDockerPipe([string]$model) {
        $this.Root = $model
        $this.Origin = [IO.File]::ReadAllText([IO.Path]::Combine($model,'origin'))
        $this.Connection = [guid]::NewGuid().ToString('N')
    }
    [void] Dispose() {}
    [bool] Exists([string]$name) {
        return [IO.File]::Exists([IO.Path]::Combine($this.Root,$name))
    }
    [void] Mark([string]$name) {
        [IO.File]::WriteAllText([IO.Path]::Combine($this.Root,$name),'')
    }
    [string] Request([string]$method,[string]$path,[string]$body,[int]$timeout) {
        [IO.File]::AppendAllText([IO.Path]::Combine($this.Root,'calls'),
            $this.Connection + ' ' + $this.Origin + ' ' + $method + ' ' + $path + [Environment]::NewLine)
        $image = 'sha256:' + ('a' * 64)
        $unit = 'b' * 64
        $this.Status = 200
        if ($path -ceq '/info') {
            if ($this.Origin -ceq 'B') { $this.Mark('saw-B') }
            return (ConvertTo-Json -Compress @{ID=$this.Origin; OSType='windows'; OSVersion='10.0.26300'})
        }
        if ($path.StartsWith('/images/')) {
            return (ConvertTo-Json -Compress @{Id=$image;Os='windows';Architecture='amd64';OsVersion='10.0.26100'})
        }
        if ($method -ceq 'POST') {
            $cfg = ConvertFrom-Json -InputObject $body
            if ($cfg.Image -cne $image -or $cfg.Labels.'org.mcp-writ.launch' -cne 'test-token' -or
                $cfg.HostConfig.Isolation -cne 'hyperv' -or -not $cfg.HostConfig.AutoRemove -or
                $cfg.Entrypoint[0] -cne 'C:/mcp-secure/mcp-secure-runner.exe' -or
                'MCP_WRIT_FAIL_ON=' -cnotin $cfg.Env) { throw 'model received unexpected launch options' }
            $this.Mark('submitted')
            if ($this.Exists('held-reply')) {
                $deadline = [datetime]::UtcNow.AddSeconds(45)
                while (-not $this.Exists('release-reply') -and [datetime]::UtcNow -lt $deadline) {
                    [Threading.Thread]::Sleep(10)
                }
            }
            if ($this.Exists('lost-reply')) { throw 'response unavailable after submit' }
            $this.Mark('published')
            $this.Status = 201
            return (ConvertTo-Json -Compress @{Id=$unit})
        }
        if ($method -ceq 'DELETE') {
            if ($path -cne ('/containers/' + $unit + '?force=1&v=1')) { throw 'removal did not use immutable ID' }
            $this.Mark('removed')
            $this.Status = 204
            return ''
        }
        $this.Mark('inspected')
        if ($this.Origin -cne 'A' -or -not $this.Exists('published') -or $this.Exists('removed')) {
            $this.Status = 404
            return '{}'
        }
        $token = if ($this.Exists('other-label')) { $this.Mark('saw-other-label'); 'other-token' } else {'test-token'}
        $name = if ($this.Exists('renamed')) {'renamed-unit'} else {'mcp-writ-guard-test'}
        return (ConvertTo-Json -Compress -Depth 6 @{Id=$unit; Image=$image; Name=('/'+$name);
            Config=@{Labels=@{'org.mcp-writ.launch'=$token}}; HostConfig=@{Isolation='hyperv'}})
    }
}

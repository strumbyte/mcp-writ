# Each line that this prints is "ok" or "FAIL", and a name.
function Check([string]$Name, [scriptblock]$Work) {
    try { $result = & $Work } catch { $result = $_.Exception.GetBaseException().Message }
    if ($result -is [bool] -and $result) { "ok dotnet $Name" } else { "FAIL dotnet $Name $result" }
}
$handler = [Net.Http.SocketsHttpHandler]::new()
$handler.UseProxy = $false
$client = [Net.Http.HttpClient]::new($handler)
$client.Timeout = [TimeSpan]::FromSeconds(15)
Check 'http' { $client.GetStringAsync('http://api.trial.test/').Result -eq 'hello from api.trial.test' }
Check 'big' { $client.GetByteArrayAsync('http://api.trial.test/big').Result.Length -eq 20480000 }
Check '50 at once' {
    $all = 1..50 | ForEach-Object { $client.GetStringAsync('http://api.trial.test/') }
    [Threading.Tasks.Task]::WaitAll($all)
    @($all | Where-Object Result -ne 'hello from api.trial.test').Count -eq 0
}
Check 'denied' {
    $task = $client.GetStringAsync('http://other.trial.test/')
    try { $task.Wait(); 'it got through' } catch { -not $task.IsCanceled }
}
Check 'a socket that waits' {
    $tcp = [Net.Sockets.TcpClient]::new('mail.trial.test', 25)
    $reader = [IO.StreamReader]::new($tcp.GetStream())
    $reader.ReadLine() -eq '220 ready'
}
Check 'a name, without waiting' {
    "$([Net.Dns]::GetHostAddressesAsync('api.trial.test').Result)".StartsWith('198.1')
}

# Decision table of bridge-supervisor.ps1. No process is started or stopped.
. "$PSScriptRoot\bridge-supervisor.ps1"
$n=0;$bad=0
function Check($label,$a,$do,$ids=''){ $script:n++; $ok=($a.do -eq $do) -and ((@($a.ids) -join ',') -eq $ids); if(-not $ok){$script:bad++}; "$(if($ok){'PASS'}else{'FAIL'}) $label -> $($a.do) $(@($a.ids) -join ',')" }
Check 'user + system, during grace'        (Get-SupervisorAction @(10) @(20) $true 5 999)      'wait'
Check 'user + system: system stops'        (Get-SupervisorAction @(10) @(20) $true 31 999)     'stop' '20'
Check 'two user agents: newest stops'      (Get-SupervisorAction @(10,11) @() $true 31 999)    'stop' '11'
Check 'two user + system'                  (Get-SupervisorAction @(10,11) @(20) $true 31 999)  'stop' '20,11'
Check 'two system agents: one stays'       (Get-SupervisorAction @() @(20,21) $false 31 999)   'stop' '21'
Check 'one user agent'                     (Get-SupervisorAction @(10) @() $true 0 999)        'none'
Check 'no agent, logged on'                (Get-SupervisorAction @() @() $true 0 999)          'start_user'
Check 'user agent just asked for'          (Get-SupervisorAction @() @() $true 0 5)            'wait'
Check 'user agent did not start: backup'   (Get-SupervisorAction @() @() $true 0 20)           'start_system'
Check 'no agent, nobody logged on'         (Get-SupervisorAction @() @() $false 0 999)         'start_system'
Check 'backup running, nobody logged on'   (Get-SupervisorAction @() @(20) $false 0 999)       'none'
Check 'backup running, user logs on'       (Get-SupervisorAction @() @(20) $true 0 999)        'start_user'
Check 'backup running, user try is recent' (Get-SupervisorAction @() @(20) $true 0 30)         'none'
# The real loop, once, on a fake agent (a copy of a harmless Windows program) and a task that does not exist.
$dir=Join-Path $env:TEMP "sup-$PID"; New-Item -ItemType Directory $dir | Out-Null; $exe="$dir\fake_agent_$PID.exe"; Copy-Item "$env:SystemRoot\System32\PING.EXE" $exe
$f=Start-Process $exe -ArgumentList '-n 60 127.0.0.1' -WindowStyle Hidden -PassThru; Start-Sleep 1
powershell -NoProfile -ExecutionPolicy Bypass -File "$PSScriptRoot\bridge-supervisor.ps1" -Exe $exe -UserTask "none-$PID" -Log "$dir\sup.log" -MutexName "Local\sup-$PID" -Once
$t=Get-Content "$dir\sup.log" -Raw; $script:n++; $ok=($t -match 'start pid') -and ($t -notmatch 'error') -and -not $f.HasExited; if(-not $ok){$script:bad++}; "$(if($ok){'PASS'}else{'FAIL'}) one pass of the real loop: no error, single agent kept"; if(-not $ok){ $t }
Stop-Process -Id $f.Id -Force -EA SilentlyContinue; Start-Sleep 1; Remove-Item $dir -Recurse -Force
"$($n-$bad)/$n passed"; exit $bad

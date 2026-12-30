param([string]$Exe,[string]$UserTask='BridgeClientLAN',[string]$Log='C:\ProgramData\OpenBridge\logs\bridge-supervisor.log',[int]$PollS=5,[int]$GraceS=30,[string]$MutexName='Global\OpenBridgeAgentSupervisor',[switch]$Once)
# Runs as SYSTEM. Guarantees that ONE bridge agent runs on this PC.
#  - A user is logged on: the agent of the user session (it can show windows and take screenshots).
#  - Nobody is logged on, or the user agent cannot start: a SYSTEM agent, as a backup.
# Two agents with the same id evict each other and lose the command in progress.

# Pure decision, so that it can be tested without processes.
# $User / $Sys: process ids, oldest first. $DupS: seconds since a duplicate was first seen.
function Get-SupervisorAction([int[]]$User,[int[]]$Sys,[bool]$LoggedOn,[int]$DupS,[int]$SinceUserTryS,[int]$GraceS=30){
  $u=@($User | ? { $_ }); $s=@($Sys | ? { $_ })
  if($u.Count + $s.Count -gt 1){
    # A self-upgrade runs two agents for a short time: wait before acting.
    if($DupS -lt $GraceS){ return @{do='wait'} }
    if($u.Count){ return @{do='stop';ids=@($s)+@($u | select -Skip 1)} }
    return @{do='stop';ids=@($s | select -Skip 1)} }
  if($u.Count -eq 1){ return @{do='none'} }
  if($LoggedOn -and $SinceUserTryS -ge 60){ return @{do='start_user'} }
  if($s.Count -eq 1){ return @{do='none'} }
  if($LoggedOn -and $SinceUserTryS -lt 15){ return @{do='wait'} }
  return @{do='start_system'} }
if($MyInvocation.InvocationName -eq '.'){ return }

function Log($m){ try{ if((Test-Path $Log) -and (Get-Item $Log).Length -gt 1MB){ Move-Item $Log "$Log.1" -Force }; "$(Get-Date -f s) $m" | Add-Content $Log -Encoding UTF8 }catch{} }
New-Item -ItemType Directory -Force (Split-Path $Log) | Out-Null
$created=$false; $mutex=New-Object Threading.Mutex($true,$MutexName,[ref]$created); if(-not $created){ exit 0 }
Log "start pid=$PID exe=$Exe"; $dupSince=$null; $lastTry=[datetime]::MinValue; $name=Split-Path $Exe -Leaf
while($true){
  try{
    $p=@(Get-Process ($name -replace '\.exe$','') -EA SilentlyContinue | ? { $_.Path -eq $Exe } | sort StartTime)
    $u=@($p | ? SessionId -ne 0 | % Id); $s=@($p | ? SessionId -eq 0 | % Id)
    $on=@(Get-Process explorer -EA SilentlyContinue | ? SessionId -ne 0).Count -gt 0
    if($p.Count -gt 1){ if(-not $dupSince){ $dupSince=Get-Date } } else { $dupSince=$null }
    $dup=if($dupSince){ [int]((Get-Date)-$dupSince).TotalSeconds } else { 0 }
    $since=[int][math]::Min([double]86400,((Get-Date)-$lastTry).TotalSeconds)
    $a=Get-SupervisorAction $u $s $on $dup $since $GraceS
    switch($a.do){
      'stop' { foreach($i in $a.ids){ Log "duplicate: stop pid=$i (user=$($u -join ',') system=$($s -join ','))"; Stop-Process -Id $i -Force -EA SilentlyContinue } }
      'start_user' { $lastTry=Get-Date; Log "start user agent"; Start-ScheduledTask $UserTask }
      'start_system' { Log 'start system agent (backup)'; Start-Process $Exe -ArgumentList '--require-sealed' -WorkingDirectory (Split-Path $Exe) } }
  }catch{ Log "error: $($_.Exception.Message)" }
  if($Once){ break }; Start-Sleep $PollS }

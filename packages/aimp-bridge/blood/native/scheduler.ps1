# Windows Task Scheduler adapter, embedded into the native executable.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
function Find-AimpTask {
  try { Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction Stop }
  catch { if ($_.FullyQualifiedErrorId -notlike 'CmdletizationQuery_NotFound*') { throw } }
}
$t = Find-AimpTask
if ($action -eq 'status') {
  if ($t) { $t.State.ToString() } else { 'Absent' }
  exit
}
if ($action -eq 'snapshot') {
  if ($t) {
    $xml = Export-ScheduledTask -TaskName $name -TaskPath '\'
    [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($xml))
  }
  exit
}
if ($action -eq 'remove') {
  if ($t) {
    Stop-ScheduledTask -InputObject $t
    Unregister-ScheduledTask -InputObject $t -Confirm:$false
    if (Find-AimpTask) { throw 'Task is still installed' }
  }
  exit
}
if ($action -eq 'restore') {
  $xml = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::In.ReadToEnd().Trim()))
  if ($t) { Stop-ScheduledTask -InputObject $t }
  Register-ScheduledTask -TaskName $name -TaskPath '\' -Xml $xml -Force | Out-Null
} elseif ($action -eq 'install') {
  $user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
  $a = New-ScheduledTaskAction -Execute $exe -Argument $arguments -WorkingDirectory $data
  if ($startup -eq 'boot') {
    $p = New-ScheduledTaskPrincipal -UserId $user -LogonType S4U -RunLevel Limited
    $g = New-ScheduledTaskTrigger -AtStartup
  } else {
    $p = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
    $g = New-ScheduledTaskTrigger -AtLogOn -User $user
  }
  $triggers = @($g)
  $start = (Get-Date).AddMinutes(1)
  if (!$end -or $start.ToUniversalTime() -lt [DateTimeOffset]::Parse($end).UtcDateTime) {
    $watch = New-ScheduledTaskTrigger -Once -At $start -RepetitionInterval (New-TimeSpan -Minutes 1)
    if ($end) { $watch.EndBoundary = $end }
    $triggers += $watch
  }
  $s = New-ScheduledTaskSettingsSet -StartWhenAvailable -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
  if ($t) { Stop-ScheduledTask -InputObject $t }
  Register-ScheduledTask -TaskName $name -TaskPath '\' -Action $a -Settings $s -Trigger $triggers -Principal $p -Force | Out-Null
} else { throw 'Unknown service action' }
Start-ScheduledTask -TaskName $name -TaskPath '\'

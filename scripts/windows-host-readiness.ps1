# Read-only Windows readiness observation. Does not install, start,
# terminate, unregister, convert or change any WSL distribution.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') {
    throw 'Windows host required'
}
$report = [ordered]@{
    schemaVersion = 1
    readOnly = $true
    windowsBuild = $null
    architecture = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    wslExecutablePresent = $false
    wslVersionCommandSucceeded = $false
    distributionListObserved = $false
    dedicatedDistributionPresent = $false
    wsl2Verified = $false
    engineVerified = $false
    deploymentAuthorized = $false
}
try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -Property BuildNumber -ErrorAction Stop
    $number = 0
    if ([int]::TryParse([string]$os.BuildNumber, [ref]$number) -and $number -gt 0) {
        $report.windowsBuild = $number
    }
} catch {
    # Unknown build remains null, never inferred.
}
$wsl = Join-Path ([Environment]::GetFolderPath('System')) 'wsl.exe'
if ([System.IO.File]::Exists($wsl)) {
    $report.wslExecutablePresent = $true
    function Invoke-ReadOnlyWsl {
        param([ValidateSet('--version', '--list --quiet')][string]$Argument)
        $start = New-Object System.Diagnostics.ProcessStartInfo
        $start.FileName = $wsl
        $start.Arguments = $Argument
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        $process = New-Object System.Diagnostics.Process
        $process.StartInfo = $start
        try {
            if (-not $process.Start()) { return $null }
            $stdout = $process.StandardOutput.ReadToEndAsync()
            $stderr = $process.StandardError.ReadToEndAsync()
            if (-not $process.WaitForExit(5000)) {
                $process.Kill()
                [void]$process.WaitForExit(2000)
                return $null
            }
            if (-not $stdout.Wait(1000) -or -not $stderr.Wait(1000)) { return $null }
            if ($process.ExitCode -ne 0 -or $stdout.Result.Length -gt 65536 -or $stderr.Result.Length -gt 65536) {
                return $null
            }
            # The fixed WSL command may emit UTF-16 through a pipe; remove NULs.
            return [pscustomobject]@{ Output = $stdout.Result.Replace([string][char]0, '') }
        } catch {
            return $null
        } finally {
            $process.Dispose()
        }
    }
    $version = Invoke-ReadOnlyWsl '--version'
    $report.wslVersionCommandSucceeded = $null -ne $version -and -not [string]::IsNullOrWhiteSpace($version.Output)
    if ($report.wslVersionCommandSucceeded) {
        $list = Invoke-ReadOnlyWsl '--list --quiet'
        if ($null -ne $list) {
            $report.distributionListObserved = $true
            # No distribution names or diagnostic strings leave the probe.
            foreach ($line in ($list.Output -split "\r?\n")) {
                if ($line.Trim() -ceq 'GoreeCloud-Containers') {
                    $report.dedicatedDistributionPresent = $true
                }
            }
        }
    }
}
$report | ConvertTo-Json -Compress

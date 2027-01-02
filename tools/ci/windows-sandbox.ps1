# SPDX-License-Identifier: GPL-3.0-or-later
# For the disposable Windows GitHub Actions job only. No profile, tunnel,
# local credentials, service start, antivirus changes or external probes.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$repo = 'umut720s/aura-split-tr'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or
    $env:RUNNER_OS -ne 'Windows' -or $env:RUNNER_ARCH -ne 'X64' -or
    $env:GITHUB_REPOSITORY -ne $repo -or $env:AURA_CI_SANDBOX -ne $repo -or
    $env:GITHUB_EVENT_NAME -notin @('push', 'pull_request') -or
    $env:GITHUB_ACTOR -match '\[bot\]$' -or -not $env:RUNNER_TEMP) {
    throw 'Refusing to run outside trusted GitHub-hosted Windows CI.'
}
if ($env:GITHUB_EVENT_NAME -eq 'pull_request') {
    $event = Get-Content -LiteralPath $env:GITHUB_EVENT_PATH -Raw | ConvertFrom-Json
    if ($event.pull_request.head.repo.full_name -ne $repo -or $event.pull_request.user.login -match '\[bot\]$') {
        throw 'Refusing a fork or bot pull request.'
    }
} elseif ($env:GITHUB_REF -ne 'refs/heads/main') {
    throw 'Only main pushes or trusted pull requests may run the sandbox.'
}
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Hosted runner is not elevated. Refusing interactive elevation.'
}
if ((Get-Service -Name BFE).Status -ne 'Running') { throw 'BFE is not running.' }

$install = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'AuraSplitTR'
$browserFixture = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'AuraSplitTR-Browser'
$data = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'AuraSplitTR'
$exe = Join-Path $install 'aurasplit.exe'
$eventSource = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\AuraSplitTR'
$shortcut = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'AURA Split TR - Yapılandır.lnk'
$serviceKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\AuraSplitTR'
$msi = (Get-Item -LiteralPath './dist/AuraSplitTR-0.0.0-ci-x64.msi').FullName
$builtHash = (Get-FileHash -LiteralPath './dist/aurasplit.exe' -Algorithm SHA256).Hash

function Assert-AuraCleanRunner {
    if (Get-CimInstance -ClassName Win32_Service -Filter "Name='AuraSplitTR'") {
        throw 'Unexpected AuraSplitTR service.'
    }
    foreach ($item in @($install, $browserFixture, $data, $serviceKey, $eventSource, $shortcut)) {
        if (Test-Path -LiteralPath $item) { throw "Unexpected AURA state at $item" }
    }
}

function Assert-AuraUnconfigured {
    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='AuraSplitTR'"
    if (-not $service -or $service.State -ne 'Stopped' -or $service.StartMode -ne 'Manual' -or
        $service.StartName -ne 'LocalSystem' -or $service.PathName -ne ('"{0}" service' -f $exe) -or
        (Get-ItemPropertyValue -LiteralPath $serviceKey -Name DependOnService) -notcontains 'BFE') {
        throw 'Expected the installed service to be stopped, manual, LocalSystem and BFE-dependent.'
    }
    if ((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -ne $builtHash) {
        throw 'Installed executable does not match the tested build.'
    }
    foreach ($item in @($eventSource, $shortcut, (Join-Path $install 'LICENSE.txt'))) {
        if (-not (Test-Path -LiteralPath $item)) { throw "Missing installed component at $item" }
    }
    foreach ($item in @('profile.json', 'tunnel-state.json')) {
        if (Test-Path -LiteralPath (Join-Path $data $item)) { throw "Unexpected $item" }
    }
}

function Invoke-AuraInstaller([ValidateSet('/i','/fa','/x')][string] $Operation) {
    # Run only the MSI built in this job. No reboots, UAC prompt or MSI logs
    # in public artifacts. A request to reboot is a failed smoke test.
    $arguments = @($Operation, ('"{0}"' -f $msi), '/qn', '/norestart')
    $process = Start-Process -FilePath (Join-Path ([Environment]::SystemDirectory) 'msiexec.exe') -ArgumentList $arguments -WindowStyle Hidden -Wait -PassThru
    Write-Host "Windows Installer $Operation exit code $($process.ExitCode)"
    if ($process.ExitCode -ne 0) { throw "MSI $Operation failed ($($process.ExitCode))." }
}

Assert-AuraCleanRunner
$fixture = Join-Path $env:RUNNER_TEMP 'aura-ci-fixture'
$client = Join-Path $fixture 'AppData\Local\SquirrelTemp\DiscordSyntheticSetupCI.exe'
$control = Join-Path $env:RUNNER_TEMP 'aura-ci-control.exe'
if ((Test-Path -LiteralPath $fixture) -or (Test-Path -LiteralPath $control)) { throw 'Probe path already exists.' }
$wfpFailed = $false
try {
    New-Item -ItemType Directory -Path (Split-Path -Parent $client) | Out-Null
    $tags = "$env:BUILD_TAGS,aura_ci_wfp"
    go vet -tags $tags ./tools/ci/loopbackprobe ./internal/wfp
    if ($LASTEXITCODE -ne 0) { throw 'Sandbox go vet failed.' }
    go build -tags $tags -o $client ./tools/ci/loopbackprobe
    if ($LASTEXITCODE -ne 0) { throw 'Could not build loopback probe.' }
    Copy-Item -LiteralPath $client -Destination $control
    # Go creates the dedicated-browser fixture exclusively, then removes
    # only its own probe and empty directory.
    $results = go test -count=1 -v -timeout=120s -tags $tags -run '^TestHostedWFPSandbox$' ./internal/wfp 2>&1
    $code = $LASTEXITCODE
    $results
    if ($code -ne 0 -or -not ($results -match '^--- PASS: TestHostedWFPSandbox \(')) {
        throw 'WFP loopback controls failed or did not run.'
    }
} catch {
    $wfpFailed = $true
    Write-Host '::error title=Hosted WFP::WFP verification failed. The job will fail after the independent MSI checks.'
    Write-Host $_.Exception.Message
}

# An independent installer result is useful even on a WFP test failure.
# Never continue past a dirty host, a failed MSI command or a missing check.
Assert-AuraCleanRunner
$installed = $false
try {
    Invoke-AuraInstaller '/i'
    $installed = $true
    Assert-AuraUnconfigured
    Write-Host 'Fresh install verified, including executable hash and stopped/manual service.'
    Invoke-AuraInstaller '/fa'
    Assert-AuraUnconfigured
    Write-Host 'Forced repair verified without a VPN profile.'
} finally {
    if ($installed -or (Test-Path -LiteralPath $serviceKey) -or (Test-Path -LiteralPath $exe)) {
        Invoke-AuraInstaller '/x'
    }
}
Assert-AuraCleanRunner
Write-Host 'Uninstall verified, including service, files, event source, shortcut and data folder.'
if ($wfpFailed) { throw 'MSI lifecycle passed, but WFP verification failed.' }

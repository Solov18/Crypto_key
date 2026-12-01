param([switch] $VerifyOnly, [string] $IcemanClientPath, [string] $InnoCompilerPath)
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot

# GitHub checkout: Разработка is directly inside the repository root.
$repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$workspaceRoot = Split-Path -Parent $repoRoot
$buildRoot = Join-Path $repoRoot 'build'
$package = Join-Path $buildRoot ($(if ($VerifyOnly) { 'verification' } else { 'release' }))
$python = Join-Path $PSScriptRoot '.build-venv\Scripts\python.exe'
if (!(Test-Path -LiteralPath $python -PathType Leaf)) { python -m venv .build-venv }
& $python -m pip install -r requirements-build.txt
if ($LASTEXITCODE -ne 0) { throw 'Установка зависимостей сборки не удалась.' }
& $python -m unittest discover -s tests -q
if ($LASTEXITCODE -ne 0) { throw 'Тесты не прошли; сборка остановлена.' }

$clientCandidates = @()
if ($IcemanClientPath) { $clientCandidates += $IcemanClientPath }
$clientCandidates += (Join-Path $PSScriptRoot 'Proxmark3\client')
$clientCandidates += (Join-Path $workspaceRoot 'Программа\Proxmark3\client')
$clientSource = $null
foreach ($candidate in $clientCandidates) {
    if (Test-Path -LiteralPath (Join-Path $candidate 'proxmark3.exe') -PathType Leaf) {
        $clientSource = (Resolve-Path -LiteralPath $candidate).Path
        break
    }
}
if (!$clientSource) { throw 'Не найден клиент Iceman. Укажите -IcemanClientPath с каталогом client.' }
foreach ($name in @('libs')) {
    if (!(Test-Path -LiteralPath (Join-Path $clientSource $name) -PathType Container)) {
        throw "Клиент Iceman неполон: $(Join-Path $clientSource $name)"
    }
}

New-Item -ItemType Directory -Path $package -Force | Out-Null
$args = @('--noconfirm', '--clean', '--onefile', '--windowed', '--name', 'Dtel Выдача ключей',
          '--distpath', $package, '--workpath', (Join-Path $buildRoot 'pyinstaller'),
          '--specpath', (Join-Path $buildRoot 'pyinstaller'), '--icon', (Join-Path $PSScriptRoot 'assets/dtel-brand.ico'),
          '--add-data', "$(Join-Path $PSScriptRoot 'default.config.json');.", '--add-data', "$(Join-Path $PSScriptRoot 'demo.config.json');.",
          '--add-data', "$(Join-Path $PSScriptRoot 'assets/dtel-white.png');assets", '--add-data', "$(Join-Path $PSScriptRoot 'assets/dtel-brand.ico');assets")
if ($VerifyOnly) { $args += @('--add-data', "$(Join-Path $PSScriptRoot 'verify-package.flag');.") }
$args += (Join-Path $PSScriptRoot 'issuer.py')
& $python -m PyInstaller @args
if ($LASTEXITCODE -ne 0) { throw 'Сборка EXE не удалась.' }
$binary = Join-Path $package 'Dtel Выдача ключей.exe'
if (!(Test-Path -LiteralPath $binary -PathType Leaf)) { throw "EXE не найден: $binary" }
$clientTarget = Join-Path $package 'Proxmark3\client'
$clientTargetFull = [IO.Path]::GetFullPath($clientTarget)
$buildRootFull = [IO.Path]::GetFullPath($buildRoot).TrimEnd('\') + '\'
if (!$clientTargetFull.StartsWith($buildRootFull, [StringComparison]::OrdinalIgnoreCase)) {
    throw "Недопустимый путь очистки сборки: $clientTargetFull"
}
if (Test-Path -LiteralPath $clientTargetFull) { Remove-Item -LiteralPath $clientTargetFull -Recurse -Force }
New-Item -ItemType Directory -Path $clientTarget -Force | Out-Null
Copy-Item -LiteralPath (Join-Path $clientSource 'proxmark3.exe') -Destination $clientTarget
Copy-Item -LiteralPath (Join-Path $clientSource 'libs') -Destination $clientTarget -Recurse
$resources = Join-Path $clientSource 'resources'
if (Test-Path -LiteralPath $resources -PathType Container) {
    $resourceTarget = Join-Path $clientTarget 'resources'
    New-Item -ItemType Directory -Path $resourceTarget | Out-Null
    Get-ChildItem -LiteralPath $resources -File | Where-Object {
        $_.Extension -eq '.json' -or $_.Name -eq 'iceman.txt'
    } | ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination $resourceTarget }
}
foreach ($name in @('proxmark3.exe', 'libs')) {
    if (!(Test-Path -LiteralPath (Join-Path $clientTarget $name))) {
        throw "Релизный комплект неполон: $(Join-Path $clientTarget $name)"
    }
}
if ($VerifyOnly) { Write-Host "Проверочный комплект только для чтения: $binary"; return }

$compilerCandidates = @()
if ($InnoCompilerPath) { $compilerCandidates += $InnoCompilerPath }
$compilerCandidates += @(
    "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
    "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe"
)
$iscc = $compilerCandidates | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) } | Select-Object -First 1
if (!$iscc) {
    $found = Get-Command ISCC.exe -ErrorAction SilentlyContinue
    if ($found) { $iscc = $found.Source }
}
if (!$iscc) { throw "EXE собран в $package, но установщик не создан: установите Inno Setup 6 или укажите -InnoCompilerPath." }
$installerOutput = Join-Path $buildRoot 'installer'
New-Item -ItemType Directory -Path $installerOutput -Force | Out-Null
& $iscc "/DPackageDir=$package" "/DOutputDir=$installerOutput" (Join-Path $PSScriptRoot 'CardIssuer.iss')
if ($LASTEXITCODE -ne 0) { throw 'Сборка установщика Inno Setup не удалась.' }
$setup = Join-Path $installerOutput 'DTel-Card-Issuer-Setup.exe'
if (!(Test-Path -LiteralPath $setup -PathType Leaf)) { throw "Установщик не найден: $setup" }
Write-Host "Релизный комплект: $package"
Write-Host "Установщик: $setup"

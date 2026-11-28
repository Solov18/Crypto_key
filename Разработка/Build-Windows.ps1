param([switch] $VerifyOnly)
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$projectRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
$release = Join-Path $projectRoot 'Программа'
if (!$VerifyOnly -and !(Test-Path -LiteralPath $release -PathType Container)) { throw 'Не найдена папка Программа.' }
$python = Join-Path $PSScriptRoot '.build-venv\Scripts\python.exe'
if (!(Test-Path -LiteralPath $python -PathType Leaf)) { python -m venv .build-venv }
& $python -m pip install -r requirements-build.txt
if ($LASTEXITCODE -ne 0) { throw 'Установка зависимостей не удалась.' }
& $python -m unittest discover -s tests -q
if ($LASTEXITCODE -ne 0) { throw 'Тесты не прошли.' }
$staging = Join-Path $PSScriptRoot 'build\package'
$pyArgs = @('--noconfirm', '--clean', '--onefile', '--windowed', '--name', 'Dtel Выдача ключей',
            '--distpath', $staging, '--icon', 'assets/dtel-brand.ico',
            '--add-data', 'demo.config.json:.', '--add-data', 'assets/dtel-white.png:assets',
            '--add-data', 'assets/dtel-brand.ico:assets')
if ($VerifyOnly) { $pyArgs += @('--add-data', 'verify-package.flag:.') }
$pyArgs += 'issuer.py'
& $python -m PyInstaller @pyArgs
if ($LASTEXITCODE -ne 0) { throw 'Сборка EXE не удалась.' }
$staged = Join-Path $staging 'Dtel Выдача ключей.exe'
if (!(Test-Path -LiteralPath $staged -PathType Leaf)) { throw 'EXE после сборки не найден.' }
if ($VerifyOnly) {
    $clientSource = Join-Path $PSScriptRoot 'Proxmark3\client'
    $clientTarget = Join-Path $staging 'Proxmark3\client'
    foreach ($needed in @('proxmark3.exe', 'libs', 'resources', 'cmdscripts')) {
        if (!(Test-Path -LiteralPath (Join-Path $clientSource $needed))) {
            throw "Отсутствует компонент клиента Iceman: $(Join-Path $clientSource $needed)"
        }
    }
    New-Item -ItemType Directory -Path $clientTarget -Force | Out-Null
    Copy-Item -Path (Join-Path $clientSource '*') -Destination $clientTarget -Recurse -Force
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'verify.config.json') -Destination (Join-Path $staging 'config.json') -Force
    [IO.File]::WriteAllText((Join-Path $staging 'VERIFY_ONLY.txt'),
        "Проверочный комплект Dtel. Запуск: Dtel Выдача ключей.exe. Только чтение. Состояние: папка state рядом с EXE. Конфигурация: config.json рядом с EXE.`r`n",
        [Text.UTF8Encoding]::new($false))
    foreach ($needed in @('config.json', 'VERIFY_ONLY.txt', 'Proxmark3\client\proxmark3.exe', 'Proxmark3\client\libs')) {
        if (!(Test-Path -LiteralPath (Join-Path $staging $needed))) {
            throw "Проверочный комплект неполон: $(Join-Path $staging $needed)"
        }
    }
    Write-Host "Проверочный комплект: $staging (запуск: $staged)"
    return
}
$binary = Join-Path $release 'Dtel Выдача ключей.exe'
try { Copy-Item -LiteralPath $staged -Destination $binary -Force -ErrorAction Stop }
catch {
    $binary = Join-Path $release ('Dtel Выдача ключей — обновление ' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.exe')
    Copy-Item -LiteralPath $staged -Destination $binary -ErrorAction Stop
}
$config = Join-Path $release 'config.json'
if (!(Test-Path -LiteralPath $config -PathType Leaf)) {
    $json = Get-Content -LiteralPath 'config.example.json' -Raw | ConvertFrom-Json
    $json.PSObject.Properties.Remove('keys')
    $json.PSObject.Properties.Remove('sector1_blocks')
    $json | Add-Member -NotePropertyName 'secure_file' -NotePropertyValue '%LOCALAPPDATA%/CardIssuer/profile-main.dpapi' -Force
    $json.proxmark.executable = 'Proxmark3/client/proxmark3.exe'
    $json.proxmark.port = 'COM3'
    $json.proxmark.detect_ports = $true
    [IO.File]::WriteAllText($config, ($json | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
}
$clientSource = Join-Path $PSScriptRoot 'Proxmark3\client'
$clientTarget = Join-Path $release 'Proxmark3\client'
Copy-Item -LiteralPath $clientSource -Destination (Split-Path -Parent $clientTarget) -Recurse -Force
$assetTarget = Join-Path $release 'assets'
New-Item -ItemType Directory -Path $assetTarget -Force | Out-Null
$icon = Join-Path $assetTarget 'dtel-brand.ico'
Copy-Item -LiteralPath 'assets\dtel-brand.ico' -Destination $icon -Force
$shell = New-Object -ComObject WScript.Shell
foreach ($item in @(
    @{ Name = 'Dtel — Выдача ключей'; Args = '' },
    @{ Name = 'Dtel — Диагностика'; Args = '--read-only' },
    @{ Name = 'Dtel — Демо'; Args = '--demo' }
)) {
    $shortcut = $shell.CreateShortcut((Join-Path $projectRoot ($item.Name + '.lnk')))
    $shortcut.TargetPath = $binary
    $shortcut.Arguments = $item.Args
    $shortcut.WorkingDirectory = $release
    $shortcut.IconLocation = $icon
    $shortcut.Save()
}
Write-Host "Built: $binary"

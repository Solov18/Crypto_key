param([switch] $VerifyOnly, [switch] $FirstIssueTest, [switch] $StageOnly)
$ErrorActionPreference = 'Stop'
if (@($VerifyOnly, $FirstIssueTest, $StageOnly).Where({ $_ }).Count -gt 1) { throw 'Выберите один режим сборки.' }
Set-Location -LiteralPath $PSScriptRoot
$projectRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
$release = Join-Path $projectRoot 'Программа'
if (!$VerifyOnly -and !$FirstIssueTest -and !$StageOnly -and !(Test-Path -LiteralPath $release -PathType Container)) { throw 'Не найдена папка Программа.' }
$python = Join-Path $PSScriptRoot '.build-venv\Scripts\python.exe'
if (!(Test-Path -LiteralPath $python -PathType Leaf)) { python -m venv .build-venv }
& $python -m pip install -r requirements-build.txt
if ($LASTEXITCODE -ne 0) { throw 'Установка зависимостей не удалась.' }
& $python -m unittest discover -s tests -q
if ($LASTEXITCODE -ne 0) { throw 'Тесты не прошли.' }
$staging = Join-Path $PSScriptRoot ($(if ($FirstIssueTest) { 'build\first-issue-5E70303D-ready' } else { 'build\package' }))
$pyArgs = @('--noconfirm', '--clean', '--onefile', '--windowed', '--name', 'Dtel Выдача ключей',
            '--distpath', $staging, '--icon', 'assets/dtel-brand.ico',
            '--add-data', 'demo.config.json:.', '--add-data', 'assets/dtel-white.png:assets',
            '--add-data', 'assets/dtel-brand.ico:assets')
if ($VerifyOnly) { $pyArgs += @('--add-data', 'verify-package.flag:.') }
if ($FirstIssueTest) { $pyArgs += @('--add-data', 'first-issue-5E70303D.flag:.') }
$pyArgs += 'issuer.py'
& $python -m PyInstaller @pyArgs
if ($LASTEXITCODE -ne 0) { throw 'Сборка EXE не удалась.' }
$staged = Join-Path $staging 'Dtel Выдача ключей.exe'
if (!(Test-Path -LiteralPath $staged -PathType Leaf)) { throw 'EXE после сборки не найден.' }
if ($VerifyOnly -or $FirstIssueTest -or $StageOnly) {
    if ($FirstIssueTest -and !(Test-Path -LiteralPath (Join-Path $staging 'state\production.dpapi') -PathType Leaf)) {
        throw "Тестовый DPAPI-профиль ещё не подготовлен: $(Join-Path $staging 'state\production.dpapi'). Сначала выполните read-only seed_first_issue.py."
    }
    $clientSource = Join-Path $PSScriptRoot 'Proxmark3\client'
    $clientTarget = Join-Path $staging 'Proxmark3\client'
    foreach ($needed in @('proxmark3.exe', 'libs', 'resources', 'cmdscripts')) {
        if (!(Test-Path -LiteralPath (Join-Path $clientSource $needed))) {
            throw "Отсутствует компонент клиента Iceman: $(Join-Path $clientSource $needed)"
        }
    }
    New-Item -ItemType Directory -Path $clientTarget -Force | Out-Null
    Copy-Item -Path (Join-Path $clientSource '*') -Destination $clientTarget -Recurse -Force
    $configSource = if ($StageOnly) { Join-Path $release 'config.json' } else { Join-Path $PSScriptRoot 'verify.config.json' }
    if (!(Test-Path -LiteralPath $configSource -PathType Leaf)) { throw "Конфигурация не найдена: $configSource" }
    Copy-Item -LiteralPath $configSource -Destination (Join-Path $staging 'config.json') -Force
    $readme = if ($StageOnly) { 'STAGING.txt' } elseif ($FirstIssueTest) { 'FIRST_ISSUE_TEST.txt' } else { 'VERIFY_ONLY.txt' }
    $description = if ($StageOnly) {
        "Промежуточный комплект основного EXE для проверки перед обновлением. Данные приложения берутся из LOCALAPPDATA; для проверки задайте отдельный каталог LOCALAPPDATA с копией состояния.`r`n"
    } elseif ($FirstIssueTest) {
        "Тестовая выдача ТОЛЬКО одной карты UID 5E70303D. Встроенный тестовый SL1, эталон карты и ключи хранятся в отдельной папке state. После первой операции серия не продолжается. Блок 0 и UID не изменяются. При ошибке выпуск остановится.`r`n"
    } else {
        "Проверочный комплект Dtel. Только чтение. Состояние: папка state рядом с EXE.`r`n"
    }
    [IO.File]::WriteAllText((Join-Path $staging $readme),
        "Запуск: Dtel Выдача ключей.exe. Конфигурация: config.json рядом с EXE.`r`n" + $description,
        [Text.UTF8Encoding]::new($false))
    foreach ($needed in @('config.json', $readme, 'Proxmark3\client\proxmark3.exe', 'Proxmark3\client\libs')) {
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

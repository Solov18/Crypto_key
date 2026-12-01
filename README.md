# Dtel Crypto_key

Исходный код программы выдачи и диагностики RFID-карт через Proxmark3/Iceman.
Основной код, тесты и скрипт сборки находятся в папке [Разработка](Разработка).

## Разработка

Требуется Windows и Python 3.12. Из папки `Разработка`:

```powershell
python -m venv .build-venv
.\.build-venv\Scripts\python.exe -m pip install -r requirements-build.txt
.\.build-venv\Scripts\python.exe -m unittest discover -s tests -q
```

Скрипт `Build-Windows.ps1` собирает EXE и установщик Inno Setup; режим
`-VerifyOnly` собирает отдельный комплект только для чтения. Подробности —
в [инструкции по релизу](Разработка/RELEASE_RU.md). Для сборки нужен
совместимый клиент Iceman (параметр `-IcemanClientPath`). Клиент, рабочие
данные и собранные EXE в репозиторий не входят.

`default.config.json` не содержит секретов и используется для первого запуска.
`config.example.json`, `demo.config.json` и `verify.config.json` содержат только
демонстрационные настройки. Рабочие `config.json`, DPAPI-хранилища, SQLite,
журналы, дампы карт и резервные копии не публикуются. Не используйте
демонстрационные ключи для реальной выдачи.

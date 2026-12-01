#ifndef PackageDir
  #error PackageDir is required
#endif
#ifndef OutputDir
  #error OutputDir is required
#endif

[Setup]
AppId={{BFB69B99-035D-4F07-9000-B993CD4C7009}
AppName=DTel Card Issuer
AppVersion=1.0
AppPublisher=DTel
DefaultDirName={localappdata}\Programs\DTel Card Issuer
DefaultGroupName=DTel Card Issuer
PrivilegesRequired=lowest
OutputDir={#OutputDir}
OutputBaseFilename=DTel-Card-Issuer-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayIcon={app}\Dtel Выдача ключей.exe

[Files]
Source: "{#PackageDir}\Dtel Выдача ключей.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#PackageDir}\Proxmark3\client\*"; DestDir: "{app}\Proxmark3\client"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "THIRD_PARTY_NOTICES_RU.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "Proxmark3-GPL-3.0.txt"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Dtel — Выдача ключей"; Filename: "{app}\Dtel Выдача ключей.exe"
Name: "{autodesktop}\Dtel — Выдача ключей"; Filename: "{app}\Dtel Выдача ключей.exe"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Создать ярлык на рабочем столе"; GroupDescription: "Ярлыки:"

[Run]
Filename: "{app}\Dtel Выдача ключей.exe"; Description: "Запустить DTel Card Issuer"; Flags: nowait postinstall skipifsilent

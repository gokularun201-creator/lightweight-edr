[Setup]
AppId={{8F4B9A2C-3D1E-4C7A-9B5E-1A2B3C4D5E6F}
AppName=Lightweight Cross-Platform EDR
AppVersion=0.1.0
AppPublisher=Aaditya Baitha & Gokul R
AppPublisherURL=https://github.com/gokularun201-creator/lightweight-edr
DefaultDirName={autopf}\Lightweight EDR
DefaultGroupName=Lightweight EDR
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
OutputDir=C:\Users\gokularun\Downloads
OutputBaseFilename=Lightweight-EDR-Setup-0.1.0
SetupIconFile=..\assets\edr-shield.ico
UninstallDisplayIcon={app}\assets\edr-shield.ico
Compression=lzma2
SolidCompression=yes
WizardStyle=modern

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "..\target\release\edr-desktop.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\edr-agent.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\rules\*.yml"; DestDir: "{app}\rules"; Flags: ignoreversion
Source: "..\assets\edr-shield.ico"; DestDir: "{app}\assets"; Flags: ignoreversion
Source: "..\fixtures\attack_replay.jsonl"; DestDir: "{app}\fixtures"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Lightweight EDR"; Filename: "{app}\edr-desktop.exe"; WorkingDir: "{app}"; IconFilename: "{app}\assets\edr-shield.ico"
Name: "{group}\Uninstall Lightweight EDR"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Lightweight EDR"; Filename: "{app}\edr-desktop.exe"; WorkingDir: "{app}"; IconFilename: "{app}\assets\edr-shield.ico"; Tasks: desktopicon

[Run]
Filename: "{app}\edr-desktop.exe"; Description: "{cm:LaunchProgram,Lightweight Cross-Platform EDR}"; Flags: nowait postinstall skipifsilent

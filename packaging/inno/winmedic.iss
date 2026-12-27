; WinMedic v2.3.0 — Inno Setup 6 Installer Script (100% Pure Rust Binary)
#define MyAppName "WinMedic"
#ifndef MyAppVersion
  #define MyAppVersion "2.3.0"
#endif
#define MyAppPublisher "WinMedic Contributors"
#define MyAppURL "https://github.com/ImNotJavad/WinMedic"
#define MyAppExeName "winmedic.exe"
#ifndef MyAppArch
  #define MyAppArch "x64"
#endif
#ifndef MyAppExeSource
  #define MyAppExeSource "..\..\target\release\winmedic.exe"
#endif

[Setup]
AppId={{8E7C31F9-4F4B-4F3B-9C4D-9B78E1A2C200}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
DefaultDirName={autopf}\{#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
OutputDir=..\..\dist
OutputBaseFilename=WinMedic-{#MyAppVersion}-{#MyAppArch}-inno-setup
SetupIconFile=..\..\assets\icons\icon.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
#if MyAppArch == "arm64"
ArchitecturesAllowed=arm64
ArchitecturesInstallIn64BitMode=arm64
#else
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
#endif
CloseApplications=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "contextmenu"; Description: "Add 'Inspect with WinMedic' to Explorer context menu"; GroupDescription: "Windows Integration:"; Flags: unchecked
Name: "startup"; Description: "Launch WinMedic silently at Windows startup"; GroupDescription: "Windows Integration:"; Flags: unchecked

[Files]
Source: "{#MyAppExeSource}"; DestDir: "{app}"; DestName: "{#MyAppExeName}"; Flags: ignoreversion
Source: "..\..\README.md"; DestDir: "{app}"; Flags: ignoreversion isreadme
Source: "..\..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Registry]
; Optional Explorer right-click integration (`--inspect`)
Root: HKA; Subkey: "Software\Classes\*\shell\WinMedicInspect"; ValueType: string; ValueName: ""; ValueData: "Inspect with WinMedic"; Tasks: contextmenu; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\*\shell\WinMedicInspect"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\{#MyAppExeName}"",0"; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\*\shell\WinMedicInspect\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"" --inspect ""%1"""; Tasks: contextmenu

Root: HKA; Subkey: "Software\Classes\Directory\shell\WinMedicInspect"; ValueType: string; ValueName: ""; ValueData: "Inspect with WinMedic"; Tasks: contextmenu; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\Directory\shell\WinMedicInspect"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\{#MyAppExeName}"",0"; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\Directory\shell\WinMedicInspect\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"" --inspect ""%1"""; Tasks: contextmenu

; Optional Run at startup
Root: HKA; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "WinMedic"; ValueData: """{app}\{#MyAppExeName}"" --minimized"; Tasks: startup; Flags: uninsdeletevalue

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

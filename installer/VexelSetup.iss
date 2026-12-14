; Vexel Windows One-Click Installer (Inno Setup 6)
; Installs Vexel.exe, registers VexelService (Automatic start, hardened ACLs, Named Pipe IPC),
; creates Start Menu / Desktop shortcuts, and launches Vexel as the standard user.

#ifndef MyAppVersion
  #define MyAppVersion "1.0.4"
#endif

#define MyAppName "Vexel"
#define MyAppPublisher "Vexel Open Source"
#define MyAppURL "https://github.com/omidgharaee/vexel"
#define MyAppExeName "Vexel.exe"

[Setup]
AppId={{7E8E6E42-6F94-4F6B-9E88-58E2F41B3E91}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
LicenseFile=..\LICENSE
OutputDir=..\dist
OutputBaseFilename=Vexel-Setup-amd64
SetupIconFile=..\cmd\tunnelrouter\icon.ico
Compression=lzma2/max
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
CloseApplications=yes
RestartApplications=no
WizardStyle=modern
UninstallDisplayIcon={app}\{#MyAppExeName}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "installservice"; Description: "Install Vexel Background Service (enables Full TUN VPN & Windows Routing without Admin prompts)"; GroupDescription: "System Integration:"

[Files]
Source: "..\dist\Vexel.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.fa.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Parameters: "--install-service"; StatusMsg: "Installing and starting Vexel Background Service..."; Flags: runhidden waituntilterminated; Tasks: installservice
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
Filename: "{app}\{#MyAppExeName}"; Parameters: "--prepare-uninstall"; RunOnceId: "PrepareUninstallVexel"; Flags: runhidden waituntilterminated

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: none; ValueName: "Vexel"; Flags: deletevalue uninsdeletevalue

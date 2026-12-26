#ifndef PublishDir
  #error "PublishDir is required"
#endif
#ifndef OutputPath
  #error "OutputPath is required"
#endif

[Setup]
AppId={{CE5FEF89-D5AA-4052-ADA8-5FA787F04A37}
AppName=NetFusion 2.0 Desktop
AppVersion=2.0.0
AppPublisher=NetFusion
AppPublisherURL=https://github.com/The-Creator-Of-Tech/NETFUSION_2.0
DefaultDirName={localappdata}\Programs\NetFusion 2.0 Desktop
DefaultGroupName=NetFusion 2.0 Desktop
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
MinVersion=10.0
OutputDir={#OutputPath}
OutputBaseFilename=NetFusion-2.0-Desktop-Setup-x64
UninstallDisplayIcon={app}\NetFusion.Desktop.exe
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
CloseApplications=no
RestartApplications=no
; Only [Files] below are installed/removed. No workspace/config/database cleanup.

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Shortcuts:"; Flags: unchecked

[Files]
Source: "{#PublishDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\NetFusion 2.0 Desktop"; Filename: "{app}\NetFusion.Desktop.exe"; WorkingDir: "{app}"
Name: "{autoprograms}\NetFusion 2.0 clean workspace archive"; Filename: "{app}\resources\NetFusion-2.0-Workspace.zip"
Name: "{autodesktop}\NetFusion 2.0 Desktop"; Filename: "{app}\NetFusion.Desktop.exe"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\NetFusion.Desktop.exe"; Description: "Launch NetFusion 2.0 and complete guided setup"; Flags: nowait postinstall skipifsilent

[Code]
procedure InitializeWizard;
begin
  { Prerequisite setup is guided by the desktop, never an installer-time checklist. }
end;

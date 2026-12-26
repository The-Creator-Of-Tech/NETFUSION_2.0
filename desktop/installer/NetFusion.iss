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
Filename: "{app}\NetFusion.Desktop.exe"; Parameters: "--prerequisites"; Description: "Open NetFusion 2.0 and check prerequisites"; Flags: nowait postinstall skipifsilent

[Code]
var
  PrereqPage: TOutputMsgMemoWizardPage;

function PathHint(const FileName: String): String;
var
  PathValue: String;
begin
  PathValue := GetEnv('PATH');
  Result := 'not found on PATH (may be installed elsewhere)';
  if PathValue <> '' then
    if FileSearch(FileName, PathValue) <> '' then
      Result := 'executable found on PATH (version not yet checked)';
end;

function TSharkHint: String;
begin
  if FileExists(ExpandConstant('{pf}\Wireshark\tshark.exe')) then
    Result := 'Wireshark decoder found at common location (version not yet checked)'
  else
    Result := PathHint('tshark.exe');
end;

function NpcapHint: String;
begin
  Result := 'not detected (install separately from npcap.com)';
  if RegKeyExists(HKLM64, 'SYSTEM\CurrentControlSet\Services\npcap') then
    Result := 'service registered (driver version/status not yet checked)';
end;

function RuntimeHint: String;
var
  RuntimeKey, Pv: String;
begin
  RuntimeKey := 'Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';
  Result := 'registration not found (app will check again)';
  if RegQueryStringValue(HKLM32, RuntimeKey, 'pv', Pv) then
    if (Pv <> '') and (Pv <> '0.0.0.0') then begin
      Result := 'registered'; exit;
    end;
  if RegQueryStringValue(HKCU32, RuntimeKey, 'pv', Pv) then
    if (Pv <> '') and (Pv <> '0.0.0.0') then
      Result := 'registered';
end;

procedure InitializeWizard;
var
  Summary: String;
begin
  Summary :=
    'Microsoft WebView2 Evergreen: ' + RuntimeHint + #13#10 +
    'Node.js (node.exe): ' + PathHint('node.exe') + #13#10 +
    'Python (py.exe): ' + PathHint('py.exe') + #13#10 +
    'Python (python.exe): ' + PathHint('python.exe') + #13#10 +
    'MySQL client: ' + PathHint('mysql.exe') + #13#10 +
    'PostgreSQL client: ' + PathHint('psql.exe') + #13#10 +
    'Wireshark/TShark decoder (required): ' + TSharkHint + #13#10 +
    'Nmap (optional): ' + PathHint('nmap.exe') + #13#10 +
    'Npcap driver (required): ' + NpcapHint + #13#10 +
    'WinGet: ' + PathHint('winget.exe') + #13#10#13#10 +
    'These are read-only hints, not installation or version validation.' + #13#10 +
    'After Setup, the desktop prerequisite wizard performs more detailed checks. ' +
    'You can then choose missing supported packages to download; their installers ' +
    'and any license or elevation prompts are handled separately by you. ' +
    'No dependencies are installed, no database configuration is changed, and no licenses ' +
    'are accepted by this setup. Npcap must be installed separately by you from npcap.com under its license; it is not bundled or silently installed.';
  PrereqPage := CreateOutputMsgMemoPage(wpWelcome,
    'Prerequisite preview', 'Read-only checks of this Windows machine.',
    'Continue to install NetFusion Desktop. The detailed prerequisite wizard follows.',
    Summary);
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := (PageID = PrereqPage.ID) and WizardSilent;
end;

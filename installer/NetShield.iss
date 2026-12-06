; NetShield one-file installer (Inno Setup 6, free: https://jrsoftware.org/isinfo.php).
; Build it with installer\Build-Installer.bat (it publishes everything this script packages, then calls the Inno compiler).
; Result: installer\Output\NetShield-Setup-<version>.exe  (ONE file: the app, the scan engine, the Agent, the guides).
;
; Packaged: the desktop app (self-contained .NET, nothing to install), the scan engine (PyInstaller, no Python needed), the standalone Agent.
; NOT packaged, on purpose (their licences restrict redistribution): Nmap, Npcap, Wireshark. The installer checks for them and says where to get them.
; If YOU hold a licence that allows redistribution, put the vendor installers in installer\redist\ with these exact names and they are bundled and
; offered as an optional task: nmap-setup.exe, npcap-setup.exe, wireshark-setup.exe.

#define AppName "NetShield"
#define AppVersion "1.0.1"
#define AppExe "NetShield.Desktop.exe"

[Setup]
AppId={{6B1E5C0A-4F7D-4E52-9C1B-3A4D7E2F9B10}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher=NetShield
DefaultDirName={autopf}\NetShield
DefaultGroupName=NetShield
DisableProgramGroupPage=yes
OutputDir=Output
OutputBaseFilename=NetShield-Setup-{#AppVersion}
Compression=lzma2/max
SolidCompression=yes
PrivilegesRequired=admin
MinVersion=10.0
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
WizardStyle=modern
InfoBeforeFile=AUTHORIZED_USE.txt
SetupIconFile=..\assets\netshield.ico
WizardImageFile=wizard-large.bmp
WizardSmallImageFile=wizard-small.bmp
UninstallDisplayName={#AppName}
UninstallDisplayIcon={app}\{#AppExe}
CloseApplications=yes
RestartApplications=no
; Code signing (owner task): set the SignTool in Inno Setup (Tools > Configure Sign Tools), name it "sign", then uncomment:
; SignTool=sign
; SignedUninstaller=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Shortcuts:"
#ifexist "redist\nmap-setup.exe"
Name: "installnmap"; Description: "Install Nmap (needed for network scans)"; GroupDescription: "Required tools (your own licensed copies):"
#endif
#ifexist "redist\npcap-setup.exe"
Name: "installnpcap"; Description: "Install Npcap (packet capture driver)"; GroupDescription: "Required tools (your own licensed copies):"
#endif
#ifexist "redist\wireshark-setup.exe"
Name: "installwireshark"; Description: "Install Wireshark (TShark, for traffic analysis)"; GroupDescription: "Required tools (your own licensed copies):"
#endif

[InstallDelete]
; a clean upgrade: remove the previous engine folder before the new one is copied
Type: filesandordirs; Name: "{app}\engine"

[Files]
Source: "..\publish\desktop\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion
Source: "..\publish\engine\netshield-engine\*"; DestDir: "{app}\engine"; Flags: recursesubdirs createallsubdirs ignoreversion
Source: "..\publish\agent\netshield-agent.exe"; DestDir: "{app}\agent"; Flags: ignoreversion
Source: "..\publish\agent\Scan-This-PC.bat"; DestDir: "{app}\agent"; Flags: ignoreversion
Source: "..\publish\agent\README.txt"; DestDir: "{app}\agent"; Flags: ignoreversion
Source: "..\documentation\USER_GUIDE.md"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "..\documentation\AGENT_QUICKSTART.md"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "..\THIRD_PARTY_NOTICES.md"; DestDir: "{app}\docs"; Flags: ignoreversion
#ifexist "redist\nmap-setup.exe"
Source: "redist\nmap-setup.exe"; DestDir: "{tmp}"; Flags: deleteafterinstall; Tasks: installnmap
#endif
#ifexist "redist\npcap-setup.exe"
Source: "redist\npcap-setup.exe"; DestDir: "{tmp}"; Flags: deleteafterinstall; Tasks: installnpcap
#endif
#ifexist "redist\wireshark-setup.exe"
Source: "redist\wireshark-setup.exe"; DestDir: "{tmp}"; Flags: deleteafterinstall; Tasks: installwireshark
#endif

[Icons]
Name: "{group}\NetShield"; Filename: "{app}\{#AppExe}"
Name: "{group}\Agent: scan this PC"; Filename: "{app}\agent\Scan-This-PC.bat"; WorkingDir: "{app}\agent"
Name: "{group}\NetShield Agent (command prompt)"; Filename: "{cmd}"; Parameters: "/k cd /d ""{app}\agent"" && echo Type: netshield-agent scan   (or: netshield-agent --help)"
Name: "{group}\User guide"; Filename: "{app}\docs\USER_GUIDE.md"
Name: "{group}\Uninstall NetShield"; Filename: "{uninstallexe}"
Name: "{autodesktop}\NetShield"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Registry]
; NetShield reads Windows settings and captures traffic: start it as Administrator (the user still confirms the Windows prompt).
Root: HKLM; Subkey: "SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers"; ValueType: string; ValueName: "{app}\{#AppExe}"; ValueData: "~ RUNASADMIN"; Flags: uninsdeletevalue
Root: HKLM; Subkey: "SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers"; ValueType: string; ValueName: "{app}\agent\netshield-agent.exe"; ValueData: "~ RUNASADMIN"; Flags: uninsdeletevalue

[Run]
#ifexist "redist\nmap-setup.exe"
Filename: "{tmp}\nmap-setup.exe"; Description: "Installing Nmap"; Tasks: installnmap; Flags: waituntilterminated
#endif
#ifexist "redist\npcap-setup.exe"
Filename: "{tmp}\npcap-setup.exe"; Description: "Installing Npcap"; Tasks: installnpcap; Flags: waituntilterminated
#endif
#ifexist "redist\wireshark-setup.exe"
Filename: "{tmp}\wireshark-setup.exe"; Description: "Installing Wireshark"; Tasks: installwireshark; Flags: waituntilterminated
#endif
Filename: "{app}\{#AppExe}"; Description: "Start NetShield"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; the app starts its engine in the background: make sure it is stopped before the files are removed
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM netshield-engine.exe"; Flags: runhidden; RunOnceId: "StopEngine"

[Code]
function FileInAnyProgramFiles(const Relative: String): Boolean;
begin
  Result := FileExists(ExpandConstant('{commonpf64}\') + Relative) or FileExists(ExpandConstant('{commonpf32}\') + Relative);
end;

function MissingTools(): String;
begin
  Result := '';
  if not FileInAnyProgramFiles('Nmap\nmap.exe') then
    Result := Result + '  - Nmap (network and port scans): https://nmap.org/download.html' + #13#10;
  if not FileInAnyProgramFiles('Wireshark\tshark.exe') then
    Result := Result + '  - Wireshark / TShark (traffic analysis): https://www.wireshark.org/download.html' + #13#10;
  if not FileExists(ExpandConstant('{sys}\Npcap\wpcap.dll')) then
    Result := Result + '  - Npcap (packet capture driver; the Nmap and Wireshark installers offer it): https://npcap.com' + #13#10;
end;

procedure CurPageChanged(CurPageID: Integer);
var
  Missing: String;
begin
  if CurPageID = wpFinished then
  begin
    Missing := MissingTools();
    if Missing <> '' then
      MsgBox('NetShield is installed. These tools it uses were not found on this PC (they are not bundled because of their licences). ' +
             'Install them, then open NetShield > System Check to confirm:' + #13#10#13#10 + Missing, mbInformation, MB_OK);
  end;
end;

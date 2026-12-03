; PuirkleFTP installer (Inno Setup 6.3 or newer).
; Build the programs first (cargo build --release), then:
;   ISCC.exe /DAppVersion=0.4.0 installer\PuirkleFTP.iss
; The result is target\installer\PuirkleFTP-Setup.exe.

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif

#define ServiceName "PuirkleFTPServer"

[Setup]
AppId={{8C1F6B2E-6D2A-4E7B-9A51-3C0F2B7D9E41}
AppName=PuirkleFTP
AppVersion={#AppVersion}
AppVerName=PuirkleFTP {#AppVersion}
AppPublisher=Puirkle
AppPublisherURL=https://github.com/Puirkle/PuirkleFTP
AppSupportURL=https://github.com/Puirkle/PuirkleFTP/issues
AppUpdatesURL=https://github.com/Puirkle/PuirkleFTP/releases
VersionInfoVersion={#AppVersion}
DefaultDirName={autopf}\PuirkleFTP
DefaultGroupName=PuirkleFTP
DisableProgramGroupPage=yes
; Ask "only for me" (no admin) or "for all users" (Program Files, needs admin).
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
OutputDir=..\target\installer
OutputBaseFilename=PuirkleFTP-Setup
SetupIconFile=PuirkleFTP.ico
UninstallDisplayIcon={app}\PuirkleFTP.ico
UninstallDisplayName=PuirkleFTP
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
CloseApplications=yes
RestartApplications=no

[Types]
Name: "full"; Description: "Client and server"
Name: "client"; Description: "Client only (connect to servers)"
Name: "server"; Description: "Server only (share folders)"
Name: "custom"; Description: "Choose"; Flags: iscustom

[Components]
Name: "client"; Description: "PuirkleFTP - connect to FTP, FTPS and SFTP servers"; Types: full client custom
Name: "server"; Description: "PuirkleFTP Server - share folders from this PC over FTP / FTPS"; Types: full server custom

[Tasks]
Name: "desktopclient"; Description: "PuirkleFTP"; GroupDescription: "Desktop shortcuts:"; Components: client; Flags: unchecked
Name: "desktopserver"; Description: "PuirkleFTP Server"; GroupDescription: "Desktop shortcuts:"; Components: server; Flags: unchecked

[Files]
Source: "..\target\release\PuirkleFTP.exe"; DestDir: "{app}"; Components: client; Flags: ignoreversion
Source: "PuirkleFTP.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\PuirkleFTP-Server.exe"; DestDir: "{app}"; Components: server; Flags: ignoreversion
Source: "PuirkleFTP-Server.ico"; DestDir: "{app}"; Components: server; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[InstallDelete]
; Leftovers from the built-in updater of the portable version.
Type: files; Name: "{app}\*.exe.old"
Type: files; Name: "{app}\*.exe.new"

[Icons]
Name: "{autoprograms}\PuirkleFTP"; Filename: "{app}\PuirkleFTP.exe"; IconFilename: "{app}\PuirkleFTP.ico"; Comment: "Connect to FTP, FTPS and SFTP servers"; Components: client
Name: "{autoprograms}\PuirkleFTP Server"; Filename: "{app}\PuirkleFTP-Server.exe"; IconFilename: "{app}\PuirkleFTP-Server.ico"; Comment: "Share folders over FTP / FTPS"; Components: server
Name: "{autodesktop}\PuirkleFTP"; Filename: "{app}\PuirkleFTP.exe"; IconFilename: "{app}\PuirkleFTP.ico"; Tasks: desktopclient
Name: "{autodesktop}\PuirkleFTP Server"; Filename: "{app}\PuirkleFTP-Server.exe"; IconFilename: "{app}\PuirkleFTP-Server.ico"; Tasks: desktopserver

[Run]
; Windows Firewall: let other computers reach the server (all-users installs run as admin;
; for "only for me" installs the server window does it when the server first starts).
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""PuirkleFTP Server"" program=""{app}\PuirkleFTP-Server.exe"""; Flags: runhidden; Components: server; Check: IsAdminInstallMode; StatusMsg: "Opening Windows Firewall for PuirkleFTP Server..."
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall add rule name=""PuirkleFTP Server"" dir=in action=allow program=""{app}\PuirkleFTP-Server.exe"" profile=any enable=yes description=""Lets other computers connect to PuirkleFTP Server (FTP port and passive ports)."""; Flags: runhidden; Components: server; Check: IsAdminInstallMode; StatusMsg: "Opening Windows Firewall for PuirkleFTP Server..."
Filename: "{app}\PuirkleFTP.exe"; Description: "Open PuirkleFTP"; Flags: nowait postinstall skipifsilent runasoriginaluser; Components: client
Filename: "{app}\PuirkleFTP-Server.exe"; Description: "Open PuirkleFTP Server"; Flags: nowait postinstall skipifsilent runasoriginaluser unchecked; Components: server
; Used by the programs' own "Install and restart" update button.
Filename: "{app}\{param:LAUNCH|PuirkleFTP.exe}"; Flags: nowait runasoriginaluser; Check: LaunchAfterUpdate

[UninstallDelete]
Type: files; Name: "{app}\*.exe.old"
Type: files; Name: "{app}\*.exe.new"

[Code]
var
  ServiceWasRunning: Boolean;

{ 0 = no service, 1 = installed but not running, 2 = running }
function ServiceState(): Integer;
var
  Code, I: Integer;
  Output: TExecOutput;
begin
  Result := 0;
  if ExecAndCaptureOutput(ExpandConstant('{sys}\sc.exe'), 'query {#ServiceName}', '', SW_HIDE,
     ewWaitUntilTerminated, Code, Output) and (Code = 0) then
  begin
    Result := 1;
    for I := 0 to GetArrayLength(Output.StdOut) - 1 do
      if Pos('RUNNING', Output.StdOut[I]) > 0 then
        Result := 2;
  end;
end;

{ True when the Windows service runs the server from this installation's folder. }
function ServiceUsesThisFolder(): Boolean;
var
  Code, I: Integer;
  Output: TExecOutput;
  Exe: String;
begin
  Result := False;
  Exe := Lowercase(ExpandConstant('{app}\PuirkleFTP-Server.exe'));
  if ExecAndCaptureOutput(ExpandConstant('{sys}\sc.exe'), 'qc {#ServiceName}', '', SW_HIDE,
     ewWaitUntilTerminated, Code, Output) and (Code = 0) then
    for I := 0 to GetArrayLength(Output.StdOut) - 1 do
      if (Pos('BINARY_PATH_NAME', Output.StdOut[I]) > 0) and (Pos(Exe, Lowercase(Output.StdOut[I])) > 0) then
        Result := True;
end;

{ Service commands need administrator rights: ask for them if Setup does not have them. }
procedure RunServer(const Params: String);
var
  Code: Integer;
  Exe: String;
begin
  Exe := ExpandConstant('{app}\PuirkleFTP-Server.exe');
  if not FileExists(Exe) then
    Exit;
  if IsAdmin then
    Exec(Exe, Params, '', SW_HIDE, ewWaitUntilTerminated, Code)
  else
    ShellExec('runas', Exe, Params, '', SW_HIDE, ewWaitUntilTerminated, Code);
end;

function LaunchAfterUpdate(): Boolean;
var
  P: String;
begin
  P := ExpandConstant('{param:LAUNCH|}');
  Result := (CompareText(P, 'PuirkleFTP.exe') = 0) or (CompareText(P, 'PuirkleFTP-Server.exe') = 0);
  if Result then
    Result := FileExists(ExpandConstant('{app}\') + P);
end;

{ Stop the service before replacing its program, and start it again afterwards. }
function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  ServiceWasRunning := False;
  if (ServiceState() = 2) and ServiceUsesThisFolder() then
  begin
    ServiceWasRunning := True;
    RunServer('--stop-service');
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and ServiceWasRunning then
    RunServer('--start-service');
end;

{ Remove the Windows service (if it runs from here) before the files go. Settings are kept. }
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Code: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    if (ServiceState() > 0) and ServiceUsesThisFolder() then
      RunServer('--uninstall-service');
    { Remove the firewall rule for this folder's server (needs admin; a per-user install
      may have one too, made by the server window, which then simply stays unused). }
    if IsAdmin then
      Exec(ExpandConstant('{sys}\netsh.exe'),
        ExpandConstant('advfirewall firewall delete rule name="PuirkleFTP Server" program="{app}\PuirkleFTP-Server.exe"'),
        '', SW_HIDE, ewWaitUntilTerminated, Code);
  end;
end;

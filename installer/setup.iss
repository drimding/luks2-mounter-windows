; Build with installer\build.ps1, which also fetches the WinFsp package.
#ifndef AppVersion
  #error Run installer\build.ps1 instead of compiling this file directly
#endif
#define AppName "LUKS2 Mounter for Windows"
#define ServiceKey "Software\WinFsp\Services\Luks2Winfsp"

[Setup]
AppId={{7C0B6C1E-52B5-4D1B-9B0E-3C6B5A0F2E71}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher=Serhii Viontsek
AppPublisherURL=https://github.com/drimding/luks2-mounter-windows
AppSupportURL=https://github.com/drimding/luks2-mounter-windows/issues
AppCopyright=Copyright (C) 2026 Serhii Viontsek
VersionInfoVersion={#AppVersion}
VersionInfoProductTextVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
DefaultDirName={autopf}\{#AppName}
DisableProgramGroupPage=yes
LicenseFile=..\LICENSE
InfoBeforeFile=..\NOTICE
SetupIconFile=..\assets\icon.ico
UninstallDisplayIcon={app}\gui.exe
OutputDir=output
OutputBaseFilename=LUKS2-Mounter-Setup
WizardStyle=modern
SolidCompression=yes
MinVersion=10.0
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
; A disk may be mounted: never let Setup close the programs by force. The code
; below asks the user to unmount instead.
CloseApplications=no
#ifdef FilesOnly
; For testing the payload without administrator rights.
PrivilegesRequired=lowest
#else
PrivilegesRequired=admin
#endif

[Languages]
Name: "en"; MessagesFile: "compiler:Default.isl"
Name: "uk"; MessagesFile: "compiler:Languages\Ukrainian.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"

[Files]
Source: "{#BinDir}\gui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinDir}\luks2-winfsp.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion
Source: "..\NOTICE"; DestDir: "{app}"; DestName: "NOTICE.txt"; Flags: ignoreversion
Source: "{#LicensesDir}\*"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#WinFspMsi}"; DestName: "winfsp.msi"; Flags: dontcopy

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\gui.exe"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\gui.exe"; Tasks: desktopicon

#ifndef FilesOnly
[Registry]
; How the WinFsp launcher starts a mount. %1 is the disk, %2 the drive letter.
Root: HKLM32; Subkey: "{#ServiceKey}"; Flags: uninsdeletekey
Root: HKLM32; Subkey: "{#ServiceKey}"; ValueType: string; ValueName: "Executable"; ValueData: "{app}\luks2-winfsp.exe"
Root: HKLM32; Subkey: "{#ServiceKey}"; ValueType: string; ValueName: "CommandLine"; ValueData: "mount-service %1 --mountpoint %2"
Root: HKLM32; Subkey: "{#ServiceKey}"; ValueType: string; ValueName: "Security"; ValueData: "D:P(A;;RPWPLC;;;WD)"
Root: HKLM32; Subkey: "{#ServiceKey}"; ValueType: dword; ValueName: "JobControl"; ValueData: "1"
Root: HKLM32; Subkey: "{#ServiceKey}"; ValueType: dword; ValueName: "Credentials"; ValueData: "1"
; The program starts in the language chosen here.
Root: HKLM32; Subkey: "Software\{#AppName}"; ValueType: string; ValueName: "Language"; ValueData: "{language}"; Flags: uninsdeletekey
#endif

[UninstallDelete]
Type: files; Name: "{commonappdata}\luks2-winfsp-service.log"

[Run]
Filename: "{app}\gui.exe"; Description: "{cm:LaunchProgram,{#AppName}}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[CustomMessages]
en.InUse=The program is running or a disk is still mounted.%n%nPress Unmount in LUKS2 Mounter for Windows, close its window, and try again.
uk.InUse=Програма запущена або диск ще примонтовано.%n%nНатисніть «Відʼєднати» (Unmount) у LUKS2 Mounter for Windows, закрийте вікно і спробуйте ще раз.
en.WinFspStatus=Installing WinFsp...
uk.WinFspStatus=Встановлення WinFsp...
en.WinFspFailed=WinFsp could not be installed (Windows Installer code %1). See %2
uk.WinFspFailed=Не вдалося встановити WinFsp (код Windows Installer %1). Докладно: %2

[Code]
var
  RestartLater: Boolean;

{ Windows does not let a running program be opened for writing. }
function IsRunning(const FileName: String): Boolean;
var
  Stream: TFileStream;
begin
  Result := False;
  if FileExists(FileName) then
    try
      Stream := TFileStream.Create(FileName, fmOpenReadWrite or fmShareDenyNone);
      Stream.Free;
    except
      Result := True;
    end;
end;

function InUse(): Boolean;
begin
  Result := IsRunning(ExpandConstant('{app}\luks2-winfsp.exe')) or IsRunning(ExpandConstant('{app}\gui.exe'));
end;

#ifndef FilesOnly
{ The service of another copy, such as a development build, may hold a mount. }
function OtherCopyInUse(): Boolean;
var
  Executable: String;
begin
  Result := RegQueryStringValue(HKLM32, '{#ServiceKey}', 'Executable', Executable) and IsRunning(Executable);
end;

function WinFspIsCurrent(): Boolean;
var
  Dir: String;
  Installed, Bundled: Int64;
begin
  Result := RegQueryStringValue(HKLM32, 'Software\WinFsp', 'InstallDir', Dir)
    and GetPackedVersion(AddBackslash(Dir) + 'bin\winfsp-x64.dll', Installed)
    and StrToVersion('{#WinFspVersion}', Bundled)
    and (ComparePackedVersion(Installed, Bundled) >= 0);
end;

function InstallWinFsp(var NeedsRestart: Boolean): String;
var
  Code: Integer;
  Log: String;
begin
  Result := '';
  if WinFspIsCurrent() then
    Exit;
  WizardForm.PreparingLabel.Caption := CustomMessage('WinFspStatus');
  WizardForm.PreparingLabel.Visible := True;
  ExtractTemporaryFile('winfsp.msi');
  Log := ExpandConstant('{commonappdata}\luks2-winfsp-setup-winfsp.log');
  if not Exec(ExpandConstant('{sys}\msiexec.exe'),
    ExpandConstant('/i "{tmp}\winfsp.msi" /qn /norestart /l*v "') + Log + '"',
    '', SW_HIDE, ewWaitUntilTerminated, Code) then
    Result := FmtMessage(CustomMessage('WinFspFailed'), [IntToStr(Code), SysErrorMessage(Code)])
  else if (Code = 3010) or (Code = 1641) then
    NeedsRestart := True
  else if Code <> 0 then
    Result := FmtMessage(CustomMessage('WinFspFailed'), [IntToStr(Code), Log]);
end;
#endif

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if InUse() then
    Result := CustomMessage('InUse');
#ifndef FilesOnly
  if (Result = '') and OtherCopyInUse() then
    Result := CustomMessage('InUse');
  if Result = '' then
  begin
    Result := InstallWinFsp(NeedsRestart);
    { A restart needed by WinFsp can wait until our own files are in place. }
    if (Result = '') and NeedsRestart then
    begin
      NeedsRestart := False;
      RestartLater := True;
    end;
  end;
#endif
end;

#ifndef FilesOnly
function NeedRestart(): Boolean;
begin
  Result := RestartLater;
end;
#endif

function InitializeUninstall(): Boolean;
begin
  Result := not InUse();
  if not Result then
    SuppressibleMsgBox(CustomMessage('InUse'), mbError, MB_OK, IDOK);
end;

#define AppName "Wide Hospital"
#define AppVersion "0.1.0"
#define Publisher "Wide Hospital Project"
#define Root ".."

[Setup]
AppId={{7D27EDBB-4576-4D49-932A-53CE354A734B}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#Publisher}
DefaultDirName={code:GetDefaultGameDir}
DisableProgramGroupPage=yes
OutputDir={#Root}\dist
OutputBaseFilename=WideHospitalSetup-{#AppVersion}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
WizardImageFile={#Root}\assets\branding\wide-hospital-wizard.bmp
WizardSmallImageFile={#Root}\assets\branding\wide-hospital-header.bmp
SetupIconFile={#Root}\assets\branding\wide-hospital.ico
UninstallDisplayIcon={app}\DOSBOX\Theme Hospital.exe
UninstallFilesDir={app}\Wide Hospital
PrivilegesRequired=admin
PrivilegesRequiredOverridesAllowed=dialog commandline
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=yes
RestartApplications=no
SetupLogging=yes

[Files]
Source: "{#Root}\build\launcher\Theme Hospital.exe"; DestDir: "{app}\DOSBOX"; Flags: ignoreversion
Source: "{#Root}\build\payload\Runtime\*"; DestDir: "{app}\Wide Hospital\Runtime"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#Root}\build\payload\Profiles\*"; DestDir: "{app}\Wide Hospital\Profiles"; Flags: ignoreversion
Source: "{#Root}\assets\branding\wide-hospital-logo.png"; DestDir: "{app}\Wide Hospital\branding"; Flags: ignoreversion
Source: "{#Root}\README.md"; DestDir: "{app}\Wide Hospital"; Flags: ignoreversion
Source: "{#Root}\THIRD_PARTY_NOTICES.md"; DestDir: "{app}\Wide Hospital"; Flags: ignoreversion
Source: "{#Root}\third_party\*"; DestDir: "{app}\Wide Hospital\third_party"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{app}\ANIMS\*"; DestDir: "{app}\Wide Hospital\Runtime\ANIMS"; Flags: external recursesubdirs createallsubdirs
Source: "{app}\DATA\*"; DestDir: "{app}\Wide Hospital\Runtime\DATA"; Flags: external recursesubdirs createallsubdirs
Source: "{app}\DATAM\*"; DestDir: "{app}\Wide Hospital\Runtime\DATAM"; Flags: external recursesubdirs createallsubdirs
Source: "{app}\INTRO\*"; DestDir: "{app}\Wide Hospital\Runtime\INTRO"; Flags: external recursesubdirs createallsubdirs
Source: "{app}\LEVELS\*"; DestDir: "{app}\Wide Hospital\Runtime\LEVELS"; Flags: external recursesubdirs createallsubdirs
Source: "{app}\QDATA\*"; DestDir: "{app}\Wide Hospital\Runtime\QDATA"; Flags: external recursesubdirs createallsubdirs
Source: "{app}\QDATAM\*"; DestDir: "{app}\Wide Hospital\Runtime\QDATAM"; Flags: external recursesubdirs createallsubdirs
Source: "{app}\SOUND\*"; DestDir: "{app}\Wide Hospital\Runtime\SOUND"; Flags: external recursesubdirs createallsubdirs

[InstallDelete]
Type: files; Name: "{app}\Wide Hospital\Runtime\Display-Selector-After-Exit.cmd"

[Run]
Filename: "{app}\DOSBOX\Theme Hospital.exe"; Description: "Launch Wide Hospital"; Flags: nowait postinstall skipifsilent

[Code]
const
  SteamAppId = '2229820';

var
  DetectedGameDir: String;

function ValidGameDir(const Dir: String): Boolean;
begin
  Result := FileExists(AddBackslash(Dir) + 'DOSBOX\Theme Hospital.exe') and
            FileExists(AddBackslash(Dir) + 'HOSPITAL.EXE') and
            DirExists(AddBackslash(Dir) + 'DATA') and
            DirExists(AddBackslash(Dir) + 'LEVELS') and
            DirExists(AddBackslash(Dir) + 'QDATA') and
            DirExists(AddBackslash(Dir) + 'SOUND');
end;

function CheckLibrary(const LibraryRoot: String): String;
var
  Manifest, Candidate: String;
begin
  Result := '';
  Manifest := AddBackslash(LibraryRoot) + 'steamapps\appmanifest_' + SteamAppId + '.acf';
  Candidate := AddBackslash(LibraryRoot) + 'steamapps\common\Theme Hospital';
  if FileExists(Manifest) and ValidGameDir(Candidate) then Result := Candidate;
end;

function VdfPath(const Line: String): String;
var
  S: String;
  P: Integer;
begin
  Result := '';
  S := Trim(Line);
  if Pos('"path"', S) <> 1 then Exit;
  Delete(S, 1, Length('"path"'));
  S := Trim(S);
  if (Length(S) < 3) or (S[1] <> '"') then Exit;
  Delete(S, 1, 1);
  P := Pos('"', S);
  if P = 0 then Exit;
  Result := Copy(S, 1, P - 1);
  StringChangeEx(Result, '\\', '\', True);
end;

function DetectSteamGame: String;
var
  SteamPath, LibraryFile, Library, Found: String;
  Lines: TArrayOfString;
  I: Integer;
begin
  Result := '';
  if not RegQueryStringValue(HKCU, 'Software\Valve\Steam', 'SteamPath', SteamPath) then
    RegQueryStringValue(HKLM32, 'Software\Valve\Steam', 'InstallPath', SteamPath);
  if SteamPath = '' then Exit;

  Found := CheckLibrary(SteamPath);
  if Found <> '' then begin Result := Found; Exit; end;
  LibraryFile := AddBackslash(SteamPath) + 'steamapps\libraryfolders.vdf';
  if not LoadStringsFromFile(LibraryFile, Lines) then Exit;
  for I := 0 to GetArrayLength(Lines) - 1 do begin
    Library := VdfPath(Lines[I]);
    if Library <> '' then begin
      Found := CheckLibrary(Library);
      if Found <> '' then begin Result := Found; Exit; end;
    end;
  end;
end;

function GetDefaultGameDir(Param: String): String;
begin
  if DetectedGameDir = '' then DetectedGameDir := DetectSteamGame;
  if DetectedGameDir <> '' then Result := DetectedGameDir
  else Result := ExpandConstant('{pf32}\Steam\steamapps\common\Theme Hospital');
end;

procedure InitializeWizard;
begin
  Log('Wide Hospital detected game directory: ' + GetDefaultGameDir(''));
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if (CurPageID = wpSelectDir) and not ValidGameDir(WizardDirValue) then begin
    MsgBox('Please select a valid Steam installation of Theme Hospital. The folder must contain HOSPITAL.EXE and DOSBOX\Theme Hospital.exe.', mbError, MB_OK);
    Result := False;
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Target, BackupDir, Backup: String;
begin
  Result := '';
  Target := AddBackslash(WizardDirValue) + 'DOSBOX\Theme Hospital.exe';
  BackupDir := AddBackslash(WizardDirValue) + 'Wide Hospital\Backup';
  Backup := AddBackslash(BackupDir) + 'Theme Hospital.SteamOriginal.exe';
  if not FileExists(Backup) then begin
    ForceDirectories(BackupDir);
    if not CopyFile(Target, Backup, False) then
      Result := 'Could not back up the original Steam launcher. Close Steam and try again.';
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Target, Backup: String;
begin
  if CurUninstallStep = usPostUninstall then begin
    Target := AddBackslash(ExpandConstant('{app}')) + 'DOSBOX\Theme Hospital.exe';
    Backup := AddBackslash(ExpandConstant('{app}')) + 'Wide Hospital\Backup\Theme Hospital.SteamOriginal.exe';
    if FileExists(Backup) then begin
      CopyFile(Backup, Target, False);
      DeleteFile(Backup);
    end;
  end;
end;

; WinMedic v2.0.0 — Pure-Rust Windows NSIS Installer
!include "MUI2.nsh"

Name "WinMedic 2.0.0"
OutFile "..\..\dist\WinMedic-2.0.0-x64-setup.exe"
InstallDir "$LOCALAPPDATA\Programs\WinMedic"
RequestExecutionLevel user
SetCompressor /SOLID lzma

!define MUI_ICON "..\..\assets\icons\icon.ico"
!define MUI_UNICON "..\..\assets\icons\icon.ico"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Section "Install"
  SetOutPath "$INSTDIR"
  File "..\..\target\release\winmedic.exe"
  File "..\..\README.md"
  File "..\..\LICENSE"
  CreateDirectory "$SMPROGRAMS\WinMedic"
  CreateShortcut "$SMPROGRAMS\WinMedic\WinMedic.lnk" "$INSTDIR\winmedic.exe"
  CreateShortcut "$DESKTOP\WinMedic.lnk" "$INSTDIR\winmedic.exe"
  WriteUninstaller "$INSTDIR\uninstall.exe"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\WinMedic" "DisplayName" "WinMedic"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\WinMedic" "DisplayVersion" "2.0.0"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\WinMedic" "Publisher" "WinMedic Contributors"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\WinMedic" "DisplayIcon" "$INSTDIR\winmedic.exe,0"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\WinMedic" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\WinMedic" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\WinMedic" "NoModify" 1
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\WinMedic" "NoRepair" 1
SectionEnd

Section "Uninstall"
  Delete "$SMPROGRAMS\WinMedic\WinMedic.lnk"
  RMDir "$SMPROGRAMS\WinMedic"
  Delete "$DESKTOP\WinMedic.lnk"
  Delete "$INSTDIR\winmedic.exe"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\WinMedic"
  DeleteRegKey HKCU "Software\Classes\*\shell\WinMedicInspect"
  DeleteRegKey HKCU "Software\Classes\Directory\shell\WinMedicInspect"
SectionEnd

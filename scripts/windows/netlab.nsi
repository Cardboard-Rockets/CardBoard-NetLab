; Per-user Windows x64 setup. All payload paths are created by the verified
; Python packaging script; the uninstaller deletes only those exact files.
Unicode true
RequestExecutionLevel user
SetCompressor /SOLID lzma
CRCCheck on

!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "x64.nsh"

!define PRODUCT "CardBoard NetLab"
!define PUBLISHER "Cardboard Rockets"
!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\CardBoardNetLab"
!define INSTALL_KEY "Software\Cardboard Rockets\CardBoard NetLab"

Name "${PRODUCT} ${NETLAB_VERSION}"
OutFile "${NETLAB_OUTPUT}"
InstallDir "$LOCALAPPDATA\Programs\CardBoard NetLab"
InstallDirRegKey HKCU "${INSTALL_KEY}" "InstallDir"
Icon "${NETLAB_PAYLOAD}/netlab.ico"
UninstallIcon "${NETLAB_PAYLOAD}/netlab.ico"
VIProductVersion "${NETLAB_VERSION4}"
VIAddVersionKey /LANG=1033 "ProductName" "${PRODUCT}"
VIAddVersionKey /LANG=1033 "CompanyName" "${PUBLISHER}"
VIAddVersionKey /LANG=1033 "FileDescription" "${PRODUCT} x64 Setup"
VIAddVersionKey /LANG=1033 "FileVersion" "${NETLAB_VERSION}"
VIAddVersionKey /LANG=1033 "ProductVersion" "${NETLAB_VERSION}"
VIAddVersionKey /LANG=1033 "LegalCopyright" "Copyright Cardboard Rockets"

!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\CardBoard NetLab.exe"
!define MUI_FINISHPAGE_RUN_NOTCHECKED
!define MUI_LANGDLL_REGISTRY_ROOT HKCU
!define MUI_LANGDLL_REGISTRY_KEY "${INSTALL_KEY}"
!define MUI_LANGDLL_REGISTRY_VALUENAME "InstallerLanguage"
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "Russian"

LangString WrongArchitecture ${LANG_ENGLISH} "CardBoard NetLab requires 64-bit Windows."
LangString WrongArchitecture ${LANG_RUSSIAN} "Для CardBoard NetLab нужна 64-битная Windows."

Function .onInit
  ${IfNot} ${RunningX64}
    IfSilent +2
    MessageBox MB_OK|MB_ICONSTOP "$(WrongArchitecture)"
    SetErrorLevel 1
    Abort
  ${EndIf}
  SetRegView 64
  SetShellVarContext current
  !insertmacro MUI_LANGDLL_DISPLAY
FunctionEnd

Section "NetLab"
  SetOutPath "$INSTDIR"
  File /r "${NETLAB_PAYLOAD}/*"
  WriteUninstaller "$INSTDIR\Uninstall.exe"

  CreateDirectory "$SMPROGRAMS\CardBoard NetLab"
  CreateShortcut "$SMPROGRAMS\CardBoard NetLab\CardBoard NetLab.lnk" "$INSTDIR\CardBoard NetLab.exe" "" "$INSTDIR\netlab.ico"
  CreateShortcut "$SMPROGRAMS\CardBoard NetLab\Uninstall.lnk" "$INSTDIR\Uninstall.exe"

  WriteRegStr HKCU "${INSTALL_KEY}" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayName" "${PRODUCT}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayVersion" "${NETLAB_VERSION}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "Publisher" "${PUBLISHER}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\netlab.ico"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "UninstallString" '$\"$INSTDIR\Uninstall.exe$\"'
  WriteRegStr HKCU "${UNINSTALL_KEY}" "QuietUninstallString" '$\"$INSTDIR\Uninstall.exe$\" /S'
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoRepair" 1
SectionEnd

Function un.onInit
  SetRegView 64
  SetShellVarContext current
  !insertmacro MUI_UNGETLANGUAGE
FunctionEnd

Section "Uninstall"
  ; Generated exact files/directories. Never recursively delete the installation
  ; directory or the user's separate project/preferences/recovery directories.
  !include "${NETLAB_UNINSTALL_FILES}"
  Delete "$INSTDIR\Uninstall.exe"
  Delete "$SMPROGRAMS\CardBoard NetLab\CardBoard NetLab.lnk"
  Delete "$SMPROGRAMS\CardBoard NetLab\Uninstall.lnk"
  RMDir "$SMPROGRAMS\CardBoard NetLab"
  DeleteRegKey HKCU "${UNINSTALL_KEY}"
  DeleteRegValue HKCU "${INSTALL_KEY}" "InstallDir"
  DeleteRegValue HKCU "${INSTALL_KEY}" "InstallerLanguage"
  DeleteRegKey /ifempty HKCU "${INSTALL_KEY}"
  RMDir "$INSTDIR"
SectionEnd

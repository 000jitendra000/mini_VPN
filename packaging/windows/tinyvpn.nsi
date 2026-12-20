!include "MUI2.nsh"

!define APP_NAME "TinyVPN"
!define COMPANY_NAME "TinyVPN"
!define APP_VERSION "0.9.0"
!define UNINSTALL_REG_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\TinyVPN"

Name "${APP_NAME} ${APP_VERSION}"
OutFile "..\..\dist\TinyVPN-Setup.exe"
InstallDir "$PROGRAMFILES64\TinyVPN"
InstallDirRegKey HKLM "Software\TinyVPN" "InstallDir"
RequestExecutionLevel admin
Unicode True

!define MUI_ICON "..\..\assets\tiny-vpn.ico"
!define MUI_UNICON "..\..\assets\tiny-vpn.ico"
!define MUI_ABORTWARNING

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_RUN "$INSTDIR\tiny-vpn-gui.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Launch ${APP_NAME}"
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Section "TinyVPN Application" SecMain
    SectionIn RO
    SetOutPath "$INSTDIR"

    File "..\..\dist\windows\tiny-vpn-gui.exe"
    File "..\..\dist\windows\tiny-vpn.exe"
    File "..\..\dist\windows\README.txt"

    WriteRegStr HKLM "Software\TinyVPN" "InstallDir" "$INSTDIR"
    WriteUninstaller "$INSTDIR\Uninstall.exe"

    ; Start Menu shortcuts
    CreateDirectory "$SMPROGRAMS\${APP_NAME}"
    CreateShortcut "$SMPROGRAMS\${APP_NAME}\${APP_NAME}.lnk" "$INSTDIR\tiny-vpn-gui.exe" "" "$INSTDIR\tiny-vpn-gui.exe" 0
    CreateShortcut "$SMPROGRAMS\${APP_NAME}\Uninstall ${APP_NAME}.lnk" "$INSTDIR\Uninstall.exe" "" "$INSTDIR\Uninstall.exe" 0

    ; Desktop shortcut
    CreateShortcut "$DESKTOP\${APP_NAME}.lnk" "$INSTDIR\tiny-vpn-gui.exe" "" "$INSTDIR\tiny-vpn-gui.exe" 0

    ; Register in Add or Remove Programs
    WriteRegStr HKLM "${UNINSTALL_REG_KEY}" "DisplayName" "${APP_NAME}"
    WriteRegStr HKLM "${UNINSTALL_REG_KEY}" "Publisher" "${COMPANY_NAME}"
    WriteRegStr HKLM "${UNINSTALL_REG_KEY}" "DisplayVersion" "${APP_VERSION}"
    WriteRegStr HKLM "${UNINSTALL_REG_KEY}" "DisplayIcon" "$INSTDIR\tiny-vpn-gui.exe,0"
    WriteRegStr HKLM "${UNINSTALL_REG_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
    WriteRegStr HKLM "${UNINSTALL_REG_KEY}" "InstallLocation" "$INSTDIR"
    WriteRegDWORD HKLM "${UNINSTALL_REG_KEY}" "NoModify" 1
    WriteRegDWORD HKLM "${UNINSTALL_REG_KEY}" "NoRepair" 1
SectionEnd

Section "Uninstall"
    ; Clean up any leftover tiny-vpn firewall / NetNat rules silently
    nsExec::ExecToStack '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -WindowStyle Hidden -Command "Get-NetFirewallRule -DisplayName ''tiny-vpn-*'' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue; Get-NetNat -Name ''tiny-vpn-nat-*'' -ErrorAction SilentlyContinue | Remove-NetNat -Confirm:$$false -ErrorAction SilentlyContinue"'
    Pop $0
    Pop $1

    Delete "$INSTDIR\tiny-vpn-gui.exe"
    Delete "$INSTDIR\tiny-vpn.exe"
    Delete "$INSTDIR\README.txt"
    Delete "$INSTDIR\Uninstall.exe"
    RMDir "$INSTDIR"

    Delete "$DESKTOP\${APP_NAME}.lnk"
    Delete "$SMPROGRAMS\${APP_NAME}\${APP_NAME}.lnk"
    Delete "$SMPROGRAMS\${APP_NAME}\Uninstall ${APP_NAME}.lnk"
    RMDir "$SMPROGRAMS\${APP_NAME}"

    DeleteRegKey HKLM "${UNINSTALL_REG_KEY}"
    DeleteRegKey HKLM "Software\TinyVPN"
SectionEnd

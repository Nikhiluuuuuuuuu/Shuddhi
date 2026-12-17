; Shuddhi Windows Setup Installer (NSIS MUI2)
; Per-user installation: zero UAC friction, configures User PATH, autostart, Windows Toast AUMID,
; Add/Remove Programs uninstaller, custom Shuddhi branding/icon, and starts the tray monitor immediately.

Unicode True

!include "MUI2.nsh"

!ifndef APP_VERSION
  !define APP_VERSION "0.5.0"
!endif
!ifndef APP_ARCH
  !define APP_ARCH "x64"
!endif
!ifndef BINARY_PATH
  !define BINARY_PATH "..\..\target\release\shuddhi.exe"
!endif
!ifndef OUT_EXE
  !define OUT_EXE "..\..\dist\Shuddhi-Setup-${APP_VERSION}-windows-${APP_ARCH}.exe"
!endif

!define APP_NAME "Shuddhi"
!define APP_DISPLAY_NAME "Shuddhi"
!define APP_PUBLISHER "Shuddhi"
!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\Shuddhi"

Name "${APP_DISPLAY_NAME} ${APP_VERSION}"
OutFile "${OUT_EXE}"
InstallDir "$LOCALAPPDATA\Programs\Shuddhi"
InstallDirRegKey HKCU "${UNINST_KEY}" "InstallLocation"
RequestExecutionLevel user
ShowInstDetails show
ShowUninstDetails show
SetCompressor /SOLID lzma

!define MUI_ICON "..\..\assets\icons\shuddhi.ico"
!define MUI_UNICON "..\..\assets\icons\shuddhi.ico"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_NOAUTOCLOSE
!define MUI_WELCOMEPAGE_TITLE "Welcome to ${APP_DISPLAY_NAME} Setup"
!define MUI_WELCOMEPAGE_TEXT "Shuddhi runs silently in your system tray with zero intrusive popups, automatically stripping tracking parameters and redirect wrappers whenever you copy any link, and notifying you via native Windows notifications.$\r$\n$\r$\nThis wizard also installs the 'shuddhi' CLI onto your User PATH."
!define MUI_FINISHPAGE_TITLE "${APP_DISPLAY_NAME} is Active"
!define MUI_FINISHPAGE_TEXT "Shuddhi is now installed and active in your system tray.$\r$\n$\r$\nCopy any URL containing ?utm_source=test or ?fbclid=... right now — it will be cleaned automatically and show a crisp Windows notification from Shuddhi."

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Section "Shuddhi Core & System Tray" SecMain
    SectionIn RO

    ; Stop any running instance cleanly before overwriting the executable during upgrades.
    IfFileExists "$INSTDIR\shuddhi.exe" 0 +3
        nsExec::ExecToLog '"$INSTDIR\shuddhi.exe" stop'
        Sleep 400

    ; Remove legacy dual-binary, status shortcut, or stale doc artifacts if upgrading.
    Delete "$INSTDIR\shuddhi-daemon.exe"
    Delete "$INSTDIR\shuddhi.exe.old"
    Delete "$INSTDIR\README.md"
    Delete "$INSTDIR\docs\ARCHITECTURE.md"
    Delete "$INSTDIR\docs\INTELLIGENCE_RESEARCH.md"
    RMDir "$INSTDIR\docs"
    Delete "$SMPROGRAMS\${APP_NAME}\Start Shuddhi Daemon.lnk"
    Delete "$SMPROGRAMS\${APP_NAME}\Shuddhi Status.lnk"
    Delete "$SMPROGRAMS\${APP_NAME}\Uninstall Shuddhi.lnk"

    SetOutPath "$INSTDIR"
    File "/oname=shuddhi.exe" "${BINARY_PATH}"

    WriteUninstaller "$INSTDIR\Uninstall.exe"

    ; Single Start Menu shortcut branded strictly as Shuddhi (uninstall lives in Windows Apps & Features).
    CreateDirectory "$SMPROGRAMS\${APP_NAME}"
    CreateShortcut "$SMPROGRAMS\${APP_NAME}\Shuddhi.lnk" "$INSTDIR\shuddhi.exe" "" "$INSTDIR\shuddhi.exe" 0

    ; Add/Remove Programs (Apps & Features) metadata.
    WriteRegStr HKCU "${UNINST_KEY}" "DisplayName" "${APP_DISPLAY_NAME}"
    WriteRegStr HKCU "${UNINST_KEY}" "DisplayVersion" "${APP_VERSION}"
    WriteRegStr HKCU "${UNINST_KEY}" "Publisher" "${APP_PUBLISHER}"
    WriteRegStr HKCU "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
    WriteRegStr HKCU "${UNINST_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
    WriteRegStr HKCU "${UNINST_KEY}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
    WriteRegStr HKCU "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\shuddhi.exe"
    WriteRegDWORD HKCU "${UNINST_KEY}" "NoModify" 1
    WriteRegDWORD HKCU "${UNINST_KEY}" "NoRepair" 1

    ; Add install dir to User PATH, register HKCU Run + Toast AUMID without blocking nsExec pipe,
    ; then launch the single tray executable via ShellExecute.
    nsExec::ExecToLog '"$INSTDIR\shuddhi.exe" install --no-start --add-to-path'
    ExecShell "open" "$INSTDIR\shuddhi.exe"
SectionEnd

Section "Uninstall"
    IfFileExists "$INSTDIR\shuddhi.exe" 0 +3
        nsExec::ExecToLog '"$INSTDIR\shuddhi.exe" uninstall --remove-from-path'
        Sleep 400

    Delete "$SMPROGRAMS\${APP_NAME}\Shuddhi.lnk"
    Delete "$SMPROGRAMS\${APP_NAME}\Start Shuddhi Daemon.lnk"
    Delete "$SMPROGRAMS\${APP_NAME}\Shuddhi Status.lnk"
    Delete "$SMPROGRAMS\${APP_NAME}\Uninstall Shuddhi.lnk"
    RMDir "$SMPROGRAMS\${APP_NAME}"

    Delete "$INSTDIR\shuddhi.exe"
    Delete "$INSTDIR\shuddhi.exe.old"
    Delete "$INSTDIR\shuddhi-daemon.exe"
    Delete "$INSTDIR\shuddhi.exe.old"
    Delete "$INSTDIR\README.md"
    Delete "$INSTDIR\docs\ARCHITECTURE.md"
    Delete "$INSTDIR\docs\INTELLIGENCE_RESEARCH.md"
    RMDir "$INSTDIR\docs"
    Delete "$INSTDIR\Uninstall.exe"
    RMDir "$INSTDIR"

    DeleteRegKey HKCU "${UNINST_KEY}"
SectionEnd

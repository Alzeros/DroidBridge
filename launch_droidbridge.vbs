' DroidBridge launcher - starts the app window with no console flash.
Option Explicit
Dim sh, fso, here, py, cmd
Set sh = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
here = fso.GetParentFolderName(WScript.ScriptFullName)
py = ""
If fso.FileExists(here & "\.venv\Scripts\pythonw.exe") Then
    py = here & "\.venv\Scripts\pythonw.exe"
Else
    Dim launcher, pythonRoot, pythonDirs, pythonDir
    launcher = sh.ExpandEnvironmentStrings("%LOCALAPPDATA%\Programs\Python\Launcher\pyw.exe")
    If fso.FileExists(launcher) Then
        py = launcher
    Else
        pythonRoot = sh.ExpandEnvironmentStrings("%LOCALAPPDATA%\Programs\Python")
        If fso.FolderExists(pythonRoot) Then
            Set pythonDirs = fso.GetFolder(pythonRoot).SubFolders
            For Each pythonDir In pythonDirs
                If Left(LCase(pythonDir.Name), 7) = "python3" And fso.FileExists(pythonDir.Path & "\pythonw.exe") Then
                    py = pythonDir.Path & "\pythonw.exe"
                    Exit For
                End If
            Next
        End If
        If py = "" Then py = "pythonw.exe"
    End If
End If
cmd = """" & py & """ """ & here & "\droidbridge.py"""
sh.Run cmd, 0, False

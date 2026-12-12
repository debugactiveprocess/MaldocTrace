' Synthetic self-modifying script: writes a second stage, then runs it.
Dim fso, f, stage
Set fso = CreateObject("Scripting.FileSystemObject")
stage = "MsgBox 1"
Set f = fso.CreateTextFile("stage.vbs", True)
f.Write stage
f.Close
CreateObject("WScript.Shell").Run "wscript.exe stage.vbs", 0, False

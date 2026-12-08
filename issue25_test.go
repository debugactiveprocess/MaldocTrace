package maldoctrace

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/debugactiveprocess/MaldocTrace/emulation"
	"github.com/debugactiveprocess/MaldocTrace/report"
)

func vbs(t *testing.T, src string) *report.Report {
	t.Helper()
	return AnalyzeFromBytes(context.Background(), []byte(src), "sample.vbs", Options{})
}

// VBScript classes: members, Property Get/Let, a Default property, New, Me,
// method calls without Me, object identity and a Scripting.Dictionary.
func TestVBScriptClassesAndDictionary(t *testing.T) {
	src := `Class List
    Private items_
    Private Sub Class_Initialize()
        ReDim items_(-1)
    End Sub
    Public Property Get Count
        Count = UBound(items_) + 1
    End Property
    Public Default Property Get Item(ByVal i)
        Set Item = items_(i)
    End Property
    Public Sub Add(ByVal x)
        ReDim Preserve items_(UBound(items_) + 1)
        Set items_(UBound(items_)) = x
    End Sub
    Public Function IndexOf(ByVal x)
        Dim i
        For i = 0 To UBound(items_)
            If items_(i) Is x Then
                IndexOf = i
                Exit Function
            End If
        Next
        IndexOf = -1
    End Function
End Class
Class Part
    Private name_
    Public Property Let Name(v) : name_ = v : End Property
    Public Property Get Name : Name = name_ : End Property
    Public Function Tag() : Tag = "[" & Me.Name & "]" : End Function
End Class
Dim l, a, b, d
Set l = New List
Set a = New Part : a.Name = "power"
Set b = New Part : b.Name = "shell"
l.Add a : l.Add b
Set d = CreateObject("Scripting.Dictionary")
d.Add "x", l(0).Name
d("y") = l(1).Name
If d.Exists("y") And l.IndexOf(b) = 1 And l.Count = 2 Then
    CreateObject("WScript.Shell").Run d("x") & d.Item("y") & " -c " & b.Tag() & " " & Join(d.Keys(), ",")
End If`
	r := vbs(t, src)
	if !hasCommand(r, "powershell -c [shell] x,y") {
		t.Fatalf("commands %v diags %+v", allCommands(r), r.Diagnostics)
	}
}

// A two-stage loader: stage 1 writes stage 2 and runs it with its own path;
// stage 2 reads stage 1 back, keeps the comment lines with a marker and runs
// what they carry. The finding marks the technique on both stages.
func TestSelfReadPayloadAcrossStages(t *testing.T) {
	var lines []string
	for i := 0; i < 60; i++ {
		lines = append(lines, fmt.Sprintf("'zq  %s", strings.Repeat("Q", 40)))
	}
	lines = append(lines, "'zq  -payload-marker")
	stage2 := `Dim p, fso, ts, ln, acc
p = WScript.ScriptFullName
If WScript.Arguments.Count >= 1 Then p = WScript.Arguments(0)
Set fso = CreateObject("Scripting.FileSystemObject")
Set ts = fso.OpenTextFile(p, 1, False)
Do While Not ts.AtEndOfStream
    ln = ts.ReadLine
    If Left(ln, 3) = "'zq" Then acc = acc & Mid(ln, 6)
Loop
ts.Close
CreateObject("WScript.Shell").Run "cmd /c echo " & Right(acc, 15)`
	var b strings.Builder
	for _, l := range strings.Split(stage2, "\n") {
		b.WriteString("t.WriteLine " + `"` + strings.ReplaceAll(l, `"`, `""`) + `"` + "\r\n")
	}
	stage1 := strings.Join(lines, "\r\n") + "\r\n" +
		"Set f = CreateObject(\"Scripting.FileSystemObject\")\r\n" +
		"Set t = f.CreateTextFile(\"%TEMP%\\s2.vbs\", True)\r\n" + b.String() + "t.Close\r\n" +
		"CreateObject(\"WScript.Shell\").Run \"wscript //B \"\"%TEMP%\\s2.vbs\"\" \"\"\" & WScript.ScriptFullName & \"\"\"\"\r\n"
	r := vbs(t, stage1)
	if !hasCommand(r, "cmd /c echo -payload-marker") {
		t.Fatalf("commands %v", allCommands(r))
	}
	count := 0
	var walk func(*report.Report)
	walk = func(r *report.Report) {
		for _, f := range r.StaticFindings {
			if f.Kind == "self_read_payload" && f.Target == "'zq" {
				count++
			}
		}
		for _, c := range r.Children {
			walk(c.Report)
		}
	}
	walk(r)
	if count != 2 {
		t.Fatalf("self_read_payload findings: %d", count)
	}
}

// Exit Function inside a loop leaves the function; Exit For only the loop.
func TestExitInsideLoops(t *testing.T) {
	src := `Function F()
    Dim i
    For i = 1 To 5
        If i = 2 Then
            F = "early"
            Exit Function
        End If
    Next
    F = "late"
End Function
Function G()
    Dim i
    For i = 1 To 5
        If i = 2 Then Exit For
    Next
    G = "after" & i
End Function
CreateObject("WScript.Shell").Run "cmd /c " & F() & " " & G()`
	if r := vbs(t, src); !hasCommand(r, "cmd /c early after2") {
		t.Fatalf("commands %v", allCommands(r))
	}
}

// WMI queries get a plausible machine: a stager that builds "powershell"
// from a service display name picks its real branch.
func TestWMIServicesQuery(t *testing.T) {
	src := `Set w = GetObject("winmgmts:{impersonationLevel=impersonate}!\\.\root\cimv2")
For Each s In w.InstancesOf("Win32_Service")
    n = n + s.DisplayName
Next
k = UCase(Mid(n, InStr(1, n, "windows", vbTextCompare) + 6, 1))
If k = "S" Then CreateObject("Shell.Application").ShellExecute "power" & k & "hell", "-c x", "", "", 0`
	if r := vbs(t, src); !hasCommand(r, "powerShell -c x") {
		t.Fatalf("commands %v", allCommands(r))
	}
}

// A script that records an operation per loop iteration keeps a bounded
// number of events, and the command after the loop is still recovered.
func TestEventLimit(t *testing.T) {
	src := "For i = 1 To 30000\r\nSet o = CreateObject(\"Scripting.FileSystemObject\")\r\nNext\r\nCreateObject(\"WScript.Shell\").Run \"cmd /c done\"\r\n"
	r := vbs(t, src)
	if !hasCommand(r, "cmd /c done") {
		t.Fatalf("commands %v", allCommands(r))
	}
	if len(r.Events) > emulation.MaxEvents+10 {
		t.Fatalf("%d events", len(r.Events))
	}
}

// A single-line If keeps its colon-separated statements inside the If.
func TestVBScriptSingleLineIfColons(t *testing.T) {
	src := "Function F(x)\r\nIf x = 1 Then F = \"one\" : Exit Function\r\nF = \"other\"\r\nEnd Function\r\nsetit:CreateObject(\"WScript.Shell\").Run \"cmd /c \" & F(2)\r\nSub setit\r\nEnd Sub\r\n"
	r := AnalyzeVBScript(context.Background(), src, "a.vbs", Options{})
	if !hasCommand(r, "cmd /c other") {
		t.Fatalf("commands %v", allCommands(r))
	}
}

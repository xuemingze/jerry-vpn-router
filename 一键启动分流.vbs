Set objShell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
baseDir = fso.GetParentFolderName(WScript.ScriptFullName)
objShell.CurrentDirectory = baseDir
objShell.Run "pythonw """ & baseDir & "\app.py""", 0, False

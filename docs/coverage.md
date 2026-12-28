# Coverage

<!-- Generated from testdata/coverage/techniques.json by TestCoveragePage. Do not edit: change the catalogue and run
     go test -run TestCoveragePage -coverage-page . -->

The 143 techniques MaldocTrace handles, the release that added each one and the tests that cover it. The page is generated from a catalogue that the test suite checks: a test that no longer exists, a release that is not in the changelog or a page that differs from the catalogue fails the build. 6 techniques have no test yet and say so; that number may only go down.

A test listed here exercises the technique; it does not prove every variant of it. Some tests need the private sample set and are skipped without it.

Tests are named as `package: TestName`; `.` is the root package. Inputs of the [regression corpus](../testdata/regression) are listed where one covers the technique.

## Formats and containers

What can be opened, and what is looked for inside it.

| Technique | Since | Covered by |
|---|---|---|
| OLE/CFB compound files (.doc, .xls, .ppt): VBA project extraction with MS-OVBA decompression, including directories with unused entries | 0.1.0 | `extractor: TestHiddenModule`<br>`extractor: TestCFBUnusedEntryMidDirectory` |
| OOXML packages (.docx, .docm, .xlsx, .xlsm, .pptm): parts, relationships and macro sheets read from the ZIP container | 0.1.0 | `.: TestTemplateInjectionReport`<br>`.: TestXLMOOXMLLoopAndRegister`<br>`extractor: TestTemplateInjectionAndDDE` |
| Raw VBA source text as input (--input-format vba) | 0.1.0 | `.: TestRecoveredExecutionSinks`<br>`.: TestPipelineVerdict`<br>`internal/webapi: TestAnalyzeLimitsAndOptions` |
| Resource limits on hostile containers: archive member size and compression ratio, nesting depth of embedded files, oversized parts reported as a limit hit | 0.1.0 | `extractor: TestZipBombRejected`<br>`extractor: TestAltChunkBeyondLimitsIsReported`<br>`.: TestEmbeddedDepthLimit` |
| Excel 4.0 (XLM) macro sheets from .xls (BIFF8 formulas decompiled from parsed tokens) and .xlsm, including hidden and very hidden sheets | 0.2.0 | `extractor: TestBIFFMacroSheet`<br>`.: TestXLMBinaryWorkbook`<br>`.: TestXLMOOXMLLoopAndRegister` |
| RTF documents: \objdata decoded the way Word reads it (parameters on control words, ignorable groups, junk characters, text in other destinations such as \panose, junk before the OLE1 header) | 0.2.0 | `extractor: TestRTFObfuscatedEquation`<br>`extractor: TestRTFObjdataOtherDestinationAndPackage`<br>`extractor: TestRTFObjectJunkBeforeHeader` |
| Encrypted .xls workbooks (FILEPASS RC4 and RC4 CryptoAPI) opened with VelvetSweatshop, common passwords or --password; cells and macro sheets decrypted | 0.3.0 | `extractor: TestBIFFDecryption`<br>`extractor: TestBIFFUnknownPassword`<br>`.: TestRegressionCorpus`<br>corpus `xls_velvetsweatshop_xlm.xls` |
| Encrypted OOXML files (EncryptionInfo/EncryptedPackage, ECMA-376 Standard and Agile) opened with the same password list | 0.3.0 | `extractor: TestOOXMLDecryption` |
| Evasive Word formats decoded in memory: Word 2003 XML and MHT with an ActiveMime VBA project, Flat OPC rebuilt into an OOXML package | 0.4.0 | `.: TestWord2003XML`<br>`.: TestFlatOPC`<br>`.: TestMHTActiveMime` |
| Excel binary workbooks (.xlsb): sheets, defined names and Excel 4.0 macro sheets read from BIFF12 records, also when the file has another extension | 1.2.0 | `extractor: TestXLSBMacroSheet`<br>`extractor: TestXLSBTokens`<br>`extractor: TestXLSBExternalDDE`<br>`.: TestRegressionCorpus`<br>corpus `xlsb_xlm_openurl.xlsb` |
| SYLK (.slk) files rebuilt as Excel 4.0 macro sheets with their Auto_Open name and emulated | 0.4.0 | `.: TestSYLKMacroSheet` |
| OneNote sections (.one): every embedded file extracted and classified by content (HTA, batch, scripts, documents; lure pictures skipped) | 0.4.0 | `.: TestOneNoteEmbeddedFiles` |
| Emails (.eml MIME and Outlook .msg): headers, URLs from the bodies, attachments and attached messages analysed as child reports | 0.4.0 | `.: TestEMLAttachmentsAnalysed`<br>`.: TestMSGAttachments` |
| ZIP (plain, ZipCrypto, WinZip AES) and 7z archives opened in memory with the passwords infected, malware, virus and --password; members and nested archives analysed | 0.4.0 | `extractor: TestZipArchivePasswords`<br>`extractor: TestSevenZipPasswords`<br>`.: TestArchiveMembersAnalysed` |
| PowerPoint 97-2003 (.ppt): VBA project and OLE objects stored zlib-compressed in ExOleObjStg records | 0.5.0 | `extractor: TestPowerPointStorages` |
| VBScript files emulated as Windows Script Host scripts: top-level statements, colon-separated calls, Public variables, the WScript object | 0.6.0 | `.: TestVBScriptTopLevelAndPublic`<br>`.: TestVBScriptSingleLineIfColons` |
| ISO 9660 images opened as containers and their files listed for analysis | 0.6.0 | `extractor: TestISOMembers` |
| MSI packages (version 4 compound files with 4096-byte sectors) and CHM help files classified as executable content | 0.6.0 | `extractor: TestCFBVersion4`<br>`payload: TestClassifyContainers` |
| VBScript classes (Class, Property Get/Let/Set, Default members, New, Me, Is) and a simulated Scripting.Dictionary | 0.8.0 | `.: TestVBScriptClassesAndDictionary` |
| Plain-text VBA inside archives and emails (exported .bas/.cls/.frm modules, macro code saved as .txt) analysed as a child report | 0.9.0 | `.: TestPlainTextVBAInArchive`<br>`.: TestVBASourceClassification` |
| UTF-16 script files with a byte-order mark (saved as "Unicode") decoded before analysis | 0.9.0 | `.: TestUTF16ScriptInput`<br>`.: TestUTF16TextRejectsBinary` |
| Windows shortcuts (.lnk) parsed per MS-SHLLINK: header, target ID list, LinkInfo, string data, extra data blocks; truncated files give a partial result | 0.9.0 | `lnk: TestSpecSample`<br>`lnk: TestTruncatedInputs`<br>`.: TestShortcutTruncated`<br>`.: TestRegressionCorpus`<br>corpus `lnk_padded_arguments.pdf.lnk` |
| PDF objects read without trusting the cross-reference table: object streams, FlateDecode, ASCIIHex, ASCII85, LZW and RunLength filters, PNG predictors | 0.9.0 | `pdf: TestFilters`<br>`pdf: TestObjectStreamAction`<br>`pdf: TestBrokenInputs` |
| PDF encrypted with the standard security handler opened when the user password is empty (RC4, AES-128, AES-256) | 0.9.0 | `pdf: TestEncryption`<br>`pdf: TestEncryptionUserPassword` |
| JScript files (.js, .jse) run by a JScript interpreter on the simulated Windows Script Host: ActiveXObject, GetObject, WScript, Enumerator, conditional compilation | 1.1.0 | `.: TestJScriptDownloadAndRun`<br>`.: TestJScriptConditionalCompilation`<br>`.: TestJScriptEnumerator`<br>`.: TestAnalyzeJScriptEntryPoint`<br>`.: TestScriptFileDetection`<br>`jscript: TestCOMMembers` |
| HTML applications and Windows Script Files with JScript blocks, alone or mixed with VBScript on the same host | 1.1.0 | `.: TestHTAWithJScript`<br>`.: TestWSFMixedLanguages` |

## Delivery and execution

How a document reaches code execution.

| Technique | Since | Covered by |
|---|---|---|
| Remote template injection: attachedTemplate relationship of OOXML documents and RTF \*\template | 0.2.0 | `.: TestTemplateInjectionReport`<br>`extractor: TestTemplateInjectionAndDDE`<br>`extractor: TestRTFObfuscatedEquation`<br>`.: TestRegressionCorpus`<br>corpus `docx_altchunk_rtf.docx` |
| External OLE object with an MHTML moniker (CVE-2021-40444) | 0.2.0 | `extractor: TestTemplateInjectionAndDDE` |
| External OLE object with an ms-msdt moniker (Follina) | 0.2.0 | **no test yet** |
| DDE and DDEAUTO fields in Word documents, including QUOTE-encoded and nested fields | 0.2.0 | `extractor: TestTemplateInjectionAndDDE`<br>`extractor: TestFieldCodesInWordBinaryText` |
| INCLUDEPICTURE, INCLUDETEXT and LINK fields with remote targets | 0.2.0 | `extractor: TestTemplateInjectionAndDDE`<br>`extractor: TestWordBinaryFieldsTemplateObjectPool` |
| Excel DDE formulas (=cmd\|'...'!A0) and DDE links | 0.2.0 | `extractor: TestDDEFormula` |
| Equation Editor exploits in RTF objects: MTEF FONT overflow (CVE-2017-11882 / CVE-2018-0802) and MATRIX overflow (CVE-2018-0798), with the bytes after the record extracted | 0.2.0 | `extractor: TestRTFObfuscatedEquation`<br>`.: TestStaticSampleRegressions`<br>`.: TestRegressionCorpus`<br>corpus `rtf_equation_destination_junk.rtf` |
| Hyperlinks on pictures and cells of phishing workbooks | 0.2.0 | `extractor: TestShapeHyperlinkUTF16`<br>`.: TestStaticSampleRegressions` |
| QR-code lures in documents | 0.2.0 | `.: TestStaticSampleRegressions` |
| Word 97-2003 (.doc): remote attached template (SttbfAssoc) and field codes in every story (headers, footnotes, comments, text boxes) | 0.3.1 | `extractor: TestWordBinaryFieldsTemplateObjectPool`<br>`extractor: TestWordLocalTemplateIgnored` |
| Word 97-2003 ObjectPool objects: class and ProgID, OLE Packages (label, original and temp path), URL monikers of linked objects (CVE-2017-0199 pattern), Equation Native data | 0.3.1 | `extractor: TestWordBinaryFieldsTemplateObjectPool`<br>`extractor: TestParseOle10Native` |
| Embedded and linked OLE objects of .xls (MBD storages) and OOXML (embeddings/): linked URL monikers, OLE Packages with scripts, embedded documents analysed recursively as children | 0.4.0 | `.: TestXLSLinkedAndEmbeddedObjects`<br>`.: TestDocxEmbeddedPackageScript`<br>`.: TestRegressionCorpus`<br>corpus `xls_ole2link.xls` |
| PDF carried by an Office document: active-content markers (/JavaScript, /OpenAction, /Launch..., also behind #xx name escapes) and link targets | 0.4.0 | `.: TestXLSLinkedAndEmbeddedObjects`<br>`payload: TestDescribePDF` |
| IQY web queries that make Excel fetch a URL | 0.4.0 | `.: TestIQY` |
| DDE formulas in CSV and SYLK cells | 0.4.0 | `.: TestCSVDDE`<br>`.: TestSYLKDDE` |
| Embedded Shell.Explorer.1 browser objects (CVE-2026-21509) and the URL they open, in OOXML and RTF | 0.5.0 | `.: TestShellExplorerObject`<br>`.: TestShellExplorerInArchive`<br>`extractor: TestRTFShellExplorerObject` |
| Equation Editor exploits behind randomized MTEF headers, size-prefixed OLE1 native data and case-mangled stream names | 0.5.1 | `extractor: TestMTEFRandomizedHeader`<br>`extractor: TestEquationInMangledOle10Native`<br>`extractor: TestRTFObjectJunkBeforeHeader` |
| altChunk imports in .docx (RTF, HTML, MHT merged by Word on open) analysed as embedded files, also when padded past the part size limit | 0.5.1 | `extractor: TestAltChunkImport`<br>`extractor: TestAltChunkLargerThanModuleLimit`<br>`extractor: TestAltChunkBeyondLimitsIsReported`<br>`.: TestRegressionCorpus`<br>corpus `docx_altchunk_rtf.docx` |
| RTF OLE Package objects: the carried file is extracted with its name and analysed on its own | 0.7.0 | `extractor: TestRTFObjdataOtherDestinationAndPackage` |
| Shortcut command line (target and arguments) analysed like an emulated command: cmd, mshta, PowerShell -EncodedCommand, indicators | 0.9.0 | `.: TestShortcutPowerShellTricks`<br>`.: TestShortcutMshtaIndicator`<br>`.: TestShortcutPlainProgramIsNotACommand`<br>`.: TestRegressionCorpus`<br>corpus `lnk_padded_arguments.pdf.lnk` |
| Data appended after a shortcut (padding, or a script the command reads back from the .lnk itself), also for shortcuts inside archives | 0.9.0 | `.: TestShortcutOverlayAndArchive`<br>`lnk: TestUnterminatedExtraData`<br>`lnk: TestBuilderRoundTrip` |
| PDF JavaScript from /OpenAction, /AA of pages, the /Names tree and XFA forms, each with the trigger that runs it | 0.9.0 | `pdf: TestActionsAndScripts`<br>`pdf: TestObjectStreamAction`<br>`.: TestPDFAttachmentAnalysed` |
| PDF JavaScript exploit patterns: Acrobat exploit APIs (util.printf...), heap sprays, %u shellcode kept as an artifact | 0.9.0 | `.: TestPDFJavaScriptExploit` |
| PDF /Launch actions reported as commands, with -EncodedCommand decoded | 0.9.0 | `.: TestPDFLaunchCommand`<br>`pdf: TestActionsAndScripts` |
| PDF /URI and /SubmitForm targets as indicators, and links to an archive, executable or IP address reported as payload links | 0.9.0 | `.: TestPDFPayloadLink`<br>`pdf: TestActionsAndScripts` |
| PDF attachments (/EmbeddedFiles, exportDataObject) extracted and analysed as children | 0.9.0 | `.: TestPDFAttachmentAnalysed`<br>`pdf: TestActionsAndScripts` |
| PDF link covering most of a page or an image-only page reported as a phishing lure | 0.9.0 | **no test yet** |
| Script stages across languages: a VBScript that writes and launches a JScript file, and the reverse | 1.1.0 | `.: TestVBScriptWritesAndLaunchesJScript`<br>`.: TestJScriptWritesAndLaunchesVBScript` |

## Evasion

Tricks that hide the code from analysis tools.

| Technique | Since | Covered by |
|---|---|---|
| Payload hidden in the document body and read back through ActiveDocument.Paragraphs(n).Range.Text (Word 97-2003 piece table and .docx) | 0.1.0 | `.: TestDocumentBodyDropperChain`<br>`.: TestSampleDocumentBodyPayload`<br>`extractor: TestWordXMLText` |
| Endless or very long loops: bounded interpreters (step, loop and call-depth limits) for VBA and XLM, reported as a partial analysis | 0.1.0 | `.: TestBoundedExecution`<br>`.: TestGoToLoopIsBounded`<br>`emulation: TestXLMBudget` |
| VBA stomping detection: string literals compiled into the p-code but absent from the module source | 0.2.0 | `.: TestStompingDetection`<br>`.: TestStompingCROnlySource`<br>`.: TestRegressionCorpus`<br>corpus `doc_vba_stomping.doc` |
| Hidden and very hidden Excel 4.0 macro sheets with Auto_Open names | 0.2.0 | `.: TestXLMBinaryWorkbook`<br>`.: TestXLMOOXMLLoopAndRegister`<br>`.: TestRegressionCorpus`<br>corpus `xls_velvetsweatshop_xlm.xls` |
| XLM anti-sandbox probes (GET.WORKSPACE, GET.WINDOW, GET.CELL) answered with plausible values so the macro takes its real branch | 0.2.0 | `.: TestXLMOOXMLLoopAndRegister` |
| Payload hidden in worksheet cells (Sheets/Worksheets, Range, Cells) read or written by the macro | 0.2.0 | `.: TestVBAReadsCellsPropertiesAndVariables` |
| Payload hidden in built-in and custom document properties (OLE property sets, docProps/*.xml) | 0.2.0 | `.: TestVBAReadsCellsPropertiesAndVariables`<br>`extractor: TestOLEPropertySet`<br>`extractor: TestTemplateInjectionAndDDE` |
| Payload hidden in Word document variables of .docx files (word/settings.xml) | 0.2.0 | `.: TestVBAReadsCellsPropertiesAndVariables`<br>`extractor: TestTemplateInjectionAndDDE` |
| Payload hidden in UserForm controls (TextBox.Text, Label.Caption) | 0.2.0 | **no test yet** |
| Payload hidden in document variables of Word 97-2003 files (StwUser table) | 0.3.1 | `extractor: TestWordDocumentVariables`<br>`.: TestDocumentVariableDropper` |
| Stomped modules rebuilt from p-code by a decompiler (VBA6/VBA7, 32- and 64-bit, Declare with Lib and Alias) and emulated from the rebuilt code | 0.5.0 | `vba/pcode: TestDecompileStatements`<br>`vba/pcode: TestDecompileDeclare`<br>`.: TestStompedSamplesRecoveredFromPCode` |
| Hidden VBA modules (EvilClippy): present in the dir stream but missing from the PROJECT stream | 0.5.0 | `extractor: TestHiddenModule`<br>`extractor: TestProjectStreamModules` |
| OLE objects identified by their storage CLSID when CompObj is missing or forged, or the RTF class name is empty or a decoy | 0.5.0 | `.: TestShellExplorerObject`<br>`extractor: TestRTFShellExplorerObject`<br>`extractor: TestFormatCLSID` |
| Branch that depends on run-time state (size of a downloaded file) explored speculatively, with its events marked speculative | 0.6.0 | `.: TestVBScriptSpeculativeBranch` |
| Password-protected OneNote section: encrypted embedded data of no known type reported as suspicious, not as shellcode | 0.6.0 | `.: TestOneNoteEncryptedSection`<br>`payload: TestShellcodeRandomDataNoStubs` |
| Self-decrypting macros through the VBE object model (CodeModule.Lines, ReplaceLine, InsertLines): the decrypted code runs and the revealed lines are reported | 0.7.0 | `.: TestSelfDecryptingMacroVirus`<br>`.: TestCodeModificationRule`<br>`.: TestRegressionCorpus`<br>corpus `vba_selfmod_vbe.bas` |
| Self-replicating macro viruses: code written into Normal.dotm reported as vba_self_replication, with Options.VirusProtection being turned off | 0.7.0 | `.: TestSelfDecryptingMacroVirus`<br>`.: TestCodeModificationRule` |
| Payload hidden in marked comment lines of a script, read back by a later stage (self_read_payload) | 0.8.0 | `.: TestSelfReadPayloadAcrossStages` |
| Environment checks through WMI queries (Win32_Service, Win32_OperatingSystem...) answered as a plausible Windows 10 machine | 0.8.0 | `.: TestWMIServicesQuery` |
| Payload placed in an On Error GoTo handler and reached with Err.Raise; Resume <label> leaves the handler | 0.9.0 | `.: TestErrRaiseJumpsToHandler`<br>`.: TestOnErrorGoToZeroAndMissingLabel` |
| Loader checks on its own download: FileExists/FolderExists see the files the script created, and a simulated HTTP body has a plausible size | 0.9.0 | `.: TestVBScriptFileExistsAfterWrite`<br>`.: TestVBScriptDownloadSizeCheck` |
| Decoders that need more steps than the default budget: the budget is extended while the run still produces events or larger strings, an idle loop stops at the base budget | 0.9.0 | `.: TestAdaptiveStepBudgetExtendsProgressingRun`<br>`.: TestAdaptiveStepBudgetStopsIdleLoop` |
| Shortcut tricks: arguments padded with whitespace, document or browser icon on a cmd/powershell/mshta target, .pdf.lnk double extension, minimized window | 0.9.0 | `.: TestShortcutPowerShellTricks`<br>`.: TestRegressionCorpus`<br>corpus `lnk_padded_arguments.pdf.lnk` |
| Shortcut with a decoy document in one target field or a malformed LinkInfo: the program the arguments belong to is found and the mismatch reported | 0.9.0 | `.: TestShortcutDecoyTarget`<br>`lnk: TestCandidatesSkipMalformed` |
| Shortcut with very long arguments or a target on a WebDAV or SMB share | 0.9.0 | **no test yet** |
| JScript written for another host (Node.js, a browser) that loops on an object JScript lacks is stopped and reported, not run to the time limit | 1.1.0 | `.: TestJScriptLoopOnMissingHostObject` |

## Obfuscation

Encodings and constructions that are undone.

| Technique | Since | Covered by |
|---|---|---|
| Static constant folding of Chr, StrReverse, Replace and concatenation, each value with the method that rebuilt it | 0.1.0 | `.: TestReconstructedStringsHiddenByDefault` |
| Strings built at run time by the VBA interpreter: procedures, ByRef parameters, named arguments, arrays, string built-ins | 0.1.0 | `.: TestPrecedenceAndArrays`<br>`.: TestByRefParameterWriteBack`<br>`vba/runtime: TestStringBuiltinsMatchRuneSlicing` |
| PowerShell 'ht'+'tp' string concatenations folded before URLs are extracted, joined URLs split | 0.1.0 | `payload: TestFoldPowerShellConcat`<br>`.: TestPowerShellConcatenationResolvedBeforeURLs`<br>`indicators: TestJoinedURLsAreSplit` |
| UTF-7 encoded shellcode buffers passed to MultiByteToWideChar(CP_UTF7) | 0.1.0 | `payload: TestDecodeUTF7`<br>`.: TestUTF7ShellcodeBufferRecovered` |
| Self-decoding Excel 4.0 macros: XLM interpreter following GOTO, RUN, IF, WHILE/FOR/NEXT and RETURN and applying FORMULA, SET.VALUE and SET.NAME; formulas written at run time are listed | 0.2.0 | `emulation: TestXLMControlFlow`<br>`emulation: TestParseXLM`<br>`.: TestXLMBinaryWorkbook` |
| Binary payload stored as hex text split across string literals, recovered statically | 0.3.0 | `.: TestHexLiteralShellcodeProfiled` |
| Base64 decoded through MSXML DOMDocument bin.base64/bin.hex elements, XOR with a key converted to bytes through ADODB.Stream (charset, position) | 0.3.1 | `.: TestDocumentVariableDropper` |
| Batch files expanded like cmd.exe: set fragments, %VAR%, %VAR:~start,len%, %VAR:old=new%, !VAR!, ^ escapes, a junk line before @echo off, set chains joined with & | 0.6.0 | `payload: TestDeobfuscateBatch`<br>`payload: TestBatchSetChain`<br>`.: TestOneNoteObfuscatedBatch` |
| VBScript code built as a string and run with Execute/ExecuteGlobal | 0.6.0 | `.: TestVBScriptExecute`<br>`.: TestOneNoteVBScriptStages` |
| PowerShell started through cmd /c or %ComSpec% with abbreviated, mixed-case switches: the wrapper is removed and -EncodedCommand decoded | 0.7.0 | `payload: TestUnwrapShellAndEncodedCommand` |
| Static PowerShell deobfuscation: string decoder functions (character skip with reversal, hex XOR with a constant), iex through a variable, +, -f, [char], -replace folding, Windows APIs of the result | 0.8.0 | `payload: TestDeobfuscatePowerShellStringFunctionAndIex`<br>`payload: TestDeobfuscatePowerShellHexXor`<br>`payload: TestDeobfuscatePowerShellLiteralsUntouched` |
| JavaScript from obfuscator.io (rotated string array, Base64 + RC4 decoder, decoder aliases): strings resolved statically | 0.8.0 | `payload: TestResolveObfuscatorIO` |
| Procedures shuffled into blocks chained by GoTo (labels and line numbers, out of nested blocks) run in execution order | 0.9.0 | `.: TestGoToFollowsLabels`<br>`.: TestGoToOutOfNestedBlocksAndLineNumbers` |
| VBScript Eval of an expression or a function name (phase dispatch loaders) | 0.9.0 | `.: TestVBScriptEvalDispatch` |
| PDF JavaScript literals hidden with unescape and String.fromCharCode decoded before indicators are extracted | 0.9.0 | `.: TestPDFJavaScriptExploit` |
| Script Encoder text (.jse, .vbe, JScript.Encode and VBScript.Encode blocks) decoded before it runs | 1.1.0 | `.: TestEncodedScripts`<br>`.: TestDecodeScriptEncoder` |
| JScript code built at run time and passed to eval or the Function constructor, reported as a decoded payload | 1.1.0 | `.: TestJScriptEvalDecodedString`<br>`.: TestJScriptFunctionConstructor`<br>`.: TestJScriptStringBuilding` |

## Payloads

What is recovered at the end of the chain.

| Technique | Since | Covered by |
|---|---|---|
| Commands run through Shell, WScript.Shell Run/Exec and WMI Win32_Process.Create, with module and line of the call | 0.1.0 | `.: TestRecoveredExecutionSinks`<br>`.: TestUnknownReceiverPreservesEvidence` |
| PowerShell -EncodedCommand decoded, with its URLs traced to the decoded payload | 0.1.0 | `.: TestRecoveredExecutionSinks`<br>`.: TestBase64CommandNotRepeated`<br>`payload: TestUnwrapShellAndEncodedCommand`<br>`.: TestRegressionCorpus`<br>corpus `vbs_loader.vbs` |
| certutil -decode reproduced over a virtual file system built from what the macro wrote; an input the macro never wrote is reported, not invented | 0.1.0 | `.: TestDocumentBodyDropperChain`<br>`.: TestCertutilInputNotWrittenIsReported`<br>`.: TestSampleDocumentBodyPayload` |
| Scripts passed to ScriptControl.AddCode reported as script payloads with their function calls, not as command lines | 0.1.0 | `.: TestScriptControlIsNotACommand`<br>`.: TestScriptControlUndefinedFunction` |
| Buffers handed to declared Windows APIs through simulated VarPtr pointers, shown in full when no decoding applies | 0.1.0 | `.: TestUTF7ShellcodeBufferRecovered`<br>`.: TestUndecodableBufferShownInFull` |
| Files the macro or script writes (SaveAs2, FileSystemObject, ADODB.Stream.SaveToFile) kept as artifacts with path and hash | 0.1.0 | `.: TestNamedArgumentsParsed`<br>`.: TestDocumentBodyDropperChain`<br>`.: TestDocumentVariableDropper` |
| Download and run through XMLHTTP/WinHttp and ADODB.Stream: the URL and the saved path are reported, the content is not fetched | 0.1.0 | `.: TestVBScriptDownloadSizeCheck` |
| File type identification of payloads from their headers (PE, OLE/CFB, PDF, scripts, shortcuts) | 0.1.0 | `.: TestSampleDocumentBodyPayload`<br>`payload: TestDescribePDF`<br>`payload: TestClassifyContainers` |
| XLM EXEC, CALL and REGISTER with API aliases (URLDownloadToFileA, WinExec...) simulated as commands and downloads; FOPEN/FWRITE as file writes | 0.2.0 | `.: TestXLMBinaryWorkbook`<br>`.: TestXLMOOXMLLoopAndRegister`<br>`emulation: TestXLMFileWrite` |
| VBA reaching Excel 4.0 macros through ExecuteExcel4Macro and Application.Run | 0.2.0 | `.: TestVBAReadsCellsPropertiesAndVariables` |
| Shellcode API hashing resolved to module!function: classic ROR13 block_api hashes and the seeded, chained variant | 0.3.0 | `payload: TestROR13KnownValue`<br>`payload: TestProfileReverseHTTPSClassic`<br>`payload: TestProfileSeededHashes` |
| Stager configuration from shellcode: reverse_http(s) host, port, URI, User-Agent and Host header, reverse_tcp IP and port, reported as indicators | 0.3.0 | `payload: TestProfileReverseHTTPSClassic`<br>`payload: TestProfileSeededHashes`<br>`payload: TestProfileReverseTCP` |
| Shellcode XOR decoder stubs and single-byte XOR keys that reveal URLs; PE files, text and random data are not profiled as shellcode | 0.3.0 | `payload: TestProfileXORLayers`<br>`payload: TestProfileSkipsFilesAndNoise`<br>`payload: TestShellcodeRandomDataNoStubs` |
| PE profile: subsystem, entry point, sections with entropy and RWX flags, grouped imports, .NET and UPX markers, overlay, PDB path | 0.3.0 | `payload: TestDescribePE` |
| Commands that JScript or VBScript run through a WScript.Shell handed to ScriptControl.AddObject | 0.3.1 | `.: TestDocumentVariableDropper` |
| Dropped JAR files identified with their main class | 0.3.1 | `.: TestDocumentVariableDropper`<br>`.: TestSampleRegressions` |
| Script stages written to disk and launched with wscript/cscript followed stage by stage as child reports, with WScript.ScriptFullName and WScript.Arguments set from the launch command | 0.6.0 | `.: TestOneNoteVBScriptStages`<br>`.: TestSelfReadPayloadAcrossStages`<br>`.: TestRegressionCorpus`<br>corpus `vbs_second_stage.vbs` |
| Base64 literals decoded by [Convert]::FromBase64String inside a PowerShell command (UTF-8 or UTF-16LE text, such as C# loaders compiled in memory) | 0.7.0 | `payload: TestFromBase64Literals` |
| PowerShell stage that reads back a Base64 file the script dropped, from an offset | 0.8.0 | `payload: TestPowerShellFileReads` |
| Script that downloads with XMLHTTP and runs PowerShell reported as script_download_execute | 0.8.0 | **no test yet** |
| WMI process creation through SWbemLocator, Methods_("Create").InParameters.SpawnInstance_() and ExecMethod_ | 0.9.0 | `.: TestVBScriptWMILocatorExecMethod` |
| Startup-folder persistence resolved through WshShell.SpecialFolders | 0.9.0 | `.: TestVBScriptSpecialFoldersStartup` |
| Files a command line writes with echo and decodes with certutil -decode / -decodehex rebuilt (hex batch stage, Base64 appended in parts) | 1.0.1 | `payload: TestEchoDecodeHexBatch`<br>`payload: TestEchoDecodeBase64Appended` |
| Configuration of a GuLoader PowerShell stage: payload file, script offset, registry persistence, relaunch method | 1.1.0 | `malconf: TestGuLoaderPowerShellStage` |
| Configuration of a Cobalt Strike beacon (settings table in clear or XORed with 0x2E or 0x69): servers, URIs, user agent, sleep, watermark, public key | 1.1.0 | `malconf: TestCobaltStrikeBeacon` |
| Address a PowerShell shellcode runner downloads its code from, reported as a configuration and as indicators | 1.1.0 | `malconf: TestPowerShellShellcodeRunner`<br>`.: TestMalwareConfigInReport` |
| JScript loader that tests the downloaded text before writing and running it: the command is recovered | 1.1.0 | `.: TestJScriptDownloadedTextIsNotEmpty` |

## Reports and integrations

What comes out.

| Technique | Since | Covered by |
|---|---|---|
| Text and JSON reports with evidence IDs (event-N, command-N, payload-N): a long value is printed once and referenced elsewhere | 0.1.0 | `.: TestBase64CommandNotRepeated`<br>`.: TestScriptControlIsNotACommand`<br>`.: TestTextOmitsIndicatorsAndLimitations` |
| --show-strings: deduplicated reconstructed strings with module, procedure and line | 0.1.0 | `.: TestReconstructedStringsHiddenByDefault` |
| --dump-payloads: decoded payloads and dropped files saved with neutral extensions and a manifest, never overwriting | 0.1.0 | `cmd/maldoctrace: TestDumpPayloads`<br>`cmd/maldoctrace: TestDumpFlagEndToEnd`<br>`cmd/maldoctrace: TestArtifactKind` |
| A panic in a pipeline stage becomes a diagnostic and earlier evidence is kept | 0.1.0 | `.: TestRecoveredPanicBecomesDiagnostic` |
| Batch jsonl output with --recursive (one JSON line per file) | 0.1.0 | **no test yet** |
| List of what was checked when nothing is found (checks) | 0.3.1 | `extractor: TestWordBinaryFieldsTemplateObjectPool` |
| Verdict (malicious, suspicious, clean, unknown) with a 0-100 risk score and reasons; a partial analysis or a PDF without active content is unknown, never clean | 0.4.0 | `.: TestVerdictLevels`<br>`.: TestPipelineVerdict`<br>`.: TestPDFPlainIsUnknown` |
| --fail-on suspicious\|malicious turns the verdict into exit code 3 | 0.4.0 | `cmd/maldoctrace: TestFailOn`<br>`.: TestVerdictAtLeast` |
| Creation and modification times of OLE storages for the case timeline | 0.5.0 | `extractor: TestStorageTimes` |
| Execution chain: every layer (archive member, embedded object, command, decoded payload...) in one tree with type, hash, verdict and indicators | 0.9.0 | `.: TestExecutionChain`<br>`.: TestShortcutOverlayAndArchive` |
| STIX 2.1 bundle (--format stix): malware-analysis object, file/process/url/ipv4 observables, indicators with patterns and confidence, relationships | 0.9.0 | `export: TestSTIXBundle`<br>`export: TestUUID5` |
| MISP event (--format misp): file and process objects with references, network attributes with to_ids, verdict tags | 0.9.0 | `export: TestMISPEvent` |
| Shortcut metadata of the machine that made the link: NetBIOS name, tracker droid, volume serial, target timestamps | 0.9.0 | `lnk: TestSpecSample`<br>`.: TestShortcutPowerShellTricks` |
| MITRE ATT&CK techniques on static findings and commands | 1.0.0 | `attack: TestForCommand`<br>`attack: TestNamesCoverMappings`<br>`internal/webapi: TestAnalyzeAllFormats` |
| Web version engine entry point: text, JSON, STIX and MISP outputs from one call, input size and format checks, recovered files as a ZIP encrypted with the password infected | 1.0.0 | `internal/webapi: TestAnalyzeAllFormats`<br>`internal/webapi: TestAnalyzeLimitsAndOptions`<br>`internal/webapi: TestZip` |
| Code similarity hash (mdt-code-1): the same macro or script with renamed identifiers, changed literals, junk code and reordered procedures hashes alike | 1.1.0 | `similarity: TestVBAVariantsHashAlike`<br>`similarity: TestSetIgnoresModuleLayout`<br>`similarity: TestJScriptVariants`<br>`similarity: TestPowerShellVariants`<br>`similarity: TestXLMVariants`<br>`.: TestCodeSimilarityInReport` |
| cluster command: groups reports whose code has the same or a near similarity hash | 1.1.0 | `cmd/maldoctrace: TestClusterItems` |
| serve mode: analysis over HTTP (raw body or multipart upload; JSON, text, STIX and MISP), with size, time and concurrency limits and an optional bearer token | 1.1.0 | `internal/httpapi: TestAnalyzeRawBody`<br>`internal/httpapi: TestAnalyzeMultipartAndFormats`<br>`internal/httpapi: TestRejections`<br>`internal/httpapi: TestHealthNeedsNoToken`<br>`internal/httpapi: TestBusy` |
| Golden-file regression corpus: one synthetic input per technique, with the whole report pinned | 1.1.0 | `.: TestRegressionCorpus`<br>`.: TestRegressionInputs` |

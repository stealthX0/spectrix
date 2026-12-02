# 8. Malware & IOC Analysis: Attachment and static analysis

Code: `mal-static@1/20251/2` · template mal-static@1 · variant docx-packed · self-check: passed

The SOC asked you to triage a sample before anyone runs it. Northwind Health hunts across endpoints with its EDR’s file search.

## Exhibit A: Attachment headers (first 8 bytes, hex)

```text
 1  File                 Size    First bytes
 2  -------------------  ------  -----------------------
 3  statement_march.pdf  208 KB  25 50 44 46 2D 31 2E 37
 4  brief_v3.docx        347 KB  50 4B 03 04 14 00 06 00
 5  site_photo_02.jpg    163 KB  FF D8 FF E0 00 10 4A 46
 6  terms.docx           491 KB  4D 5A 90 00 03 00 00 00
```

## Exhibit B: Static analysis of terms.docx

```text
 1  SHA256: a6712f37999ad8455af7c1101e9233a40f7368e82edd3ee34a843d1e41b2f474
 2  Sections (name, raw size, entropy 0-8):
 3    UPX0  0  entropy 8.00 (virtual only)
 4    UPX1  417 KB  entropy 7.97
 5    .rsrc  4 KB  entropy 3.04
 6  Imports in the file as shipped: LoadLibraryA, GetProcAddress (2 functions)
 7  APIs resolved at run time in the sandbox: GetAsyncKeyState, SetWindowsHookExA, CloseHandle, Sleep, HttpSendRequestA, GetModuleHandleA, InternetOpenUrlA, RegSetValueExA, RegOpenKeyExA
 8  Strings of interest:
 9    "Local\mzcc3640af"
10    "This program cannot be run in DOS mode."
11    "https://secure-docs.invalid/gate.php"
12    "%APPDATA%\Updater\upd.exe"
13    "Microsoft Visual C++ Runtime Library"
14    "Software\Microsoft\Windows\CurrentVersion\Run"
```

## Task 1 (single, 1 pt, Static malware analysis)

Which attachment is really a Windows executable?

- statement_march.pdf
- terms.docx
- brief_v3.docx
- site_photo_02.jpg

**Key:** terms.docx

**Why:** Extensions can be anything; magic bytes cannot lie as easily. terms.docx starts with “MZ”, so it is an executable dressed as a DOCX.

**Per option / row:**
- statement_march.pdf: It starts with %PDF (25 50 44 46): a real PDF.
- terms.docx: Correct: it starts with 4D 5A (“MZ”), the DOS/PE header, whatever its .docx extension says.
- brief_v3.docx: It starts with PK (50 4B 03 04): a ZIP container, which is what a .docx is.
- site_photo_02.jpg: It starts with FF D8 FF: a real JPEG.

**Hints:** 1) Compare each header with the file type its name claims. 2) Windows executables start with MZ (4D 5A).

**Takeaway:** Trust magic bytes, not extensions.

Evidence: A:6

## Task 2 (single, 1 pt, Static malware analysis)

Is terms.docx packed?

- No: normal entropy and a full import table
- Yes: near-8 entropy and only two imports
- It is a .NET assembly, so packing does not apply
- Cannot tell without a code signature

**Key:** Yes: near-8 entropy and only two imports

**Why:** Packed files have high-entropy (compressed or encrypted) sections and a tiny import table, because the real imports are resolved after unpacking at run time.

**Per option / row:**
- No: normal entropy and a full import table: The UPX1 section is close to 8 and the shipped import table has two functions: it is packed.
- Yes: near-8 entropy and only two imports: Correct: UPX sections with entropy close to 8 and an import table of just LoadLibraryA and GetProcAddress mean the real code is compressed.
- It is a .NET assembly, so packing does not apply: Nothing in Exhibit B points to .NET, and .NET files can be packed too.
- Cannot tell without a code signature: Signing says nothing about packing; entropy and imports do.

**Hints:** 1) Look at the entropy values. 2) Compare the shipped imports with the ones resolved at run time.

**Takeaway:** High entropy + tiny import table = packed.

Evidence: B:2,3,4,5,6

## Task 3 (multi, 1 pt, Static malware analysis)

Which capabilities do the run-time APIs indicate? Select 3.

- Registry Run key persistence
- Debugger detection
- Keystroke logging
- HTTP communication
- Code injection into other processes
- Screen capture

**Key:** HTTP communication, Registry Run key persistence, Keystroke logging

**Why:** API names reveal intent: InternetOpenUrlA for http communication, RegSetValueExA for registry run key persistence, SetWindowsHookExA for keystroke logging. LoadLibraryA and GetProcAddress alone only show dynamic loading.

**Per option / row:**
- Registry Run key persistence: Correct: RegSetValueExA and RegOpenKeyExA appear among the resolved APIs.
- Debugger detection: None of IsDebuggerPresent, CheckRemoteDebuggerPresent appear in Exhibit B.
- Keystroke logging: Correct: SetWindowsHookExA and GetAsyncKeyState appear among the resolved APIs.
- HTTP communication: Correct: InternetOpenUrlA and HttpSendRequestA appear among the resolved APIs.
- Code injection into other processes: None of VirtualAllocEx, WriteProcessMemory, CreateRemoteThread appear in Exhibit B.
- Screen capture: None of BitBlt, GetDC appear in Exhibit B.

**Hints:** 1) Use the run-time API list, not the shipped imports. 2) Which APIs read keys, touch other processes or talk HTTP?

**Takeaway:** Map imported APIs to capabilities.

Evidence: B:7

## Task 4 (multi, 1 pt, Extracting IOCs)

Which strings are useful IOCs to hunt for? Select 3.

- This program cannot be run in DOS mode.
- Microsoft Visual C++ Runtime Library
- Local\mzcc3640af
- %APPDATA%\Updater\upd.exe
- https://secure-docs.invalid/gate.php

**Key:** https://secure-docs.invalid/gate.php, Local\mzcc3640af, %APPDATA%\Updater\upd.exe

**Why:** Good IOCs are specific to this sample: its C2 URL, mutex and install path. System library names, runtime messages and connectivity-check sites appear in countless clean programs.

**Per option / row:**
- This program cannot be run in DOS mode.: The standard DOS stub message in every Windows executable.
- Microsoft Visual C++ Runtime Library: A compiler runtime message found in many legitimate programs.
- Local\mzcc3640af: Correct: a unique mutex that EDR can search for on every host.
- %APPDATA%\Updater\upd.exe: Correct: the path the sample installs itself to.
- https://secure-docs.invalid/gate.php: Correct: a specific C2 URL to block and search proxy logs for.

**Hints:** 1) Would the string also appear in clean software? 2) Which strings name something unique to this sample?

**Takeaway:** IOCs must be specific; generic strings are noise.

Evidence: B:9,11,12

## Walkthrough

1. terms.docx starts with MZ: an executable with a .docx name.
2. UPX sections near entropy 8 and two shipped imports: packed.
3. Capabilities from the run-time APIs: http communication, registry run key persistence, keystroke logging.
4. Candidates lose points by listing kernel32.dll or a connectivity-check site as IOCs.

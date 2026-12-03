# 8. Malware & IOC Analysis: Attachment and static analysis

Code: `mal-static@5/20251/2` · template mal-static@5 · variant docx-packed · self-check: passed

The SOC asked you to triage a sample before anyone runs it. Arcadia Software hunts across endpoints with its EDR’s file search.

## Exhibit A: Attachment headers (first 8 bytes, hex)

```text
 1  File                  Size    First bytes
 2  --------------------  ------  -----------------------
 3  remittance_q3.pdf     208 KB  25 50 44 46 2D 31 2E 37
 4  meeting_minutes.docx  347 KB  50 4B 03 04 14 00 06 00
 5  receipt_1104.jpg      163 KB  FF D8 FF E0 00 10 4A 46
 6  policy_update.docx    491 KB  4D 5A 90 00 03 00 00 00
```

## Exhibit B: Static analysis of the quarantined sample

```text
 1  SHA256: 5af7c1101e9233a40f7368e82edd3ee34a843d1e41b2f47483cf1569bf814aac
 2  Sections (name, raw size, entropy 0-8):
 3    UPX0  0 KB  entropy 0.00 (empty on disk; filled at run time)
 4    UPX1  417 KB  entropy 7.97
 5    .rsrc  4 KB  entropy 3.04
 6  Imports in the file as shipped: LoadLibraryA, GetProcAddress, VirtualProtect, ExitProcess (4 functions)
 7  APIs resolved at run time in the sandbox: GetDC, BitBlt, CloseHandle, Sleep, CheckRemoteDebuggerPresent, GetModuleHandleA, IsDebuggerPresent, InternetOpenUrlA, HttpSendRequestA
 8  Strings of interest:
 9    "This program cannot be run in DOS mode."
10    "https://mail-check.invalid/gate.php"
11    "Local\vr5d2cb654"
12    "C:\Users\Public\msupd.exe"
13    "kernel32.dll"
```

## Task 1 (single, 1 pt, Static malware analysis)

Which attachment is really a Windows executable?

- remittance_q3.pdf
- policy_update.docx
- meeting_minutes.docx
- receipt_1104.jpg

**Key:** policy_update.docx

**Why:** Extensions can be anything; magic bytes cannot lie as easily. policy_update.docx starts with “MZ”, so it is an executable dressed as a DOCX.

**Per option / row:**
- remittance_q3.pdf: It starts with %PDF (25 50 44 46): a real PDF.
- policy_update.docx: Correct: it starts with 4D 5A (“MZ”), the DOS/PE header, whatever its .docx extension says.
- meeting_minutes.docx: It starts with PK (50 4B 03 04): a ZIP container, which is what a .docx is.
- receipt_1104.jpg: It starts with FF D8 FF: a real JPEG.

**Hints:** 1) Compare each header with the file type its name claims. 2) Windows executables start with MZ (4D 5A).

**Takeaway:** Trust magic bytes, not extensions.

Evidence: A:6

## Task 2 (single, 1 pt, Static malware analysis)

Is the sample analysed in Exhibit B packed?

- No: normal entropy and a full import table
- Yes: near-8 entropy and a tiny import table
- It is a .NET assembly, so packing does not apply
- Cannot tell without a code signature

**Key:** Yes: near-8 entropy and a tiny import table

**Why:** Packed files usually show high-entropy (compressed or encrypted) sections and a tiny import table, because the real imports are resolved after unpacking at run time. Section names such as UPX0/UPX1 point to the packer.

**Per option / row:**
- No: normal entropy and a full import table: The UPX1 section is close to 8 and the shipped import table holds only a few loader functions: it is packed.
- Yes: near-8 entropy and a tiny import table: Correct: an empty UPX0 section, a UPX1 section with entropy close to 8 and a shipped import table of a few loader functions (LoadLibraryA, GetProcAddress, VirtualProtect) mean the real code is compressed.
- It is a .NET assembly, so packing does not apply: Nothing in Exhibit B points to .NET, and .NET files can be packed too.
- Cannot tell without a code signature: Signing says nothing about packing; entropy and imports do.

**Hints:** 1) Look at the entropy values. 2) Compare the shipped imports with the ones resolved at run time.

**Takeaway:** High entropy plus a tiny import table strongly suggests packing.

Evidence: B:2,3,4,5,6

## Task 3 (multi, 1 pt, Extracting IOCs)

Which strings are useful IOCs to hunt for? Select 3.

- This program cannot be run in DOS mode.
- kernel32.dll
- Local\vr5d2cb654
- C:\Users\Public\msupd.exe
- https://mail-check.invalid/gate.php

**Key:** https://mail-check.invalid/gate.php, Local\vr5d2cb654, C:\Users\Public\msupd.exe

**Why:** Good IOCs are specific to this sample: its C2 URL, mutex and install path. System library names, runtime messages and connectivity-check sites appear in countless clean programs.

**Per option / row:**
- This program cannot be run in DOS mode.: The standard DOS stub message found in almost every Windows executable.
- kernel32.dll: A core Windows library that almost every program uses.
- Local\vr5d2cb654: Correct: a unique mutex that EDR can search for on every host.
- C:\Users\Public\msupd.exe: Correct: the path the sample installs itself to.
- https://mail-check.invalid/gate.php: Correct: a specific C2 URL to block and search proxy logs for.

**Hints:** 1) Would the string also appear in clean software? 2) Which strings name something unique to this sample?

**Takeaway:** IOCs must be specific; generic strings are noise.

Evidence: B:10,11,12

## Task 4 (single, 1 pt, Static malware analysis)

You now want to watch the sample run. What is the safest approach?

- Open it on the file server to see what it touches
- Upload it to a public multi-scanner first
- Run it on an analyst laptop with Wi-Fi switched off
- Run it in an isolated sandbox VM

**Key:** Run it in an isolated sandbox VM

**Why:** Dynamic analysis belongs in an isolated, instrumented environment that can be reverted. Public services may share the sample with others, including the attacker.

**Per option / row:**
- Open it on the file server to see what it touches: Detonating a sample on a production server risks infecting live data and other hosts.
- Upload it to a public multi-scanner first: Public uploads can tip off the attacker and expose internal data in the sample.
- Run it on an analyst laptop with Wi-Fi switched off: A work laptop holds credentials and data and can be reconnected by mistake.
- Run it in an isolated sandbox VM: Correct: an isolated, disposable VM with monitoring keeps production safe and records behaviour.

**Hints:** 1) Which option keeps production safe? 2) Who else can see a public upload?

**Takeaway:** Detonate only in an isolated sandbox.

Evidence: B:1

## Walkthrough

1. policy_update.docx starts with MZ: an executable with a .docx name.
2. An empty UPX0 section, UPX1 near entropy 8 and a tiny shipped import table: packed.
3. Capabilities from the run-time APIs: debugger detection, HTTP communication, screen capture.
4. Candidates lose points by listing system library names, runtime messages or a connectivity-check site as IOCs.

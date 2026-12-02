# 9. Phishing & Email Investigation: Malicious attachments review

Code: `phish-attach@1/20251/2` · template phish-attach@1 · variant tech-double-zip-macro · self-check: passed

The mail team asked which flagged attachments need action. Meridian Retail Group finance staff exchange macro workbooks every month.

## Exhibit A: Delivered messages with attachments (UTC)

```text
 1  time                  from                                to                                    subject                      attachment
 2  --------------------  ----------------------------------  ------------------------------------  ---------------------------  --------------------
 3  2025-03-10T09:26:57Z  office@meridianretail.example       sam.moreau@meridianretail.example     New office floor plan        Floorplan.png
 4  2025-03-10T09:58:57Z  logistics@docs-review.test          viktor.nguyen@meridianretail.example  Q3 bonus schedule            Bonus_Schedule.docm
 5  2025-03-10T10:13:57Z  billing@mail-relay.test             lena.ferreira@meridianretail.example  Overdue invoice 7731         Invoice_7731.pdf.exe
 6  2025-03-10T11:02:57Z  notice@acct-verify.test             elif.rahman@meridianretail.example    Payment details (protected)  Payment_Details.zip
 7  2025-03-10T12:15:57Z  finance.ops@meridianretail.example  sam.moreau@meridianretail.example     FY budget template           Budget_Template.xlsm
 8  2025-03-10T14:05:57Z  office@meridianretail.example       lena.ferreira@meridianretail.example  Meeting minutes              Minutes_0912.pdf
```

## Exhibit B: Attachment analysis

```text
 1  attachment            analysis
 2  --------------------  -----------------------------------------------------------------
 3  Floorplan.png         PNG image
 4  Bonus_Schedule.docm   DOCM, unsigned VBA macro with AutoOpen launching powershell.exe
 5  Invoice_7731.pdf.exe  PE executable (MZ header); icon copies a PDF reader icon
 6  Budget_Template.xlsm  XLSM, VBA macro signed with the company code-signing certificate
 7  Payment_Details.zip   ZIP, AES encrypted, cannot be scanned; body says “password: 4471”
 8  Minutes_0912.pdf      PDF, no JavaScript, no embedded files
```

## Exhibit C: Approved attachment exceptions

```text
 1  sender                              exception
 2  ----------------------------------  -------------------------------------------------------------------------------
 3  finance.ops@meridianretail.example  Macro workbooks signed with the company code-signing certificate
 4  claims@cdn-update.test              Encrypted claims archives; the password is agreed by phone, never sent by email
 5  tickets@api-metrics.invalid         HTML e-tickets without scripts from the travel agency
```

## Task 1 (multi, 1 pt, Malicious attachment techniques)

Which attachments are malicious? Select 3.

- Bonus_Schedule.docm
- Budget_Template.xlsm
- Invoice_7731.pdf.exe
- Payment_Details.zip

**Key:** Bonus_Schedule.docm, Invoice_7731.pdf.exe, Payment_Details.zip

**Why:** Each malicious attachment hides or delivers executable content: an executable behind a second extension, script that builds a file in the browser, an unscannable archive with its password in the body, a disk image with a shortcut, or an unsigned macro.

**Per option / row:**
- Bonus_Schedule.docm: Correct: docm, unsigned vba macro with autoopen launching powershell.exe, from an unknown external sender.
- Budget_Template.xlsm: Budget_Template.xlsm matches an approved exception in Exhibit C: xlsm, vba macro signed with the company code-signing certificate.
- Invoice_7731.pdf.exe: Correct: pe executable (mz header), from an unknown external sender.
- Payment_Details.zip: Correct: zip, aes encrypted, cannot be scanned, from an unknown external sender.

**Hints:** 1) Read Exhibit B for what each file really is. 2) Check senders against the exceptions in Exhibit C.

**Takeaway:** Judge an attachment by what it contains and who sent it, not by its name.

Evidence: B:4,5,7

## Task 2 (dropdown, 1 pt, Malicious attachment techniques)

Name the technique used by each malicious attachment.

Rows:
- Bonus_Schedule.docm
- Payment_Details.zip
- Invoice_7731.pdf.exe

Choices:
- Double extension
- HTML smuggling
- Encrypted archive to dodge scanning
- Disk image hiding a shortcut
- Macro-enabled document

**Key:** Bonus_Schedule.docm -> Macro-enabled document; Payment_Details.zip -> Encrypted archive to dodge scanning; Invoice_7731.pdf.exe -> Double extension

**Why:** Each technique gets past a different control: double extensions fool users, smuggling builds the file past the gateway, encrypted archives cannot be scanned, disk images drop the internet mark, and macros abuse a trusted application.

**Per option / row:**
- Bonus_Schedule.docm: Bonus_Schedule.docm: macro-enabled document (docm, unsigned vba macro with autoopen launching powershell.exe).
- Payment_Details.zip: Payment_Details.zip: encrypted archive to dodge scanning (zip, aes encrypted, cannot be scanned).
- Invoice_7731.pdf.exe: Invoice_7731.pdf.exe: double extension (pe executable (mz header)).

**Hints:** 1) What does the analysis say is inside? 2) Which trick explains why the gateway delivered it?

**Takeaway:** Know the common attachment delivery tricks.

Evidence: B:4,5,7

## Task 3 (multi, 1 pt, True vs false positive)

Gateway rules also flagged other messages. Which are covered by an exception? Select 1.

- E-Ticket.html (html attachment)
- Budget_Template.xlsm (macro in attachment)
- Claims_Batch.zip (encrypted attachment)
- Payment_Details.zip (encrypted attachment)

**Key:** Budget_Template.xlsm (macro in attachment)

**Why:** An exception covers a specific sender and a specific kind of content. A look-alike from another sender, or one that breaks the exception’s conditions, is not covered.

**Per option / row:**
- E-Ticket.html (html attachment): No message with E-Ticket.html appears in Exhibit A.
- Budget_Template.xlsm (macro in attachment): Correct: the sender and the content both match the exception in Exhibit C for Budget_Template.xlsm.
- Claims_Batch.zip (encrypted attachment): No message with Claims_Batch.zip appears in Exhibit A.
- Payment_Details.zip (encrypted attachment): The sender is unknown and the password is in the body, which the exception explicitly excludes.

**Hints:** 1) Check both the sender and the conditions in Exhibit C. 2) Is the message really in Exhibit A?

**Takeaway:** Exceptions are narrow: right sender and right content.

Evidence: A:7

## Task 4 (single, 1 pt, Malicious attachment techniques)

Why do attackers send encrypted archives with the password in the message body?

- Encryption is required for sending invoices by mail
- Encryption makes the attachment smaller to send
- The gateway cannot scan an encrypted archive
- It helps the message pass SPF and DKIM checks

**Key:** The gateway cannot scan an encrypted archive

**Why:** Encrypted archives blind content inspection. Putting the password in the body keeps the attack working for the user, which is why legitimate partners share passwords out of band.

**Per option / row:**
- Encryption is required for sending invoices by mail: There is no such requirement; the point is evading inspection.
- Encryption makes the attachment smaller to send: Encryption does not shrink files; compression does, and both are allowed anyway.
- The gateway cannot scan an encrypted archive: Correct: without the password the scanner sees only ciphertext, while the user can still open it.
- It helps the message pass SPF and DKIM checks: Sender authentication has nothing to do with attachment encryption.

**Hints:** 1) What can the gateway see inside an encrypted file? 2) Why would a real partner share the password by phone?

**Takeaway:** Encrypted archive + password in the body = evasion.

Evidence: C:4

## Walkthrough

1. Read what each attachment really is in Exhibit B.
2. Check every flagged sender against the exceptions in Exhibit C, including the conditions.
3. Malicious: Bonus_Schedule.docm, Invoice_7731.pdf.exe, Payment_Details.zip.
4. Candidates lose points by trusting a file name, or by applying an exception to a different sender.

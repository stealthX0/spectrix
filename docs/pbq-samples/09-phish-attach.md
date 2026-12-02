# 9. Phishing & Email Investigation: Malicious attachments review

Code: `phish-attach@3/20251/2` · template phish-attach@3 · variant tech-zip-iso-smuggle · self-check: passed

The mail team asked which flagged attachments need action. Meridian Retail Group finance staff exchange macro workbooks every month.

## Exhibit A: Delivered messages with attachments (UTC)

```text
 1  time                  from                              to                                    subject                    attachment
 2  --------------------  --------------------------------  ------------------------------------  -------------------------  ---------------------
 3  2025-02-10T10:37:08Z  tickets@api-metrics.example       wen.moreau@meridianretail.example     Updated travel itinerary   Travel_Itinerary.html
 4  2025-02-10T11:07:41Z  logistics@assets-service.example  sam.lindqvist@meridianretail.example  Policy update for review   Policy_Update.iso
 5  2025-02-10T11:22:27Z  accounts@statics-drive.test       nadia.nguyen@meridianretail.example   Your e-ticket (protected)  E-Ticket.zip
 6  2025-02-10T12:19:22Z  office@meridianretail.example     nadia.nguyen@meridianretail.example   New office floor plan      Floorplan.png
 7  2025-02-10T12:47:13Z  office@meridianretail.example     grace.adeyemi@meridianretail.example  Meeting minutes            Minutes_0912.pdf
 8  2025-02-10T13:23:03Z  secure@help-update.example        omar.tanaka@meridianretail.example    Overdue invoice 7731       Invoice_7731.html
```

## Exhibit B: Attachment analysis

```text
 1  attachment             analysis
 2  ---------------------  -------------------------------------------------------------------------------------
 3  Travel_Itinerary.html  HTML with inline styles and text only; no script
 4  Policy_Update.iso      ISO image containing Policy_Update.lnk that runs powershell.exe -w hidden
 5  E-Ticket.zip           ZIP, AES encrypted, cannot be scanned; body says “password: 4471”
 6  Minutes_0912.pdf       PDF, no JavaScript, no embedded files
 7  Floorplan.png          PNG image
 8  Invoice_7731.html      HTML with script that decodes a base64 blob and saves Invoice_7731.iso in the browser
```

## Exhibit C: Approved attachment exceptions

```text
 1  sender                              exception
 2  ----------------------------------  -------------------------------------------------------------------------------
 3  finance.ops@meridianretail.example  Macro-enabled Office files signed with the company code-signing certificate
 4  claims@acct-box.invalid             Encrypted claims archives; the password is agreed by phone, never sent by email
 5  tickets@api-metrics.example         HTML e-tickets without scripts from the travel agency
```

## Task 1 (multi, 1 pt, Malicious attachment techniques)

Which attachments are malicious? Select 3.

- Policy_Update.iso
- Travel_Itinerary.html
- E-Ticket.zip
- Invoice_7731.html

**Key:** Policy_Update.iso, E-Ticket.zip, Invoice_7731.html

**Why:** Each malicious attachment hides or delivers executable content: an executable behind a second extension, script that builds a file in the browser, an unscannable archive with its password in the body, a disk image with a shortcut, or an unsigned macro.

**Per option / row:**
- Policy_Update.iso: Correct: iso image containing policy_update.lnk that runs powershell.exe -w hidden, from an unknown external sender.
- Travel_Itinerary.html: Travel_Itinerary.html matches an approved exception in Exhibit C: html with inline styles and text only.
- E-Ticket.zip: Correct: zip, aes encrypted, cannot be scanned, from an unknown external sender.
- Invoice_7731.html: Correct: html with script that decodes a base64 blob and saves invoice_7731.iso in the browser, from an unknown external sender.

**Hints:** 1) Read Exhibit B for what each file really is. 2) Check senders against the exceptions in Exhibit C.

**Takeaway:** Judge an attachment by what it contains and who sent it, not by its name.

Evidence: B:4,5,8

## Task 2 (dropdown, 1 pt, Malicious attachment techniques)

Name the technique used by each malicious attachment.

Rows:
- Policy_Update.iso
- Invoice_7731.html
- E-Ticket.zip

Choices:
- Double extension
- HTML smuggling
- Encrypted archive to dodge scanning
- Disk image hiding a shortcut
- Macro-enabled document

**Key:** Policy_Update.iso -> Disk image hiding a shortcut; Invoice_7731.html -> HTML smuggling; E-Ticket.zip -> Encrypted archive to dodge scanning

**Why:** Each technique gets past a different control: double extensions fool users, smuggling builds the file past the gateway, encrypted archives cannot be scanned, disk images drop the internet mark, and macros abuse a trusted application.

**Per option / row:**
- Policy_Update.iso: Policy_Update.iso: disk image hiding a shortcut (iso image containing policy_update.lnk that runs powershell.exe -w hidden).
- Invoice_7731.html: Invoice_7731.html: html smuggling (html with script that decodes a base64 blob and saves invoice_7731.iso in the browser).
- E-Ticket.zip: E-Ticket.zip: encrypted archive to dodge scanning (zip, aes encrypted, cannot be scanned).

**Hints:** 1) What does the analysis say is inside? 2) Which trick explains why the gateway delivered it?

**Takeaway:** Know the common attachment delivery tricks.

Evidence: B:4,5,8

## Task 3 (multi, 1 pt, True vs false positive)

Gateway rules also flagged other messages. Which are covered by an exception? Select 1.

- PO_5518.zip (encrypted attachment)
- Travel_Itinerary.html (html attachment)
- Secure_Message.docm (macro in attachment)
- E-Ticket.zip (encrypted attachment)

**Key:** Travel_Itinerary.html (html attachment)

**Why:** An exception covers a specific sender and a specific kind of content. A look-alike from another sender, or one that breaks the exception’s conditions, is not covered.

**Per option / row:**
- PO_5518.zip (encrypted attachment): No message with PO_5518.zip appears in Exhibit A.
- Travel_Itinerary.html (html attachment): Correct: the sender and the content both match the exception in Exhibit C for Travel_Itinerary.html.
- Secure_Message.docm (macro in attachment): No message with Secure_Message.docm appears in Exhibit A.
- E-Ticket.zip (encrypted attachment): The sender is unknown and the password is in the body, which the exception explicitly excludes.

**Hints:** 1) Check both the sender and the conditions in Exhibit C. 2) Is the message really in Exhibit A?

**Takeaway:** Exceptions are narrow: right sender and right content.

Evidence: A:3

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
3. Malicious: Policy_Update.iso, E-Ticket.zip, Invoice_7731.html.
4. Candidates lose points by trusting a file name, or by applying an exception to a different sender.

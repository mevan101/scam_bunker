# Checking offer letters and emails

People bring us an offer letter, an admission letter or an email and ask if it is real. This page says what we check, how well it works, and what we refuse to claim.

## What we never say

**We never say a letter is genuine.** Logos, stamps, watermarks and signatures are easy to copy, and a real company's email account can be hacked. The best answer is "we found nothing that does not match", always followed by how to ask the organisation itself. A test fails if the app ever says otherwise.

## What we read

| File | How |
|---|---|
| PDF | Our own reader (`public/shared/doc-read.js`): text, links, who made the file, when, and later changes. Opens files locked against editing. Files that need a password are refused with advice. |
| Scanned PDF | The page pictures go to the text reader that screenshots use. |
| Word (.docx) | Text, links, author and dates. Not the older .doc. |
| Saved email (.eml) | Headers, text, links and attachments (`public/shared/eml-read.js`). Not Outlook .msg. |
| Photo or screenshot | The existing text reader. |

The PDF reader was run on 1,134 public test files from Mozilla's PDF.js project, most of them made to be difficult, and compared with `pdftotext`. No file makes it hang (one did, now fixed and tested). Of the files with at least 20 different words, 88 of about 120 gave more than 90% of the words. The rest use fonts without a letter table, old encodings or artificial layouts. If more than a tenth of a letter cannot be read, the app says so and does not give a clean result.

All of it happens on the device. 

## Personal details

Before a letter or email is shown, saved or checked, the reader's own details are replaced with made-up ones: "John Doe", "123 Sample Road", passport "X0000000" (`public/shared/pii.js`). This covers names, relatives, home address, passport, national ID, birth date, and the reader's phone and email. The sender's name, address, phone and email stay, because they are what is being checked. Nothing is uploaded, and nothing is collected for training.

It is not perfect. On three rounds of letters it had not seen (all invented), it hid 71 of 89 details and kept 54 of 55 of the sender's. Each round's misses were then fixed, so the figure for the current version is not known. That is why the page says some can be missed, and has a box to remove anything else from the result and from every saved copy. Checks give the same outcome with real and made-up details on all practice letters.

A photo or scan itself is not changed, only the text read from it.

## What we check

- **The email's signature (DKIM).** The sending domain's own key signs the message, so a valid signature shows which domain it came through and that nothing was changed. This was compared with an independent program (`dkimpy`) in all four signing modes. A failed signature is only a note, because saving or forwarding can break it.
- **Sender against letter.** The letter names a company domain but the email came from Gmail.
- **The letter against itself and its file.** Wrong weekday, unfilled blanks, a file made before the letter's date, later changes.
- **The wording.** Money through an agent, in cash or by mobile money; work on a visit visa; made-up papers; a request for a PIN; someone keeping the passport; a promised visa.
- **Money.** Every sentence about money that is not plainly pay is listed, and the person is asked to read it.

Small signs, such as "Dear Sir", are shown as notes and do not change the answer. Honest letters have them too.

Two buttons use the network, and each says what it sends: the signing key (a domain name, to Google's public DNS) and the website's age (a domain name, to rdap.org, or through the local app when it is running).

- **Who sent the email.** One answer, joined from: more than one From line, a sender domain that looks like one named in the letter, what the receiving mail service wrote, the signature, and (after a button press) the domain's published rule about forged email (DMARC) and whether it can receive email. A missing signature is a doubt and not a forgery, because copying or forwarding removes it. "Confirmed" means only that the email came through that domain.
- **A PDF's digital signature.** Whether the signed part was changed, the name in the certificate, and whether something was added later. Compared with an independent program (`pdfsig`) on 6 files we signed: the same answer each time. On 5 public signed files, 2 got the same answer, 1 we could check and it could not, and 2 it called changed while we said "cannot check here". We do not check that the certificate's issuer is trusted, and the page says so. Older kinds (SHA-1) are shown as "cannot check here".
- **Watermarks in PDFs.** The text is shown with a note that a watermark proves nothing. Only words such as SAMPLE, SPECIMEN or DRAFT count as a point to check. On 525 public test PDFs it reported one, and that was a real watermark. A watermark that is only a picture is not read.

## How well the wording checks work

Every set is 20 invented fake letters and 20 invented genuine ones, written after the checks were frozen.

| Unseen set | Version | Fake letters told "stop" | Genuine letters told "stop" |
|---|---|---|---|
| First | Fee phrases | 2 of 20 | 0 of 20 |
| Second, written to avoid the usual wording | Sentence by sentence | 3 of 20 | 4 of 20 |
| Third (`test/bench/corpus/blind-letters.js`), plainer wording | "Stop" only for strong signs; money listed | **8 of 20** | **0 of 20** |

On the third set the letter checks and the message rules together gave a clear warning on 15 of 20 fakes and on no genuine letter. The sets differ in difficulty: the same final version said "stop" to only 2 of 20 on the second set. A careful fake that asks for nothing in writing will pass. The same author wrote the checks and the letters, so expect real results to be lower.

**These numbers are not good enough to charge for.** Next: real letters, with personal details covered, kept out of this repository.

## Not done

- Looking the organisation up in official registers automatically. The visa check links to them.
- Comparing a logo or letterhead with the real one.
- Checking that a PDF signer's certificate comes from a trusted issuer. We name the issuer and say that Adobe Reader can check it.

# Standards and limits

| Topic | Followed |
|---|---|
| Signatures | PAdES (ETSI EN 319 142-1): B-B, B-T, B-LT, B-LTA. Older `adbe.pkcs7.detached` as an option. |
| Certification | DocMDP permissions 1, 2 and 3 (ISO 32000) |
| Lock after signing | Signature field lock over all fields, no changes permitted (ISO 32000-2) |
| Timestamps | RFC 3161, `ETSI.RFC3161` document timestamps |
| Revocation | OCSP and CRL, embedded in the document's DSS |
| Encryption | AES-256, revision 6 (ISO 32000-2) |
| Archiving | PDF/A-2b and PDF/A-3b, checked with veraPDF |
| Algorithms | RSA 2048 and up, P-256, P-384, P-521, Ed25519; SHA-256, 384, 512 |

## Trust, and the green tick

Adobe Reader shows a green tick when the certificate leads to an issuer it trusts, mainly the [AATL list](https://helpx.adobe.com/acrobat/kb/approved-trust-list2.html). That depends on your certificate, not on this app. With a certificate from another issuer or a self-made one, the signature is just as intact, but the reader's owner has to trust your certificate once.

The built-in trust list for *checking* is Mozilla's, which is meant for websites, plus your own certificates and any issuer you add. So a document can be fine in Adobe Reader and still show "signer not confirmed" here until you add its issuer.

## Long-term validation

B-LT embeds proof that the certificate was good. B-LTA adds a timestamp over everything, and can be renewed for decades by timestamping the file again before the last timestamp's certificate expires. A self-made certificate has no revocation service, so its evidence is the certificate itself.

The timestamp providers in the list are public services run by others. Check their terms before heavy or commercial use, or add your own.

## What cannot be combined

- **PDF/A and a password.** PDF/A forbids encryption.
- **Locking or converting a signed document.** It rewrites the file and would break the signatures. Do it first; the app does both steps in the right order.
- **Certifying a document that is already signed.** Certification must be the first signature.
- **LTV and the older Adobe format.** Long-term evidence needs PAdES here.

## PDF/A

Only the file's structure is changed: metadata, colour profile, forbidden scripts and similar. When a document would need new fonts or changed colours, the conversion stops and says why. Export such documents as PDF/A from the program that made them.

## Known limits

- SVG gradients, masks, embedded images and live text are not supported. Convert text to outlines, or use PDF or PNG.
- A lock against editing relies on PDF software respecting it, as Acrobat does. The PDF format has no stronger way to let everyone read but not change. A forced change shows up in the signature.
- Documents encrypted with a certificate instead of a password cannot be opened.
- XFA forms are shown by few programs, and not by this one.
- Up to 5,000 pages and 50 MB by default. For documents over 80 pages, 80 evenly spread pages are compared as images; bytes are always compared in full.
- Adobe Reader itself was not part of the tests, because it cannot be automated here.

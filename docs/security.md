# Security model

One owner, one server. This page says what is protected, from whom, and what is not.

## What matters

| Asset | Where it lives |
|---|---|
| Private keys from `.p12` files | On disk, AES-256-GCM. The key is derived with Argon2id from your passphrase and mixed with a key that only this server has. |
| Your passphrases and PIN | Never stored. A passphrase lives in one worker process while it signs. A YubiKey PIN never reaches the server. |
| Documents | In memory (tmpfs), per session, deleted on closing, on sign-out or after 30 idle minutes. |
| Sign-in password | Argon2id hash. |
| Sessions and helper tokens | Only their hashes. |

## Threats and answers

**A stranger on the internet.** One account, made with a code from the server log. Sign-in attempts slow down per address and overall. Optional two-step sign-in with single-use codes. The cookie is `Secure`, `HttpOnly`, `SameSite=Strict` and host-only. HTTPS only.

**Another website in your browser.** Every change needs a custom header and a matching origin. The content policy allows no inline scripts, no third-party hosts and no framing.

**A hostile PDF, image or SVG.** The web process never parses documents. Each job runs in a fresh process with memory, time and file limits, an empty environment and, through Landlock, no access to the database, stored keys or anything outside its folder. Jobs that need no network cannot connect out. SVG is reduced to plain shapes; images are re-encoded. The container is read-only, unprivileged and has no capabilities.

**Links inside certificates.** Revocation addresses come from untrusted files, so they may only point to public internet addresses, on ports 80 and 443, with limits on size, time and redirects. The address is checked at connection time, so DNS tricks do not help.

**Changes after signing.** Signatures are added as an incremental update, so original bytes stay. Before a file is offered, its bytes and rendered pages are compared with the original and the new signature is verified. Files changed later are reported with what changed.

**Someone who copies the disk or a backup.** Keys need your passphrase, and each guess costs 64 MB of memory and time. Choose a long one.

**A lost phone or shared computer.** Sign out all other devices in Settings.

## Not protected

- **Whoever controls the server while you sign.** They could catch a passphrase as you type it, or show one document and sign another. With a YubiKey they cannot take the key or sign without your PIN, but could still misname a document.
- **A weak passphrase** once someone has the disk.
- **PDF permissions**, such as "no printing". They are requests that readers may ignore. Only the password to open keeps people out.
- **The meaning of a signature.** The app proves integrity, identity as stated by the certificate, and time. Whether that satisfies a law or a contract is for you to check.

## Outside connections

| To | When | What it learns |
|---|---|---|
| Timestamp provider | Levels B-T and up, timestamps | A hash, the server's address, the time |
| Certificate issuer (OCSP, CRL, issuer certificates) | Levels B-LT and B-LTA | The certificate's serial number, the server's address |
| Let's Encrypt | With a public address | The site's name, which is published in certificate logs |
| Cloudflare or another proxy | Only if you put one in front | Everything sent to and from the site, in readable form |

There is no telemetry, and the page loads nothing from other hosts.

## Reporting a problem

Use **Report a vulnerability** on the repository's Security tab. Please do not open a public issue.

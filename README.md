# Prathap ประทับ

[ภาษาไทย](README.th.md)

Sign PDFs on your own server. Documents stay in its memory, are deleted after 30 idle minutes, and never go to a third party.

![Signing desk](docs/images/desk.png)

![On a phone](docs/images/phone.png)

- **Sign or certify**, visibly or invisibly. Draw the signature, type it, or place a photo, SVG or PDF.
- **Certification** that forbids changes, or still allows form filling, further signatures or comments.
- **Lock after signing**, for the last signer: nobody can change or sign the document again.
- **Lock with a password** (AES-256) before signing: against editing while anyone can still read, against opening, or both. You choose what still works without the password.
- **Timestamps and long-term validation** (PAdES B-B, B-T, B-LT, B-LTA), or a timestamp alone.
- **PDF/A-2b and 3b**, checked with veraPDF.
- **Keys** from `.p12`/`.pfx` files, self-made, or on a YubiKey through a small helper for Windows and Linux.
- **Proof that nothing moved**: original bytes are kept, and every page is compared before you get the file.
- **Checks signatures** from others and explains the result in plain words. Thai and English.

## Run it

Needs Docker with Compose, about 2 GB of memory and 5 GB of disk. Works on x86-64 and ARM64.

```sh
git clone https://github.com/PoomGamerE/prathap && cd prathap
cp .env.example .env    # set SITE_ADDRESS to your domain
docker compose up -d
docker compose logs app | grep "setup code"
```

Open your address and enter the setup code. HTTPS is automatic. Ports 80 and 443 must be reachable. Without a domain, or to use one port behind Cloudflare Tunnel, see [deployment](docs/deploy.md).

## Good to know

- Only a hash and certificate serial numbers leave the server, for timestamps and revocation checks.
- A self-made certificate signs correctly, but Adobe Reader shows other people an unknown signer. An automatic green tick needs a certificate from an issuer on Adobe's AATL list.
- A real YubiKey has not been tested yet; the tests use a simulated PIV card.

More: [deployment](docs/deploy.md) · [YubiKey](docs/yubikey.md) · [security model](docs/security.md) · [standards and limits](docs/standards.md) · [testing](docs/testing.md) · [third-party software](docs/third-party.md)

MIT licensed.

# Signing with a YubiKey

A web page cannot use a certificate stored on a YubiKey (PIV), so a small program runs on the Windows or Linux computer the key is plugged into. The PIN and the private key never leave that computer.

1. On the Certificates page choose **Connect a YubiKey**, download the program and get a pairing code.
2. Run it and enter the site address and the code. Next time it needs neither.
3. Leave it open. When you sign on the web page, from any device, the program shows the document name and a code. If the code matches the page, enter your PIN.

**Windows**: the program is not code-signed, so SmartScreen may warn. Choose *More info*, then *Run anyway*. Nothing else needs installing.

**Linux** (x86-64): install the smart card service, then make the file executable.

```sh
sudo apt install pcscd && chmod +x prathap-key-linux-amd64 && ./prathap-key-linux-amd64
```

There is no macOS build. Phones can sign too, as long as the program runs on the computer with the key.

## Options

| Option | Use |
|---|---|
| `-forget` | remove the pairing from this computer |
| `-reader NAME` | use other PIV smart cards, by reader name |
| `-ca FILE` | trust the server's own certificate authority, when `SITE_ADDRESS` is `localhost` |
| `-lang en` | English text |

## What protects the key

- The program connects out to the server. It opens no port, and web pages cannot reach it.
- It signs only the signed attributes of a PDF signature that names your certificate. A server that asks for anything else is refused before a PIN is asked for.
- It asks for the PIN every time, and stops while one attempt is left.
- A server that has been taken over could still show a false document name. Sign only when you have just pressed the button yourself.

Slots 9a, 9c, 9d, 9e and 82 to 95 are read. RSA 2048 and larger, P-256, P-384 and Ed25519 are supported.

**Tested with** a simulated PIV card through the real PC/SC service on Linux. A physical YubiKey and the Windows program with a key plugged in have not been tested.

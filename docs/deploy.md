# Deployment

[ภาษาไทย](deploy.th.md)

## Address

Set `SITE_ADDRESS` in `.env`, then `docker compose up -d` again.

| You have | Write | Certificate |
|---|---|---|
| A domain pointing at the server | `sign.example.com` | Let's Encrypt, automatic |
| Only an IP, such as 203.0.113.5 | `203-0-113-5.sslip.io` | Let's Encrypt, automatic |
| Neither; you want no open ports | leave `localhost` | the server's own |

For the last row, close ports 80 and 443 in the firewall and open a tunnel from your computer:

```sh
ssh -L 443:localhost:443 user@server    # may need administrator rights for port 443
```

Then open `https://localhost`. The browser warns about the certificate, because the server issued it to itself.

## Cloudflare Tunnel, or your own proxy

The site can use one port of your choice, without HTTPS, for something in front that adds it. In `.env`:

```sh
COMPOSE_FILE=compose.yaml:compose.tunnel.yaml
PORT=8080
```

Run `docker compose up -d`, then point the tunnel's public hostname at `http://localhost:8080`. No port has to be open in the firewall, and `SITE_ADDRESS` is not used.

- Only this server can reach the port. Always open the site through its HTTPS address: signing in does not work over plain HTTP.
- `cloudflared` in a container of its own cannot reach the server's `localhost`. Connect it with `docker network connect prathap_web <its name>` and use `http://caddy:8080`.
- Cloudflare decrypts the traffic on its way, so documents and passphrases pass through its servers in readable form. If that is not acceptable, use a domain with ports 80 and 443, or the SSH tunnel above.
- For a proxy other than Cloudflare, also set `CLIENT_IP_HEADER=X-Forwarded-For`, so that failed sign-ins are counted per visitor. If it runs on another machine, set `BIND` to the address it connects to.

## Oracle Cloud

Add ingress rules for TCP 80 and 443 from `0.0.0.0/0` to the subnet's security list (or network security group). Docker opens the server's own firewall for its ports. If the site still does not answer, check `sudo iptables -L FORWARD -n --line-numbers` for a `REJECT` rule above Docker's.

Both the Ampere (ARM) and the AMD shapes work. The first build takes several minutes. On the 1 GB AMD shape add swap first, or the build may run out of memory.

## Backup, update, reset

```sh
# back up the account, certificates (encrypted) and settings
docker compose stop app
docker run --rm -v prathap_data:/data:ro -v "$PWD":/out alpine tar czf /out/prathap-backup.tgz -C /data .
docker compose start app

# update
git pull && docker compose up -d --build

# start over: deletes the account and every stored certificate
docker compose down -v
```

A backup holds the server key and the encrypted certificates. Someone who has it still needs your passphrases, but keep it private.

A forgotten sign-in password cannot be reset, only started over. Keep your original `.p12` file elsewhere.

## Settings

See [.env.example](../.env.example). To use a timestamp provider inside a private network, list its host in `PRATHAP_ALLOW_PRIVATE_HOSTS` for the `app` service.

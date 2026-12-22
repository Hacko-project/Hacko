# Run Hacko by hand

On a Linux server:

```
sudo useradd -m hacko
sudo mkdir -p /opt/hacko/data/uploads
git clone https://github.com/Hacko-project/Hacko.git /tmp/hacko
cd /tmp/hacko
make
sudo cp hacko-server /opt/hacko/
sudo cp -r public /opt/hacko/
sudo cp hacko.service /etc/systemd/system/
sudo chown -R hacko:hacko /opt/hacko
sudo systemctl daemon-reload
sudo systemctl enable --now hacko
curl http://127.0.0.1:3000
```

HTTPS with Caddy. Edit Caddyfile, put your domain in, then:

```
sudo cp Caddyfile /etc/caddy/Caddyfile
sudo systemctl reload caddy
```

Caddy gets the certificate on its own. Point your domain DNS at the server first.

Or with Docker:

```
docker compose up -d
```

sami9889

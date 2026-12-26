# Workonic dashboard on your own server

Address: **https://portal.workonicservices.com**

## What is in this package

```
portal/                 the website folder: upload all of it
  index.html            the dashboard
  server.py             the server side: logins, saving, live updates
  config.py             database location
  data/                 the database file is created here
    .htaccess           blocks downloads of the database
nginx-portal.conf       only if your VPS runs nginx
SETUP.md                these steps
```

Needs: Python 3.9 or newer. No extra packages. No MySQL needed: all data is kept in one SQLite file, `data/workonic.sqlite`. SQLite is the right database for this portal on a VPS.

## 1. Create the subdomain

In your DNS (where workonicservices.com is managed) add an **A record**:
`portal` → your VPS IP address.

Use `/var/www/portal` on a plain VPS with nginx.

## 2. Upload the files

Upload everything inside `portal/` into the subdomain's folder.

The server must be able to write to `data/`:
```
chown -R www-data:www-data /var/www/portal/data
chmod 750 /var/www/portal/data
```

Start the Python server:
```
cd /var/www/portal
python3 server.py
```

## 3. HTTPS (required)

Copy `nginx-portal.conf` to `/etc/nginx/sites-available/portal`, link it into `sites-enabled`, then:
```
nginx -t && systemctl reload nginx
certbot --nginx -d portal.workonicservices.com
```

## 4. First sign-in

Open https://portal.workonicservices.com and sign in with the owner username and password. Then go to **Logins and staff** to add CSR and rider logins, and change the owner password.

## Backups

On **Logins and staff** use **Download backup** (a JSON file with every record). **Restore backup** loads such a file back.
Also copy `data/workonic.sqlite` off the server now and then, or add a daily cron job:
```
0 3 * * * cp /var/www/portal/data/workonic.sqlite /root/backups/workonic-$(date +\%F).sqlite
```

## Security notes

- Passwords are stored scrambled (PBKDF2), checked on the server, and never sent to the browser.
- The server checks every request: CSR and rider logins cannot read or change expenses, bank, finance, vendor rates or logins.
- 5 wrong passwords lock that internet address out for 60 seconds.
- Keep `data/` blocked from the web. Test: https://portal.workonicservices.com/data/workonic.sqlite must show "Forbidden" or "Not found".
- WhatsApp Cloud API token is stored in `data/whatsapp.json` or in the `WHATSAPP_TOKEN` and `WHATSAPP_PHONE_NUMBER_ID` environment variables. Do not put the token in `index.html` or commit `data/whatsapp.json`.

## WhatsApp Cloud API

Super admin opens **Logins and staff** and saves the Cloud API access token. Invoices send from **+923 111 10 3035**. The server finds that number's Phone Number ID. WhatsApp Business Account ID and Phone Number ID are optional if the token can list the number.

The template should have a document header. If it has body variables, use: customer name, invoice no, order no, total.

CSR, riders and super admin can then open an invoice and use **Send invoice from +923 111 10 3035**. The server uploads the PDF to Meta and sends it to the customer's WhatsApp number.

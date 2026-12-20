# Workonic dashboard on your own server

Address: **https://portal.workonicservices.com**

## What is in this package

```
portal/                 the website folder: upload all of it
  index.html            the dashboard
  api.php               the server side: logins, saving, live updates
  config.php            your setup key and database location
  .htaccess             security rules for Apache / cPanel / LiteSpeed
  data/                 the database file is created here
    .htaccess           blocks downloads of the database
nginx-portal.conf       only if your VPS runs nginx
SETUP.md                these steps
```

Needs: PHP 8.0 or newer with the `pdo_sqlite` extension (standard on almost every host). No MySQL needed: all data is kept in one file, `data/workonic.sqlite`.

## 1. Create the subdomain

In your DNS (where workonicservices.com is managed) add an **A record**:
`portal` → your VPS IP address.

- **cPanel / Hostinger / Plesk:** Domains → Create subdomain → `portal`. Its folder is usually `public_html/portal` or `portal.workonicservices.com`.
- **Plain VPS with nginx:** use `/var/www/portal` and the nginx file (step 4).

## 2. Upload the files

Upload everything inside `portal/` (including the hidden `.htaccess` files) into the subdomain's folder.

The web server must be able to write to `data/`:
```
chown -R www-data:www-data /var/www/portal/data      # nginx/Apache on Ubuntu
chmod 750 /var/www/portal/data
```
(On cPanel the folder normally works as uploaded. If saving fails, set `data` to 755.)

## 3. Set your setup key

Open `config.php` on the server and replace `CHANGE-ME-TO-A-LONG-RANDOM-KEY` with a long random key, e.g. from `openssl rand -hex 16`.
The dashboard asks for this key once, when you create the first super admin login. Without it nobody else can set it up before you.

## 4. HTTPS (required)

- **cPanel:** SSL/TLS Status → Run AutoSSL for portal.workonicservices.com.
- **nginx:** copy `nginx-portal.conf` to `/etc/nginx/sites-available/portal`, link it into `sites-enabled`, check the PHP socket line, then:
  ```
  nginx -t && systemctl reload nginx
  certbot --nginx -d portal.workonicservices.com
  ```

## 5. First sign-in

Open https://portal.workonicservices.com, enter the setup key, your name, username and password. Then go to **Logins and staff** to add CSR and rider logins.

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
- Keep `data/` and `config.php` blocked from the web (the included rules do this). Test: https://portal.workonicservices.com/data/workonic.sqlite must show "Forbidden" or "Not found".

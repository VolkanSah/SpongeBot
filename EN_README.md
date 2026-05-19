# SpongeBot

> **Your server's sponge against AI bots, scrapers and script-kiddies.**
> A collection of clever hardening tactics and tricks for Apache & Nginx.
> Waste their CPU, fake your systems, and let unwanted traffic drown in its own requests.

---

## Table of Contents

1. [Fake Your Stack Identity](#1-fake-your-stack-identity)
2. [Honeypot Traps](#2-honeypot-traps)
3. [Tarpit & Slowloris Defense](#3-tarpit--slowloris-defense)
4. [Infinite Redirect Loops](#4-infinite-redirect-loops)
5. [Fake Login Pages](#5-fake-login-pages)
6. [robots.txt Reverse Psychology](#6-robotstxt-reverse-psychology)
7. [Fake API Endpoints](#7-fake-api-endpoints)
8. [Garbage Content Serving](#8-garbage-content-serving)
9. [User-Agent Fingerprinting & Blocking](#9-user-agent-fingerprinting--blocking)
10. [Rate Limiting & Request Flooding Defense](#10-rate-limiting--request-flooding-defense)
11. [Bad Bot Fingerprinting via JavaScript](#11-bad-bot-fingerprinting-via-javascript)
12. [IP Reputation & Geo-Blocking](#12-ip-reputation--geo-blocking)
13. [Canary Tokens & Alert Tripwires](#13-canary-tokens--alert-tripwires)
14. [XML-RPC & Common CMS Attack Surface Faking](#14-xml-rpc--common-cms-attack-surface-faking)
15. [Fake .env / Config File Traps](#15-fake-env--config-file-traps)

---

## 1. Fake Your Stack Identity

Mislead scanners about what software you're running. A Nginx server can claim to be TYPO3, WordPress, Drupal, or even IIS — confusing automated exploit chains that depend on accurate fingerprinting.

### Nginx: Fake PHP/CMS Headers

```nginx
# In your server {} block
add_header X-Powered-By "PHP/7.4.33";
add_header X-Redirected-By "TYPO3 CMS Core";
add_header X-Generator "Drupal 9 (https://www.drupal.org)";
add_header X-CMS "WordPress 6.4.2";
server_tokens off;  # Hide real Nginx version
```

### Nginx: Fake Server Header (requires headers_more module)

```nginx
# Requires ngx_headers_more
more_set_headers "Server: Apache/2.4.57 (Ubuntu)";
more_set_headers "X-Powered-By: PHP/8.1.12";
```

### Apache: Hide/Fake Version

```apache
# In httpd.conf or .htaccess
ServerTokens Prod
ServerSignature Off

# Via mod_headers
Header always set X-Powered-By "TYPO3 CMS"
Header always set X-Generator "WordPress 6.4"
Header unset X-Powered-By  # Remove the real one first if needed
```

### Fake WordPress on a non-WordPress site

```nginx
# Serve fake WP meta tags in headers
add_header Link "</wp-json/>; rel=\"https://api.w.org/\"";
add_header X-Pingback "https://example.com/xmlrpc.php";
```

---

## 2. Honeypot Traps

Create paths that no legitimate user would ever visit — but bots crawling your site will. Log them, block them, or waste their time.

### Nginx: Honeypot Path → Blackhole

```nginx
location ~* ^/(wp-admin|wp-login|phpmyadmin|admin|backend|typo3|drupal/user) {
    # Option A: return a fake slow response
    return 301 /honeypot-loading;
    
    # Option B: silently drop the connection
    # return 444;
}

location = /honeypot-loading {
    # Serve a page that never finishes loading (via proxy to a delay service)
    proxy_pass http://httpbin.org/delay/30;
    proxy_read_timeout 35s;
}
```

### Apache .htaccess: Honeypot Redirect

```apache
<IfModule mod_rewrite.c>
    RewriteEngine On

    # Catch all common scanner paths
    RewriteRule ^(wp-admin|wp-login\.php|phpmyadmin|xmlrpc\.php|typo3/.*)$ /trap [R=301,L]

    # The trap: redirect to a slow external endpoint
    RewriteRule ^trap$ https://httpbin.org/delay/15 [R=301,L]
</IfModule>
```

### HTML Honeypot Link (invisible to humans)

Add to your page HTML — CSS hides it from users, bots follow it:

```html
<!-- Hidden honeypot link — do not remove -->
<a href="/admin-login-backup" style="display:none" tabindex="-1" aria-hidden="true">Admin</a>
```

When `/admin-login-backup` is hit → log the IP → auto-ban via fail2ban or firewall rule.

---

## 3. Tarpit & Slowloris Defense

Slow down attackers to make scraping economically unviable. Each occupied connection is one less resource they have.

### Nginx: `limit_req` to Throttle Aggressors

```nginx
# Define a rate limit zone
limit_req_zone $binary_remote_addr zone=bot_throttle:10m rate=2r/m;

location ~* ^/(wp-|typo3|phpmyadmin|admin) {
    limit_req zone=bot_throttle burst=3 nodelay;
    limit_req_status 429;
    return 429 "Slow down.";
}
```

### Apache: `mod_reqtimeout` Against Slowloris

```apache
<IfModule mod_reqtimeout.c>
    RequestReadTimeout header=20-40,MinRate=500 body=20,MinRate=500
</IfModule>
```

### Nginx: Fake Large File Trap

Generate a large dummy file once and serve it to scanners:

```bash
# Generate a 500MB garbage file
dd if=/dev/urandom of=/var/www/trap/bigfile.bin bs=1M count=500
```

```nginx
location = /backup.zip {
    # Bots love backup files
    alias /var/www/trap/bigfile.bin;
    add_header Content-Type application/octet-stream;
    add_header Content-Disposition "attachment; filename=backup.zip";
}
```

---

## 4. Infinite Redirect Loops

Send bots chasing their own tail. Use with caution — only for paths no legitimate user visits.

### Nginx: Bot Redirect Loop

```nginx
# Bots hitting /typo3 get bounced between decoy URLs forever
location ~* ^/typo3/(.*) {
    return 302 /cms-backend/$1;
}

location ~* ^/cms-backend/(.*) {
    return 302 /management/$1;
}

location ~* ^/management/(.*) {
    return 302 /typo3/$1;
}
```

### Apache: Loop via RewriteRule

```apache
<IfModule mod_rewrite.c>
    RewriteEngine On
    RewriteCond %{REQUEST_URI} ^/wp-admin
    RewriteRule ^wp-admin/(.*)$ /secure-login/$1 [R=302,L]

    RewriteCond %{REQUEST_URI} ^/secure-login
    RewriteRule ^secure-login/(.*)$ /wp-admin/$1 [R=302,L]
</IfModule>
```

> ⚠️ Most bots have loop detection after ~10 redirects. Combine with a tarpit on the last hop.

---

## 5. Fake Login Pages

Serve a convincing fake login form. Log submitted credentials (great for catching credential-stuffing bots), then return a fake "wrong password" forever.

### Nginx: Proxy Fake Login to App

```nginx
location = /wp-login.php {
    proxy_pass http://127.0.0.1:9999;  # Local fake login app
}
```

### Simple Fake Login (Python/Flask, port 9999)

```python
from flask import Flask, request, render_template_string
import logging

app = Flask(__name__)
logging.basicConfig(filename='/var/log/honeypot_logins.log', level=logging.INFO)

FAKE_LOGIN = """
<!DOCTYPE html><html><body>
<form method="POST">
  <input name="log" placeholder="Username">
  <input name="pwd" type="password" placeholder="Password">
  <button type="submit">Log In</button>
</form>
{% if error %}<p style="color:red">ERROR: Incorrect username or password.</p>{% endif %}
</body></html>
"""

@app.route('/wp-login.php', methods=['GET','POST'])
def fake_login():
    if request.method == 'POST':
        logging.info(f"HONEYPOT HIT | IP: {request.remote_addr} | user={request.form.get('log')} | pass={request.form.get('pwd')}")
    return render_template_string(FAKE_LOGIN, error=request.method=='POST'), 200
```

---

## 6. robots.txt Reverse Psychology

Most bots ignore `robots.txt`. Use it as a trap: list paths you *want* them to visit (your honeypots), not the ones you want to protect.

```
User-agent: *
Disallow: /private/
Disallow: /internal/
Disallow: /backup/

# Paths below are "allowed" — but are actually honeypots
Allow: /wp-admin/
Allow: /phpmyadmin/
Allow: /typo3/
Allow: /.env
Allow: /config.php
Allow: /database_backup.sql
```

Alternatively, list so many disallowed paths that bot parsers waste time and memory:

```bash
# Generate a robots.txt with 10,000 fake disallow entries
python3 -c "
print('User-agent: *')
for i in range(10000):
    print(f'Disallow: /fake-path-{i:05d}/')
" > /var/www/html/robots.txt
```

---

## 7. Fake API Endpoints

Simulate REST APIs that return plausible but endless or looping data. AI scrapers and content bots will happily consume terabytes of garbage.

### Nginx: Route /api to Fake Response Generator

```nginx
location /api/ {
    proxy_pass http://127.0.0.1:8888;
}
```

### Fake API (Python, generates infinite plausible JSON)

```python
from flask import Flask, jsonify
import random, string, time

app = Flask(__name__)

def fake_article():
    return {
        "id": random.randint(1000, 9999999),
        "title": ''.join(random.choices(string.ascii_lowercase + ' ', k=40)).strip(),
        "content": ''.join(random.choices(string.ascii_lowercase + ' .,!?', k=2000)).strip(),
        "author": ''.join(random.choices(string.ascii_lowercase, k=8)),
        "published": "2024-01-01T00:00:00Z",
        "tags": [random.choice(['tech','news','ai','world']) for _ in range(5)]
    }

@app.route('/api/v1/posts')
def posts():
    time.sleep(2)  # Slow them down
    return jsonify({"posts": [fake_article() for _ in range(20)], "next_page": "/api/v1/posts?page=2"})

@app.route('/api/v1/posts', defaults={'path': ''})
@app.route('/api/v1/posts/<path:path>')
def posts_paged(path):
    time.sleep(2)
    page = random.randint(2, 999999)
    return jsonify({"posts": [fake_article() for _ in range(20)], "next_page": f"/api/v1/posts?page={page}"})
```

---

## 8. Garbage Content Serving

Serve syntactically valid but semantically useless content to poison scrapers and AI training pipelines.

### Nginx: Serve Random Garbage for Unknown User-Agents

```nginx
map $http_user_agent $is_known_bot {
    default                  0;
    ~*Googlebot              1;
    ~*Bingbot                1;
    ~*facebookexternalhit    1;
}

server {
    if ($is_known_bot = 0) {
        # Optionally route unknown UAs to garbage generator
        # rewrite ^ /garbage last;
    }
}
```

### Zip Bomb (use carefully, only for confirmed bad actors)

```nginx
location = /backup-full.zip {
    # Serve a zip bomb — 42KB compressed, 5GB uncompressed
    alias /var/www/trap/42.zip;
    add_header Content-Type application/zip;
}
```

```bash
# Create a zip bomb
dd if=/dev/zero bs=1M count=5120 | gzip -9 > /var/www/trap/42.zip
```

> ⚠️ Zip bombs can crash poorly written scrapers but may have legal implications in some jurisdictions. Know your local laws.

---

## 9. User-Agent Fingerprinting & Blocking

### Nginx: Block Known Bad Bots

```nginx
map $http_user_agent $bad_bot {
    default                     0;
    ~*AhrefsBot                 1;
    ~*SemrushBot                1;
    ~*MJ12bot                   1;
    ~*DotBot                    1;
    ~*BLEXBot                   1;
    ~*PetalBot                  1;
    ~*GPTBot                    1;
    ~*ChatGPT-User              1;
    ~*CCBot                     1;
    ~*anthropic-ai              1;
    ~*ClaudeBot                 1;
    ~*cohere-ai                 1;
    ~*FacebookBot               1;
    ~*Bytespider                1;
    ~*python-requests           1;
    ~*Go-http-client            1;
    ~*curl/                     1;
    ~*wget/                     1;
    ~*libwww-perl               1;
    ~*scrapy                    1;
    ""                          1;  # Empty user-agent
}

server {
    if ($bad_bot = 1) {
        return 444;  # Drop connection silently
        # Alternative: proxy_pass to honeypot
    }
}
```

### Apache: .htaccess Bot Block

```apache
<IfModule mod_setenvif.c>
    SetEnvIfNoCase User-Agent "AhrefsBot" bad_bot=1
    SetEnvIfNoCase User-Agent "SemrushBot" bad_bot=1
    SetEnvIfNoCase User-Agent "GPTBot" bad_bot=1
    SetEnvIfNoCase User-Agent "ChatGPT-User" bad_bot=1
    SetEnvIfNoCase User-Agent "CCBot" bad_bot=1
    SetEnvIfNoCase User-Agent "ClaudeBot" bad_bot=1
    SetEnvIfNoCase User-Agent "python-requests" bad_bot=1
    SetEnvIfNoCase User-Agent "curl" bad_bot=1

    <RequireAll>
        Require all granted
        Require not env bad_bot
    </RequireAll>
</IfModule>
```

---

## 10. Rate Limiting & Request Flooding Defense

### Nginx: Tiered Rate Limiting

```nginx
# Define zones
limit_req_zone $binary_remote_addr zone=general:10m     rate=30r/s;
limit_req_zone $binary_remote_addr zone=login:10m       rate=5r/m;
limit_req_zone $binary_remote_addr zone=api:10m         rate=10r/s;
limit_conn_zone $binary_remote_addr zone=connections:10m;

server {
    limit_conn connections 20;

    location / {
        limit_req zone=general burst=50 nodelay;
    }

    location ~* (login|signin|auth) {
        limit_req zone=login burst=2;
        limit_req_status 429;
    }

    location /api/ {
        limit_req zone=api burst=20 nodelay;
    }
}
```

### Apache: mod_evasive

```apache
<IfModule mod_evasive24.c>
    DOSHashTableSize    3097
    DOSPageCount        5
    DOSSiteCount        50
    DOSPageInterval     1
    DOSSiteInterval     1
    DOSBlockingPeriod   600
    DOSLogDir           /var/log/mod_evasive
    DOSEmailNotify      admin@example.com
</IfModule>
```

---

## 11. Bad Bot Fingerprinting via JavaScript

Bots that don't execute JavaScript are trivially detectable. Serve them a challenge page.

### Nginx: JavaScript Challenge Gate

```nginx
location / {
    # Set a cookie via JS. If no cookie on next request → bot
    if ($cookie_bot_check = "") {
        return 200 $bot_challenge_page;
    }
}
```

### Simple JS Fingerprint Challenge (served as HTML)

```html
<!DOCTYPE html>
<html>
<head>
<script>
// Set a cookie that only JS can set
document.cookie = "bot_check=1; path=/; SameSite=Strict";

// Detect headless Chrome / Puppeteer fingerprints
var isBot = false;
if (navigator.webdriver) isBot = true;
if (!window.chrome && navigator.userAgent.includes('Chrome')) isBot = true;
if (navigator.plugins.length === 0) isBot = true;
if (navigator.languages === undefined || navigator.languages.length === 0) isBot = true;

if (!isBot) {
    window.location.reload();
} else {
    document.write('<h1>Access Denied</h1>');
}
</script>
</head>
<body>Checking your browser...</body>
</html>
```

---

## 12. IP Reputation & Geo-Blocking

### Nginx: Block Datacenter IP Ranges (ASN-based)

Use [ipset](https://ipset.netfilter.org/) or MaxMind GeoIP2 at the OS/firewall level, or block common cloud ranges in Nginx:

```nginx
# Block common scraper-hosting ASNs / ranges
# Amazon AWS us-east
deny 3.80.0.0/12;
deny 18.144.0.0/15;
# DigitalOcean
deny 104.131.0.0/16;
deny 159.203.0.0/16;
# OVH
deny 135.125.0.0/16;
```

### Nginx: GeoIP2 Country Block

```nginx
# Requires ngx_http_geoip2_module + MaxMind DB
geoip2 /etc/nginx/GeoLite2-Country.mmdb {
    $geoip2_data_country_code country iso_code;
}

map $geoip2_data_country_code $allowed_country {
    default  0;
    DE       1;
    AT       1;
    CH       1;
    US       1;
}

server {
    if ($allowed_country = 0) {
        return 403;
    }
}
```

### Apache: mod_geoip

```apache
<IfModule mod_geoip.c>
    GeoIPEnable On
    GeoIPDBFile /usr/share/GeoIP/GeoIP.dat

    SetEnvIf GEOIP_COUNTRY_CODE CN BlockCountry
    SetEnvIf GEOIP_COUNTRY_CODE RU BlockCountry

    <RequireAll>
        Require all granted
        Require not env BlockCountry
    </RequireAll>
</IfModule>
```

---

## 13. Canary Tokens & Alert Tripwires

Plant invisible tokens in your pages. When someone scrapes and uses your content (or scans specific URLs), you get an alert.

### Hidden Canary Image (URL-based token)

```html
<!-- In your HTML — invisible 1x1 pixel, unique URL per page -->
<img src="https://canarytokens.org/your-unique-token/img" width="1" height="1" style="display:none" alt="">
```

Generate tokens at [canarytokens.org](https://canarytokens.org) — you get an email/webhook when the URL is hit.

### Nginx: Alert on Honeypot Path Hit (via webhook)

```nginx
location = /.env {
    # Log + return fake content
    access_log /var/log/nginx/honeypot.log;
    return 200 "DB_HOST=localhost\nDB_USER=root\nDB_PASS=topsecret123\nAPP_KEY=base64:fakekey==\n";
    add_header Content-Type text/plain;
}
```

Tail `/var/log/nginx/honeypot.log` with a script that fires a webhook on new entries:

```bash
tail -F /var/log/nginx/honeypot.log | while read line; do
    curl -s -X POST https://hooks.slack.com/YOUR_WEBHOOK \
        -H 'Content-type: application/json' \
        -d "{\"text\":\"🚨 Honeypot hit: $line\"}"
done
```

---

## 14. XML-RPC & Common CMS Attack Surface Faking

### Nginx: Fake WordPress xmlrpc.php (Tarpit)

```nginx
location = /xmlrpc.php {
    add_header X-Powered-By "PHP/7.4.33";
    # Return a valid-looking XML-RPC fault slowly
    limit_req zone=general burst=1 nodelay;
    return 200 '<?xml version="1.0"?><methodResponse><fault><value><struct><member><name>faultCode</name><value><int>403</int></value></member><member><name>faultString</name><value><string>Incorrect username or password.</string></value></member></struct></value></fault></methodResponse>';
    add_header Content-Type text/xml;
}
```

### Apache: Fake TYPO3 Backend (Endlosschleife)

```apache
<IfModule mod_rewrite.c>
    RewriteEngine On
    # TYPO3 backend paths → 10s delay endpoint
    RewriteRule ^typo3/(.*)$ https://httpbin.org/delay/10 [R=301,L]
</IfModule>
```

### Nginx: Fake Drupal Paths

```nginx
location ~* ^/user/(login|register|password) {
    add_header X-Generator "Drupal 9 (https://www.drupal.org)";
    proxy_pass http://127.0.0.1:9999;  # Fake login honeypot
}
```

---

## 15. Fake .env / Config File Traps

One of the most scanned paths on the internet. Serve convincing but fake credentials — log who grabs them.

### Nginx: Serve Fake .env

```nginx
location = /.env {
    access_log /var/log/nginx/honeypot_env.log combined;
    add_header Content-Type text/plain;
    return 200 "APP_NAME=MyApp
APP_ENV=production
APP_KEY=base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
APP_DEBUG=false
APP_URL=https://example.com

DB_CONNECTION=mysql
DB_HOST=127.0.0.1
DB_PORT=3306
DB_DATABASE=myapp_prod
DB_USERNAME=myapp_user
DB_PASSWORD=Sup3rS3cr3tPa55w0rd!

REDIS_HOST=127.0.0.1
REDIS_PASSWORD=null
REDIS_PORT=6379

MAIL_MAILER=smtp
MAIL_HOST=smtp.mailgun.org
MAIL_PORT=587
MAIL_USERNAME=postmaster@example.com
MAIL_PASSWORD=fakepassword123
";
}
```

### More Juicy Trap Files

```nginx
# config.php
location = /config.php {
    access_log /var/log/nginx/honeypot_config.log;
    return 200 "<?php\ndefine('DB_HOST', 'localhost');\ndefine('DB_USER', 'root');\ndefine('DB_PASS', 'hunter2');\ndefine('DB_NAME', 'wordpress');\n?>";
    add_header Content-Type text/plain;
}

# wp-config.php  
location = /wp-config.php {
    access_log /var/log/nginx/honeypot_wpconfig.log;
    return 200 "<?php\n// The server\ndefine( 'DB_NAME', 'wordpress' );\ndefine( 'DB_USER', 'wp_user' );\ndefine( 'DB_PASSWORD', 'totallyfakepassword' );\ndefine( 'DB_HOST', 'localhost' );\ndefine( 'AUTH_KEY', 'put your unique phrase here' );\n?>";
    add_header Content-Type text/plain;
}

# .git/config (very commonly scanned)
location = /.git/config {
    access_log /var/log/nginx/honeypot_git.log;
    return 200 "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n[remote \"origin\"]\n\turl = https://github.com/fakeuser/fakerepo.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n";
    add_header Content-Type text/plain;
}
```

---

## Fail2Ban Integration

Automatically ban IPs that hit your honeypots.

### /etc/fail2ban/filter.d/nginx-honeypot.conf

```ini
[Definition]
failregex = ^<HOST> .* "(GET|POST|HEAD) /(wp-admin|wp-login|phpmyadmin|typo3|\.env|xmlrpc\.php|config\.php|wp-config\.php|\.git)
ignoreregex =
```

### /etc/fail2ban/jail.d/nginx-honeypot.conf

```ini
[nginx-honeypot]
enabled  = true
port     = http,https
filter   = nginx-honeypot
logpath  = /var/log/nginx/access.log
maxretry = 1
bantime  = 86400
findtime = 3600
```

---

## Contributing

Got a new trick? PRs welcome. Please follow the structure:

- One section per tactic
- Nginx **and** Apache variants where possible  
- Add a `⚠️` note for anything that could backfire or has legal edge cases
- Test before submitting (no theoretical configs)

---

## License

MIT — use it, abuse it, just don't blame me when a bot sues you.

---

*SpongeBot — because the best firewall is a waste of their time.*



































---

## 1. **DNS-Honeypot / Subdomain-Fuzzing-Falle**
Viele Bots probieren Subdomains wie `admin.`, `dev.`, `api.`, `backup.` usw. Du könntest einen Catch-All-DNS-Eintrag (`*`) auf einen Webserver legen, der für **nicht existierende Subdomains** eine Tarpit-Seite ausliefert.

### Nginx-Beispiel für nicht-existente Subdomains:
```nginx
server {
    listen 80 default_server;
    server_name _;
    # Alles, was nicht explizit definiert ist, landet hier
    return 301 /trap;
}
```

Zusätzlich: **Wildcard-Certificate** anbieten (via Let's Encrypt?) – das hält manche Bot-Scanner länger auf.

---

## 2. **HTTP-Authentication-Fake (Basic Auth Trap)**
Bots, die nach `.htpasswd`- oder `.htaccess`-Dateien suchen, bekommen eine echte Basic-Auth-Abfrage, aber die Credentials führen nirgendwo hin.

```nginx
location = /protected/admin/ {
    auth_basic "Restricted Access";
    auth_basic_user_file /dev/null;  # keine gültigen Logins
    # Trotzdem immer 401, egal was eingegeben wird
}
```

Plus: **Logge alle versuchten Benutzernamen/Passwörter** (die kommen Base64-codiert im `Authorization`-Header).

---

## 3. **Traffic-Reflection / Amplification vermeiden (Sicherheitshinweis)**
Deine Zip-Bomb und die Garbage-Responses sind okay, aber man sollte **keine offenen Redirects** auf fremde Dienste wie `httpbin.org/delay/30` setzen. Ein Bot könnte das ausnutzen, um deinen Server als Reflektor für DoS-Angriffe auf Dritte zu missbrauchen.

→ Besser eigene Slow-Endpoints mit `sleep()` in einem lokalen Backend. Oder `limit_rate` in Nginx:

```nginx
location /trap {
    limit_rate 1k;      # langsam ausliefern
    echo "Generating response...";
    # keine externen Aufrufe!
}
```

---

## 4. **Fake `robots.txt` mit `Sitemap`-Verweis auf Honeypot**
Viele Bots lesen die `Sitemap`-Angabe in `robots.txt`. Setze sie auf eine nicht-existente, aber langsame oder endlose URL.

```
Sitemap: https://example.com/sitemap.xml.gz
```

Dann in Nginx:
```nginx
location = /sitemap.xml.gz {
    return 302 /sitemap-loop;
}
location = /sitemap-loop {
    # Endlosschleife oder Dummy-XML mit immer neuen URLs
}
```

---

## 5. **JavaScript-Redirect + Cookie-Check kombinieren (Stealth)**
Dein JS-Fingerprint ist gut, aber du könntest **echte Nutzer** sofort durchlassen (nach Setzen des Cookies) und Bots, die kein JS ausführen, auf eine tarpit-Seite schicken.

Erweiterung: **Session-basierte Herausforderung** – beim ersten Besuch wird ein Token per JS gesetzt und gleichzeitig per AJAX validiert. Bots ohne JS-Engine scheitern.

---

## 6. **Fake `/.well-known/security.txt`**
Ein neuer Trend: Bots suchen nach `security.txt` für Bug-Bounty-Infos. Du könntest dort einen falschen Kontakt eintragen, der auf eine Honeypot-Mailadresse führt.

```
Contact: mailto:trap@example.com
Expires: 2026-01-01T00:00:00.000Z
```

Dann auf der Mail-Seite ebenfalls loggen.

---

## 7. **SMTP-Tarpit (Ergänzung zum Webserver)**
Du konzentrierst dich auf HTTP. Viele Bots scannen aber auch Mail-Ports (25, 587, 465). Ein `smtpd` mit `tarpit`-Funktion (z. B. `endless` greeting) wäre die logische Erweiterung. Gibt's als Python-Skript oder mit `dnsbl`-Anbindung.

---

## 8. **Fail2Ban mit Recidive für Wiederholungstäter**
Deine Fail2Ban-Integration ist gut. Aber du könntest eine zweite Jail `nginx-recidive` einrichten, die IPs, die mehrfach in verschiedenen Honeypots auftauchen, für **30 Tage** sperrt.

---

## 9. **Scraping-Erkennung via Request-Intervall**
Wenn eine IP innerhalb einer Sekunde >20 Seiten abruft (und kein gültiger User-Agent wie Googlebot), dann ist das ziemlich sicher ein Scraper. Dafür gibt es `mod_evasive` (Apache) oder bei Nginx `limit_req` + zusätzliches Logging + Sperrung.

---

## 10. **Fake-Datenbank-Dumps (SQL mit Schadcode)**
Bots, die nach `.sql`-Dateien suchen, könnten einen Fake-Dump mit **hunderteren INSERTs** bekommen, die eigentlich `SELECT SLEEP(10)` oder sogar `DROP DATABASE` enthalten (natürlich nur als Text – aber wenn ein Bot das blind einspielt, crasht seine eigene Datenbank 😈).

```sql
-- fake_dump.sql
INSERT INTO users VALUES (1, 'admin', 'SLEEP(5)');
...
```

---

In einigen Ländern könnte das aktive Ausliefern von Zip-Bomben oder das Nachahmen von Login-Seiten als „Hacking-Tool“ oder „Täuschung“ gewertet werden. Du solltest in deiner README einen **Haftungsausschluss** und einen Hinweis auf „nur auf eigenen Servern / mit Erlaubnis“ einfügen.



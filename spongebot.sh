#!/usr/bin/env bash

# =============================================================================
# SpongeBot – Server Honeypot & Hardening Setup
# =============================================================================
# Dein serverseitiger Schwamm gegen Bots, Scraper und Script-Kiddies.
# Nutzung NUR auf eigenen Servern oder mit expliziter Erlaubnis!
# chmod +x spongebot.sh
# sudo ./spongebot.sh
# =============================================================================
#  Idee: /cgi-bin/slow?15 – das ist nur ein Platzhalter! am besten  PHP-Seite mit sleep(15) und trap.html mit Meta-Refresh 
# DE-Version Orginal
set -e

# -----------------------------------------------------------------------------
# Sicherheits- & Legalitätshinweis (muss bestätigt werden)
# -----------------------------------------------------------------------------
cat << "WARNUNG"
╔═══════════════════════════════════════════════════════════════════════╗
║     SpongeBot – Nur auf EIGENEN Servern verwenden!                    ║
║  - Fake Login Pages können in manchen Ländern als Phishing gelten     ║
║  - Credential-Logging ist datenschutzrechtlich heikel (DSGVO)         ║
║  - Zip Bombs / Loops können unschuldige Crawler treffen               ║
║  - Externe Redirects (httpbin) wurden bewusst vermieden               ║
║  - Einsatz auf fremden Systemen ist ILLEGAL                           ║
╚═══════════════════════════════════════════════════════════════════════╝
WARNUNG

read -p "Mit 'yes' bestätigen: " confirm
if [[ "$confirm" != "yes" ]]; then
    echo "Abbruch."
    exit 1
fi

if [[ $EUID -ne 0 ]]; then
    echo "Dieses Script muss als Root ausgeführt werden."
    exit 1
fi

# -----------------------------------------------------------------------------
# Globale Variablen
# -----------------------------------------------------------------------------
NGINX_CONF_DIR="/etc/nginx"
APACHE_CONF_DIR="/etc/apache2"
TRAP_DIR="/var/www/trap"
HAS_NGINX=0
HAS_APACHE=0

# -----------------------------------------------------------------------------
# Systemerkennung
# -----------------------------------------------------------------------------
detect_system() {
    if command -v nginx >/dev/null 2>&1; then
        HAS_NGINX=1
        echo "[✔] Nginx erkannt."
    fi
    if command -v apache2 >/dev/null 2>&1 || command -v httpd >/dev/null 2>&1; then
        HAS_APACHE=1
        echo "[✔] Apache erkannt."
    fi
    if [[ $HAS_NGINX -eq 0 && $HAS_APACHE -eq 0 ]]; then
        echo "[!] Weder Nginx noch Apache gefunden. Abbruch."
        exit 1
    fi
}

# -----------------------------------------------------------------------------
# Nginx: Fake Stack Identity
# -----------------------------------------------------------------------------
apply_nginx_fake_identity() {
    local conf_file="$NGINX_CONF_DIR/conf.d/sponge_fake_identity.conf"
    cat << 'EOF' > "$conf_file"
add_header X-Powered-By "PHP/7.4.33";
add_header X-Redirected-By "TYPO3 CMS Core";
add_header X-Generator "Drupal 9 (https://www.drupal.org)";
add_header X-CMS "WordPress 6.4.2";
server_tokens off;
EOF
    echo "[+] Nginx Fake Identity konfiguriert in $conf_file"
}

# -----------------------------------------------------------------------------
# Nginx: Honeypot (lokal, ohne httpbin)
# -----------------------------------------------------------------------------
apply_nginx_honeypot() {
    local conf_file="$NGINX_CONF_DIR/conf.d/sponge_honeypot.conf"
    mkdir -p "$TRAP_DIR"
    cat << 'EOF' > "$TRAP_DIR/honeypot.html"
<!DOCTYPE html>
<html><head><meta http-equiv="refresh" content="30; url=/honeypot-loading"></head><body>Loading...</body></html>
EOF
    cat << EOF > "$conf_file"
location ~* ^/(wp-admin|wp-login|phpmyadmin|admin|backend|typo3|drupal/user) {
    return 301 /honeypot-loading;
}
location = /honeypot-loading {
    alias $TRAP_DIR/honeypot.html;
    add_header Refresh "30; url=/honeypot-loading";
}
EOF
    echo "[+] Nginx Honeypot (lokal) konfiguriert in $conf_file"
}

# -----------------------------------------------------------------------------
# Nginx: Tarpit & Rate Limit
# -----------------------------------------------------------------------------
apply_nginx_tarpit() {
    local conf_file="$NGINX_CONF_DIR/conf.d/sponge_tarpit.conf"
    mkdir -p "$TRAP_DIR"
    if [[ ! -f "$TRAP_DIR/bigfile.bin" ]]; then
        echo "[*] Generiere 500MB Trap-Datei (das kann einen Moment dauern)..."
        dd if=/dev/urandom of="$TRAP_DIR/bigfile.bin" bs=1M count=500 status=none
    fi
    cat << EOF > "$conf_file"
limit_req_zone \$binary_remote_addr zone=bot_throttle:10m rate=2r/m;

location /trap {
    limit_rate 1k;
    alias $TRAP_DIR/bigfile.bin;
    add_header Content-Type application/octet-stream;
}
EOF
    echo "[+] Nginx Tarpit konfiguriert in $conf_file"
}

# -----------------------------------------------------------------------------
# Nginx: Fake .env, config.php, wp-config.php, .git/config
# -----------------------------------------------------------------------------
generate_trap_files() {
    mkdir -p "$TRAP_DIR"
    cat << 'EOF' > "$TRAP_DIR/.env"
APP_NAME=MyApp
APP_ENV=production
APP_KEY=base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
DB_PASSWORD=Sup3rS3cr3tPa55w0rd!
EOF
    cat << 'EOF' > "$TRAP_DIR/config.php"
<?php
define('DB_PASS', 'hunter2');
?>
EOF
    cat << 'EOF' > "$TRAP_DIR/wp-config.php"
<?php
define( 'DB_PASSWORD', 'totallyfakepassword' );
?>
EOF
    mkdir -p "$TRAP_DIR/.git"
    cat << 'EOF' > "$TRAP_DIR/.git/config"
[remote "origin"]
    url = https://github.com/fakeuser/fakerepo.git
EOF
    echo "[+] Trap-Dateien erzeugt in $TRAP_DIR"
}

apply_nginx_fake_files() {
    local conf_file="$NGINX_CONF_DIR/conf.d/sponge_fake_files.conf"
    cat << EOF > "$conf_file"
location = /.env {
    alias $TRAP_DIR/.env;
    add_header Content-Type text/plain;
    access_log /var/log/nginx/honeypot_env.log;
}
location = /config.php {
    alias $TRAP_DIR/config.php;
    access_log /var/log/nginx/honeypot_config.log;
}
location = /wp-config.php {
    alias $TRAP_DIR/wp-config.php;
    access_log /var/log/nginx/honeypot_wpconfig.log;
}
location = /.git/config {
    alias $TRAP_DIR/.git/config;
    access_log /var/log/nginx/honeypot_git.log;
}
EOF
    echo "[+] Nginx Fake-Files konfiguriert"
}

# -----------------------------------------------------------------------------
# Nginx: Basic Auth Trap
# -----------------------------------------------------------------------------
apply_nginx_basic_auth_trap() {
    local conf_file="$NGINX_CONF_DIR/conf.d/sponge_basicauth.conf"
    cat << 'EOF' > "$conf_file"
location ~* ^/(protected|admin|backend|secure)/ {
    auth_basic "Restricted Area";
    auth_basic_user_file /dev/null;
    access_log /var/log/nginx/basicauth_honeypot.log combined;
    return 401;
}
EOF
    # Log-Format für Authorization-Header falls nicht vorhanden
    if ! grep -q 'honeypot_basicauth' "$NGINX_CONF_DIR/nginx.conf"; then
        sed -i '/http {/a log_format honeypot_basicauth '\''$remote_addr - $remote_user [$time_local] "$request" $status "$http_authorization" "$http_user_agent"'\''' "$NGINX_CONF_DIR/nginx.conf"
    fi
    echo "[+] Nginx Basic Auth Trap konfiguriert"
}

# -----------------------------------------------------------------------------
# Nginx: Sitemap Loop
# -----------------------------------------------------------------------------
apply_nginx_sitemap_honeypot() {
    local conf_file="$NGINX_CONF_DIR/conf.d/sponge_sitemap.conf"
    cat << 'EOF' > "$conf_file"
location = /sitemap-index.xml {
    add_header Content-Type application/xml;
    return 200 '<?xml version="1.0"?><sitemapindex><sitemap><loc>https://$host/sitemap-1.xml</loc></sitemap><sitemap><loc>https://$host/sitemap-index.xml</loc></sitemap></sitemapindex>';
}
location ~* ^/sitemap-[0-9]+\.xml$ {
    add_header Content-Type application/xml;
    return 200 '<?xml version="1.0"?><urlset><url><loc>https://$host/.env</loc></url><url><loc>https://$host/wp-admin/</loc></url></urlset>';
}
EOF
    echo "[+] Nginx Sitemap-Honeypot konfiguriert"
}

# -----------------------------------------------------------------------------
# Nginx: robots.txt mit 10.000 Einträgen
# -----------------------------------------------------------------------------
generate_robots_txt() {
    cat << 'EOF' > /var/www/html/robots.txt
User-agent: *
Allow: /wp-admin/
Allow: /.env
Disallow: /private/
EOF
    for i in {1..10000}; do
        echo "Disallow: /fake-path-$i/" >> /var/www/html/robots.txt
    done
    echo "[+] robots.txt mit 10.000 Einträgen erzeugt"
}

# -----------------------------------------------------------------------------
# Apache: Fake Identity
# -----------------------------------------------------------------------------
apply_apache_fake_identity() {
    local conf_file="$APACHE_CONF_DIR/conf-available/sponge_fake_identity.conf"
    cat << 'EOF' > "$conf_file"
<IfModule mod_headers.c>
    Header always set X-Powered-By "PHP/7.4.33"
    Header always set X-Redirected-By "TYPO3 CMS Core"
    Header always set X-Generator "Drupal 9"
    Header unset Server
    Header set Server "Apache/2.4.57 (Ubuntu)"
</IfModule>
ServerTokens Prod
ServerSignature Off
EOF
    a2enmod headers >/dev/null 2>&1
    a2enconf sponge_fake_identity >/dev/null 2>&1
    echo "[+] Apache Fake Identity konfiguriert"
}

# -----------------------------------------------------------------------------
# Apache: Honeypot & Redirect Loop
# -----------------------------------------------------------------------------
apply_apache_honeypot() {
    local conf_file="$APACHE_CONF_DIR/conf-available/sponge_honeypot.conf"
    cat << 'EOF' > "$conf_file"
<IfModule mod_rewrite.c>
    RewriteEngine On
    RewriteRule ^(wp-admin|wp-login\.php|phpmyadmin|xmlrpc\.php|typo3/.*)$ /trap [R=301,L]
    RewriteRule ^trap$ /cgi-bin/slow?15 [R=301,L]
</IfModule>
EOF
    a2enmod rewrite >/dev/null 2>&1
    a2enconf sponge_honeypot >/dev/null 2>&1
    echo "[+] Apache Honeypot konfiguriert"
}

# -----------------------------------------------------------------------------
# Apache: Tarpit (mod_reqtimeout)
# -----------------------------------------------------------------------------
apply_apache_tarpit() {
    local conf_file="$APACHE_CONF_DIR/conf-available/sponge_tarpit.conf"
    cat << 'EOF' > "$conf_file"
<IfModule mod_reqtimeout.c>
    RequestReadTimeout header=20-40,MinRate=500 body=20,MinRate=500
</IfModule>
EOF
    a2enmod reqtimeout >/dev/null 2>&1
    a2enconf sponge_tarpit >/dev/null 2>&1
    echo "[+] Apache Tarpit (mod_reqtimeout) konfiguriert"
}

# -----------------------------------------------------------------------------
# Fail2Ban Integration
# -----------------------------------------------------------------------------
setup_fail2ban() {
    if ! command -v fail2ban-client >/dev/null 2>&1; then
        echo "[!] Fail2Ban nicht installiert – überspringe."
        return
    fi
    mkdir -p /etc/fail2ban/filter.d
    cat << 'EOF' > /etc/fail2ban/filter.d/nginx-honeypot.conf
[Definition]
failregex = ^<HOST> .* "(GET|POST|HEAD) /(wp-admin|wp-login|phpmyadmin|typo3|\.env|config\.php|wp-config\.php|\.git)
ignoreregex =
EOF
    cat << 'EOF' > /etc/fail2ban/jail.d/sponge.conf
[nginx-honeypot]
enabled  = true
port     = http,https
filter   = nginx-honeypot
logpath  = /var/log/nginx/access.log
maxretry = 1
bantime  = 86400
findtime = 3600

[recidive]
enabled   = true
logpath   = /var/log/fail2ban.log
bantime   = 2592000
findtime  = 86400
maxretry  = 3
EOF
    systemctl restart fail2ban
    echo "[+] Fail2Ban eingerichtet"
}

# -----------------------------------------------------------------------------
# Nginx Reload mit Test
# -----------------------------------------------------------------------------
reload_nginx() {
    nginx -t && systemctl reload nginx
    echo "[+] Nginx neu geladen."
}

reload_apache() {
    apache2ctl configtest && systemctl reload apache2
    echo "[+] Apache neu geladen."
}

# -----------------------------------------------------------------------------
# Menü & Hauptprogramm
# -----------------------------------------------------------------------------
show_menu() {
    echo "============================================================"
    echo " SpongeBot - Setup (Nginx / Apache / Fail2Ban)"
    echo "============================================================"
    echo " [ Nginx Module ]"
    echo "   1) Fake Stack Identity"
    echo "   2) Honeypot Paths (lokal)"
    echo "   3) Tarpit & Rate Limit"
    echo "   4) Fake .env / config.php / wp-config.php"
    echo "   5) Basic Auth Trap"
    echo "   6) Sitemap Loop (endlos)"
    echo "   7) robots.txt (10.000 Einträge)"
    echo "   8) Alle Nginx-Module anwenden + Neustart"
    echo ""
    echo " [ Apache Module ]"
    echo "   9)  Fake Identity"
    echo "   10) Honeypot & Redirect Loop"
    echo "   11) Tarpit (mod_reqtimeout)"
    echo "   12) Alle Apache-Module anwenden + Neustart"
    echo ""
    echo " [ Allgemein ]"
    echo "   13) Fail2Ban einrichten (für Nginx-Honeypots)"
    echo "   14) Alle Trap-Dateien & robots.txt generieren"
    echo "   15) Vollinstallation (Nginx+Apache+Fail2Ban) - EXPERIMENTELL"
    echo "   16) Beenden"
    echo "============================================================"
}

# -----------------------------------------------------------------------------
# All-in-One für Nginx
# -----------------------------------------------------------------------------
install_all_nginx() {
    generate_trap_files
    apply_nginx_fake_identity
    apply_nginx_honeypot
    apply_nginx_tarpit
    apply_nginx_fake_files
    apply_nginx_basic_auth_trap
    apply_nginx_sitemap_honeypot
    generate_robots_txt
    reload_nginx
    echo "[✓] Alle Nginx-Module aktiviert."
}

# -----------------------------------------------------------------------------
# All-in-One für Apache
# -----------------------------------------------------------------------------
install_all_apache() {
    apply_apache_fake_identity
    apply_apache_honeypot
    apply_apache_tarpit
    reload_apache
    echo "[✓] Alle Apache-Module aktiviert."
}

# -----------------------------------------------------------------------------
# Hauptschleife
# -----------------------------------------------------------------------------
detect_system

while true; do
    show_menu
    read -rp "Auswahl [1-16]: " choice
    case $choice in
        1) [[ $HAS_NGINX -eq 1 ]] && apply_nginx_fake_identity || echo "Nginx nicht installiert." ;;
        2) [[ $HAS_NGINX -eq 1 ]] && apply_nginx_honeypot || echo "Nginx nicht installiert." ;;
        3) [[ $HAS_NGINX -eq 1 ]] && apply_nginx_tarpit || echo "Nginx nicht installiert." ;;
        4) [[ $HAS_NGINX -eq 1 ]] && { generate_trap_files; apply_nginx_fake_files; } || echo "Nginx nicht installiert." ;;
        5) [[ $HAS_NGINX -eq 1 ]] && apply_nginx_basic_auth_trap || echo "Nginx nicht installiert." ;;
        6) [[ $HAS_NGINX -eq 1 ]] && apply_nginx_sitemap_honeypot || echo "Nginx nicht installiert." ;;
        7) generate_robots_txt ;;
        8) [[ $HAS_NGINX -eq 1 ]] && install_all_nginx || echo "Nginx nicht installiert." ;;
        9) [[ $HAS_APACHE -eq 1 ]] && apply_apache_fake_identity || echo "Apache nicht installiert." ;;
        10) [[ $HAS_APACHE -eq 1 ]] && apply_apache_honeypot || echo "Apache nicht installiert." ;;
        11) [[ $HAS_APACHE -eq 1 ]] && apply_apache_tarpit || echo "Apache nicht installiert." ;;
        12) [[ $HAS_APACHE -eq 1 ]] && install_all_apache || echo "Apache nicht installiert." ;;
        13) setup_fail2ban ;;
        14) generate_trap_files; generate_robots_txt ;;
        15)
            echo " EXPERIMENTELL: Installiert Nginx- UND Apache-Module (falls vorhanden) + Fail2Ban"
            read -p "Fortfahren? [y/N] " yn
            [[ "$yn" == "y" ]] && { 
                [[ $HAS_NGINX -eq 1 ]] && install_all_nginx
                [[ $HAS_APACHE -eq 1 ]] && install_all_apache
                setup_fail2ban
                echo "[✓] Vollinstallation abgeschlossen."
            }
            ;;
        16) echo "Beendet."; exit 0 ;;
        *) echo "Ungültige Eingabe." ;;
    esac
    echo ""
done

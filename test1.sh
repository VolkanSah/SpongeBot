#!/usr/bin/env bash
# OLd test from v1.0

set -e

if [[ $EUID -ne 0 ]]; then
   echo "Dieses Script muss als Root ausgeführt werden."
   exit 1
fi

NGINX_CONF_DIR="/etc/nginx"
APACHE_CONF_DIR="/etc/apache2"
TRAP_DIR="/var/www/trap"

detect_system() {
    HAS_NGINX=0
    HAS_APACHE=0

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

apply_nginx_honeypot() {
    local conf_file="$NGINX_CONF_DIR/conf.d/sponge_honeypot.conf"
    cat << 'EOF' > "$conf_file"
location ~* ^/(wp-admin|wp-login|phpmyadmin|admin|backend|typo3|drupal/user) {
    return 301 /honeypot-loading;
}
location = /honeypot-loading {
    proxy_pass http://httpbin.org/delay/30;
    proxy_read_timeout 35s;
}
EOF
    echo "[+] Nginx Honeypot konfiguriert in $conf_file"
}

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

reload_nginx() {
    nginx -t && systemctl reload nginx
    echo "[+] Nginx neu geladen."
}

show_menu() {
    echo "======================================"
    echo " SpongeBot - Setup"
    echo "======================================"
    echo "1) Nginx: Fake Stack Identity anwenden"
    echo "2) Nginx: Honeypot Paths anwenden"
    echo "3) Nginx: Tarpit & Rate Limit anwenden"
    echo "4) Alle Nginx Module anwenden & Service neustarten"
    echo "5) Beenden"
    echo "======================================"
}

detect_system

while true; do
    show_menu
    read -rp "Auswahl [1-5]: " choice
    case $choice in
        1)
            [[ $HAS_NGINX -eq 1 ]] && apply_nginx_fake_identity || echo "Nginx nicht installiert."
            ;;
        2)
            [[ $HAS_NGINX -eq 1 ]] && apply_nginx_honeypot || echo "Nginx nicht installiert."
            ;;
        3)
            [[ $HAS_NGINX -eq 1 ]] && apply_nginx_tarpit || echo "Nginx nicht installiert."
            ;;
        4)
            if [[ $HAS_NGINX -eq 1 ]]; then
                apply_nginx_fake_identity
                apply_nginx_honeypot
                apply_nginx_tarpit
                reload_nginx
            else
                echo "Nginx nicht installiert."
            fi
            ;;
        5)
            echo "Beendet."
            exit 0
            ;;
        *)
            echo "Ungültige Eingabe."
            ;;
    esac
done

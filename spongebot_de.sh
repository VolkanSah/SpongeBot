#!/usr/bin/env bash
# =============================================================================
#  SpongeBot 2.0 – Honeypot, Tarpit & Bot-Abwehr für Nginx / Apache
# =============================================================================
#  Dein serverseitiger Schwamm gegen KI-Crawler, Scanner und Script-Kiddies.
#  NUR auf eigenen Servern oder mit ausdrücklicher Erlaubnis verwenden!
#
#  Nutzung:   sudo ./spongebot.sh            (interaktives Menü)
#             sudo ./spongebot.sh --status   (Status & Top-Angreifer)
#             sudo ./spongebot.sh --help
#
#  Was gegenüber 1.0 anders ist:
#   - Nginx: Snippets landen im server-Block (nicht mehr in conf.d, wo
#     `location` ungültig ist). Nur Zonen/Maps/Log-Format liegen in conf.d.
#   - Jede Änderung läuft als Transaktion: Backup -> nginx -t / configtest ->
#     Reload. Schlägt etwas fehl, wird automatisch zurückgerollt.
#   - Fail2Ban liest dieselben Logs, in die der Honeypot schreibt, hat eine
#     Whitelist und wird per fail2ban-regex vor dem Aktivieren getestet.
#   - KI-Bots: robots.txt (mit Backup, Marker-Block) + User-Agent-Sperre (403).
#   - Keine Honeypot-URLs in Sitemaps (sonst bannst du Googlebot).
#   - Tarpit mit kleiner Datei + limit_rate statt 500-MB-Datei.
#   - Basic-Auth-Falle sendet einen echten 401 und loggt KEINE Zugangsdaten.
#   - Apache: korrekte Rewrite-/Alias-Muster, ehrliche Beschreibung (Apache
#     blockiert Worker -> dort nur kurze Verzögerung), Debian UND RHEL.
#   - Saubere Deinstallation (--uninstall bzw. Menüpunkt).
#
#  Testmodus ohne Root:  SPONGE_ROOT=/tmp/sandbox ./spongebot.sh
# =============================================================================

set -uo pipefail
umask 022
shopt -u patsub_replacement 2>/dev/null || true

readonly VERSION="2.0"
ROOT="${SPONGE_ROOT:-}"          # nur für Tests: alle Pfade bekommen dieses Präfix

# -----------------------------------------------------------------------------
# Pfade & Konstanten
# -----------------------------------------------------------------------------
TRAP_DIR="$ROOT/var/www/sponge-trap"
STATE_DIR="$ROOT/etc/spongebot"
STATE_FILE="$STATE_DIR/state.conf"
BACKUP_ROOT="$ROOT/var/backups/spongebot"
NGINX_DIR="$ROOT/etc/nginx"
NGX_LOG="$ROOT/var/log/nginx/sponge_honeypot.log"
F2B_DIR="$ROOT/etc/fail2ban"
LOGROTATE_FILE="$ROOT/etc/logrotate.d/spongebot"
MARK_BEGIN="# BEGIN SpongeBot"
MARK_END="# END SpongeBot"

HAS_NGINX=0
HAS_APACHE=0
APACHE_FLAVOR=""
APACHE_CONF_DIR=""
APACHE_ENABLED_DIR=""
APACHE_LOG_DIR=""
APACHE_ACCESS=""
APACHE_SVC=""
APACHECTL=""

CONFIG_DONE=0
SELECTED_SITES=()
TX_DIR=""
CANARY=""

# KI-Crawler (User-Agent-Sperre + robots.txt). Liste nach Bedarf anpassen!
# Achtung: Such-/Assistenten-Bots (OAI-SearchBot, Perplexity-User, DuckAssistBot,
# ChatGPT-User ...) kannst du entfernen, wenn du dort gefunden werden willst.
AI_BOTS=(GPTBot ChatGPT-User OAI-SearchBot ClaudeBot Claude-Web anthropic-ai
         CCBot PerplexityBot Perplexity-User Bytespider Amazonbot
         Meta-ExternalAgent Meta-ExternalFetcher FacebookBot Diffbot
         ImagesiftBot Omgilibot cohere-ai AI2Bot Timpibot DuckAssistBot
         MistralAI-User)
# Nur als robots.txt-Token vorhanden (kein eigener User-Agent im Request):
AI_ROBOTS_ONLY=(Google-Extended Applebot-Extended)

# -----------------------------------------------------------------------------
# Ausgabe-Helfer
# -----------------------------------------------------------------------------
if [[ -t 1 ]]; then
    C_G=$'\e[32m'; C_Y=$'\e[33m'; C_R=$'\e[31m'; C_B=$'\e[1m'; C_0=$'\e[0m'
else
    C_G=""; C_Y=""; C_R=""; C_B=""; C_0=""
fi
ok()   { printf '%s[+]%s %s\n' "$C_G" "$C_0" "$*"; }
info() { printf '[*] %s\n' "$*"; }
warn() { printf '%s[!]%s %s\n' "$C_Y" "$C_0" "$*" >&2; }
err()  { printf '%s[x]%s %s\n' "$C_R" "$C_0" "$*" >&2; }
die()  { err "$*"; exit 1; }

ask_yn() {
    local a
    read -rp "$1 [j/N] " a || return 1
    [[ $a =~ ^([jJyY]|ja|Ja|yes|Yes)$ ]]
}

usage() {
    cat <<EOF
SpongeBot $VERSION
  sudo ./spongebot.sh              Interaktives Menü
  sudo ./spongebot.sh --status     Status, Jail-Infos, Top-Angreifer
  sudo ./spongebot.sh --uninstall  Alles wieder entfernen
  ./spongebot.sh --help            Diese Hilfe
EOF
}

# -----------------------------------------------------------------------------
# Kleine Utilities
# -----------------------------------------------------------------------------
join_by()   { local IFS="$1"; shift; printf '%s' "$*"; }
re_escape() { printf '%s' "$1" | sed 's/[][\\.^$*+?(){}|]/\\&/g'; }
rand_hex()  { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }

state_get() {
    if [[ -f $STATE_FILE ]]; then
        sed -n "s/^$1=//p" "$STATE_FILE" | tail -n 1
    fi
    return 0
}
state_set() {
    install -d -m 700 "$STATE_DIR"
    touch "$STATE_FILE"
    chmod 600 "$STATE_FILE"
    sed -i "/^$1=/d" "$STATE_FILE"
    printf '%s=%s\n' "$1" "$2" >> "$STATE_FILE"
}

# -----------------------------------------------------------------------------
# Transaktionen: Backup, Schreiben, Rollback
# -----------------------------------------------------------------------------
tx_backup() {
    local f=$1
    [[ -n $TX_DIR ]] || return 0
    if grep -qxF -- "$f" "$TX_DIR/created.list" 2>/dev/null; then
        return 0
    fi
    if [[ -e $f || -L $f ]]; then
        if [[ ! -e $TX_DIR/files$f && ! -L $TX_DIR/files$f ]]; then
            mkdir -p "$TX_DIR/files$(dirname "$f")"
            cp -a "$f" "$TX_DIR/files$f"
        fi
    else
        printf '%s\n' "$f" >> "$TX_DIR/created.list"
    fi
    return 0
}

tx_rollback() {
    [[ -n $TX_DIR && -d $TX_DIR ]] || return 0
    local f rel
    # Dateiweise zurückkopieren (Verzeichnisse/Zeitstempel bleiben unangetastet)
    if [[ -d $TX_DIR/files ]]; then
        while IFS= read -r -d '' rel; do
            cp -a "$TX_DIR/files/$rel" "/${rel#./}"
        done < <(cd "$TX_DIR/files" && find . \( -type f -o -type l \) -print0)
    fi
    if [[ -s $TX_DIR/created.list ]]; then
        while IFS= read -r f; do
            rm -f -- "$f"
        done < "$TX_DIR/created.list"
    fi
    return 0
}

# Schreibt STDIN nach $1 (Modus $2, Standard 644) und ersetzt Platzhalter.
write_file() {
    local f=$1 mode=${2:-644} c
    c=$(cat)
    c=${c//@TRAP_DIR@/"$TRAP_DIR"}
    c=${c//@AIBOTS@/"${AI_RE:-}"}
    c=${c//@PATHRE@/"${PATH_RE:-}"}
    c=${c//@CANARY@/"$CANARY"}
    tx_backup "$f"
    install -d "$(dirname "$f")"
    printf '%s\n' "$c" > "$f"
    chmod "$mode" "$f"
}

run_module() {
    local name=$1 rc
    shift
    TX_DIR="$BACKUP_ROOT/$(date +%Y%m%d-%H%M%S)-$name"
    install -d -m 700 "$TX_DIR/files"
    : > "$TX_DIR/created.list"
    (
        set -Eeuo pipefail
        trap 'err "Fehler in Zeile $LINENO: $BASH_COMMAND"' ERR
        "$@"
    )
    rc=$?
    if (( rc != 0 )); then
        warn "Modul '$name' fehlgeschlagen – stelle den vorherigen Zustand wieder her ..."
        tx_rollback
        err "Rollback abgeschlossen. Es wurde nichts neu geladen. Backup: $TX_DIR"
        return 1
    fi
    ok "Modul '$name' erfolgreich. Backup der Originale: $TX_DIR"
    return 0
}

# -----------------------------------------------------------------------------
# Systemerkennung
# -----------------------------------------------------------------------------
detect_system() {
    if command -v nginx >/dev/null 2>&1; then
        HAS_NGINX=1
        ok "Nginx erkannt."
    fi
    if command -v apache2ctl >/dev/null 2>&1 || command -v apachectl >/dev/null 2>&1; then
        APACHECTL=$(command -v apache2ctl || command -v apachectl)
        if [[ -d $ROOT/etc/apache2/conf-available ]]; then
            APACHE_FLAVOR=debian
            APACHE_CONF_DIR="$ROOT/etc/apache2/conf-available"
            APACHE_ENABLED_DIR="$ROOT/etc/apache2/conf-enabled"
            APACHE_LOG_DIR="$ROOT/var/log/apache2"
            APACHE_ACCESS="access.log"
            APACHE_SVC="apache2"
            HAS_APACHE=1
        elif [[ -d $ROOT/etc/httpd/conf.d ]]; then
            APACHE_FLAVOR=rhel
            APACHE_CONF_DIR="$ROOT/etc/httpd/conf.d"
            APACHE_ENABLED_DIR=""
            APACHE_LOG_DIR="$ROOT/var/log/httpd"
            APACHE_ACCESS="access_log"
            APACHE_SVC="httpd"
            HAS_APACHE=1
        else
            warn "Apache gefunden, aber Konfigurationsverzeichnis unbekannt – Apache-Module deaktiviert."
        fi
        if (( HAS_APACHE )); then ok "Apache erkannt ($APACHE_FLAVOR)."; fi
    fi
    if (( HAS_NGINX == 0 && HAS_APACHE == 0 )); then
        die "Weder Nginx noch Apache gefunden."
    fi
}

need_nginx()  { (( HAS_NGINX ))  || die "Nginx ist nicht installiert."; }
need_apache() { (( HAS_APACHE )) || die "Apache ist nicht installiert oder nicht unterstützt."; }

reload_service() {
    local svc=$1
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "$svc" 2>/dev/null; then
        systemctl reload "$svc"
        ok "$svc neu geladen."
    else
        warn "$svc läuft nicht unter systemd – bitte manuell neu laden."
    fi
}

nginx_test_reload() {
    nginx -t 2>&1 | sed 's/^/    /'
    reload_service nginx
}
apache_test_reload() {
    "$APACHECTL" configtest 2>&1 | sed 's/^/    /'
    reload_service "$APACHE_SVC"
}

# -----------------------------------------------------------------------------
# Konfiguration, Fallen-Pfade, interaktive Fragen
# -----------------------------------------------------------------------------
build_paths() {
    # Prefix-Pfade (Nginx: location ^~, Apache: AliasMatch, Fail2Ban: Prefix-Regex)
    TRAP_PATHS=(/.env /.git/ /.svn/ /.aws/ /.ssh/ /.DS_Store
                /phpmyadmin /phpMyAdmin /pma/ /myadmin/ /adminer.php
                /vendor/phpunit/ /actuator/ /backup.sql /dump.sql /db.sql)
    # Exakte Köder-Dateien (liegen in $TRAP_DIR)
    FAKE_FILES=(/.env /config.php /wp-config.php /.git/config)
    # Basic-Auth-Köder (echter 401 mit WWW-Authenticate)
    AUTH_PATHS=(/manager/html /protected/)
    if [[ $(state_get REAL_WP) != yes ]]; then
        TRAP_PATHS+=(/wp-login.php /xmlrpc.php /wp-admin)
    fi
    ALL_PATHS=("${TRAP_PATHS[@]}" "${FAKE_FILES[@]}" "${AUTH_PATHS[@]}")
}

path_regex() {
    local out=() p
    for p in "${ALL_PATHS[@]}"; do
        p=${p#/}
        out+=("$(re_escape "$p")")
    done
    join_by '|' "${out[@]}"
}

find_nginx_sites() {
    local f
    for f in "$NGINX_DIR"/sites-enabled/* "$NGINX_DIR"/conf.d/*.conf; do
        [[ -e $f ]] || continue
        [[ $f == */sponge_* ]] && continue
        if grep -qE '^[[:space:]]*server[[:space:]]*\{' "$f"; then
            printf '%s\n' "$f"
        fi
    done
    return 0
}

ensure_config() {
    (( CONFIG_DONE )) && return 0
    local cur def ips

    echo
    info "Erst ein paar Sicherheitsfragen, damit du dich nicht selbst aussperrst."

    cur=$(state_get WHITELIST)
    if [[ -n $cur ]]; then
        def=$cur
    else
        def=${SSH_CLIENT:-}
        def=${def%% *}
    fi
    read -rp "Deine IP-Adressen (Whitelist, werden nie gebannt) [${def:-keine}]: " ips || ips=""
    ips=${ips:-$def}
    if [[ -n $ips && ! $ips =~ ^[0-9a-fA-F:./[:space:]]+$ ]]; then
        die "Ungültige IP-Angabe."
    fi
    if [[ -z $ips ]]; then
        warn "Ohne Whitelist kannst du dich selbst aussperren!"
        ask_yn "Trotzdem ohne Whitelist fortfahren?" || die "Abbruch."
    fi
    state_set WHITELIST "$ips"

    if ask_yn "Läuft auf diesem Server ECHTES WordPress (dann werden wp-login/xmlrpc/wp-admin KEINE Fallen)?"; then
        state_set REAL_WP yes
    else
        state_set REAL_WP no
    fi

    if grep -Rqs 'real_ip_header' "$NGINX_DIR" 2>/dev/null; then
        info "real_ip_header erkannt – Client-IPs sollten korrekt sein."
        state_set PROXY no
    elif ask_yn "Steht der Server hinter Cloudflare / Proxy / Load-Balancer?"; then
        state_set PROXY yes
        warn "Fail2Ban wird übersprungen (sonst bannst du die Proxy-IP). Erst real_ip einrichten!"
    else
        state_set PROXY no
    fi

    build_paths
    echo
    info "Diese Pfade werden zu Fallen (Treffer = verdächtig):"
    printf '    %s\n' "${ALL_PATHS[@]}"
    if ! ask_yn "Wird KEINER dieser Pfade von einer echten Anwendung genutzt?"; then
        die "Bitte passe die Listen in build_paths() im Script an und starte neu."
    fi

    AI_RE=$(join_by '|' "${AI_BOTS[@]}")
    PATH_RE=$(path_regex)
    CONFIG_DONE=1
}

select_sites() {
    (( HAS_NGINX )) || return 0
    (( ${#SELECTED_SITES[@]} > 0 )) && return 0
    local cands=() i sel n
    mapfile -t cands < <(find_nginx_sites)
    if (( ${#cands[@]} == 0 )); then
        warn "Keine Nginx-server-Blöcke gefunden – Snippets müssen manuell eingebunden werden."
        return 0
    fi
    echo
    info "Gefundene Nginx-Sites:"
    for i in "${!cands[@]}"; do
        printf '    %d) %s\n' "$((i + 1))" "${cands[$i]}"
    done
    read -rp "In welche Sites einbinden? (Nummern, 'a' = alle) [a]: " sel || sel="a"
    sel=${sel:-a}
    if [[ $sel == a ]]; then
        SELECTED_SITES=("${cands[@]}")
    else
        for n in $sel; do
            if [[ $n =~ ^[0-9]+$ ]] && (( n >= 1 && n <= ${#cands[@]} )); then
                SELECTED_SITES+=("${cands[$((n - 1))]}")
            else
                die "Ungültige Auswahl: $n"
            fi
        done
    fi
}

ensure_webroot() {
    local cur wr
    cur=$(state_get WEBROOT)
    cur=${cur:-$ROOT/var/www/html}
    read -rp "Web-Root für die robots.txt [$cur]: " wr || wr=""
    wr=${wr:-$cur}
    if [[ ! $wr =~ ^[A-Za-z0-9_./-]+$ || ! -d $wr ]]; then
        die "Verzeichnis ungültig oder nicht vorhanden: $wr"
    fi
    state_set WEBROOT "$wr"
}

# -----------------------------------------------------------------------------
# Trap-Dateien (gemeinsam für Nginx & Apache)
# -----------------------------------------------------------------------------
generate_trap_files() {
    install -d -m 755 "$TRAP_DIR" "$TRAP_DIR/.git"
    CANARY=$(rand_hex 12)

    if [[ ! -f $TRAP_DIR/.env ]]; then
        write_file "$TRAP_DIR/.env" <<'EOF'
APP_NAME=MyApp
APP_ENV=production
APP_DEBUG=false
APP_KEY=base64:@CANARY@AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
DB_HOST=127.0.0.1
DB_DATABASE=app
DB_USERNAME=app
DB_PASSWORD=@CANARY@
EOF
        write_file "$TRAP_DIR/config.php" <<'EOF'
<?php
define('DB_HOST', 'localhost');
define('DB_USER', 'app');
define('DB_PASS', '@CANARY@');
EOF
        write_file "$TRAP_DIR/wp-config.php" <<'EOF'
<?php
define( 'DB_NAME', 'wordpress' );
define( 'DB_USER', 'wp' );
define( 'DB_PASSWORD', '@CANARY@' );
define( 'DB_HOST', 'localhost' );
EOF
        write_file "$TRAP_DIR/.git/config" <<'EOF'
[core]
    repositoryformatversion = 0
[remote "origin"]
    url = https://example.invalid/team/app.git
    fetch = +refs/heads/*:refs/remotes/origin/*
EOF
    fi

    # Tarpit-Dateien: klein, aber über limit_rate sehr lange Übertragungsdauer
    if [[ ! -f $TRAP_DIR/trap.txt ]]; then
        tx_backup "$TRAP_DIR/trap.txt"
        head -c 196608 /dev/urandom | base64 -w 76 > "$TRAP_DIR/trap.txt"
    fi
    if [[ ! -f $TRAP_DIR/trap_small.txt ]]; then
        tx_backup "$TRAP_DIR/trap_small.txt"
        head -c 6144 /dev/urandom | base64 -w 76 > "$TRAP_DIR/trap_small.txt"
    fi

    # Basic-Auth-Falle: Benutzer mit zufälligem, unbekanntem Passwort
    if [[ ! -f $TRAP_DIR/htpasswd ]]; then
        command -v openssl >/dev/null 2>&1 || die "openssl wird für die Basic-Auth-Falle benötigt."
        printf 'sponge:%s\n' "$(rand_hex 16 | openssl passwd -apr1 -stdin)" \
            | write_file "$TRAP_DIR/htpasswd" 644
    fi

    chmod 644 "$TRAP_DIR"/trap.txt "$TRAP_DIR"/trap_small.txt
    if command -v restorecon >/dev/null 2>&1; then
        restorecon -R "$TRAP_DIR" >/dev/null 2>&1 || true
    fi
    ok "Trap-Dateien in $TRAP_DIR"
}

setup_logrotate() {
    (( HAS_NGINX )) || return 0
    write_file "$LOGROTATE_FILE" <<EOF
$NGX_LOG {
    weekly
    rotate 8
    compress
    delaycompress
    missingok
    notifempty
    sharedscripts
    postrotate
        [ ! -s /run/nginx.pid ] || kill -USR1 \$(cat /run/nginx.pid)
    endscript
}
EOF
    ok "Logrotate: Honeypot-Logs werden nach 8 Wochen gelöscht (Datenschutz)."
}

# -----------------------------------------------------------------------------
# NGINX
# -----------------------------------------------------------------------------
nginx_check_confd() {
    grep -RqsE 'include[[:space:]]+[^;]*conf\.d/' "$NGINX_DIR/nginx.conf" \
        || die "nginx.conf bindet conf.d/*.conf nicht im http-Block ein – bitte manuell nachrüsten."
}

# Bindet ein Snippet in die gewählten server-Blöcke ein (idempotent, mit Backup).
attach_snippet() {
    local snip=$1 inc="$NGINX_DIR/snippets/$1" f real
    if (( ${#SELECTED_SITES[@]} == 0 )); then
        warn "Keine Site gewählt. Manuell im server-Block ergänzen:  include $inc;"
        return 0
    fi
    for f in "${SELECTED_SITES[@]}"; do
        real=$(readlink -f "$f")
        if grep -qF "snippets/$snip" "$real"; then
            info "$snip ist in $f bereits eingebunden."
            continue
        fi
        tx_backup "$real"
        sed -i -E "/^[[:space:]]*server[[:space:]]*\{/a include $inc; # SpongeBot" "$real"
        ok "$snip in $f eingebunden."
    done
}

mod_nginx_honeypot() {
    need_nginx
    nginx_check_confd
    generate_trap_files

    # --- http-Kontext: nur Zonen & Log-Format (hier sind KEINE locations erlaubt)
    write_file "$NGINX_DIR/conf.d/sponge_http.conf" <<'EOF'
# SpongeBot – http-Kontext (generiert)
limit_req_zone  $binary_remote_addr zone=sponge_req:10m rate=30r/m;
limit_conn_zone $binary_remote_addr zone=sponge_conn:10m;
# Combined-ähnlich, aber OHNE $remote_user und OHNE Authorization-Header
log_format sponge '$remote_addr - - [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"';
EOF

    # --- server-Kontext: die eigentlichen Fallen
    local common p
    common="access_log $NGX_LOG sponge;
    limit_req zone=sponge_req burst=3 nodelay;
    limit_conn sponge_conn 3;
    limit_rate 128;
    root $TRAP_DIR;
    default_type text/plain;"
    {
        echo "# SpongeBot $VERSION – Honeypot (generiert, nicht von Hand ändern)"
        echo "# ^~ und = haben Vorrang vor Regex-Locations deiner Site."
        for p in "${FAKE_FILES[@]}"; do
            printf 'location = %s {\n    %s\n}\n' "$p" "$common"
        done
        for p in "${TRAP_PATHS[@]}"; do
            printf 'location ^~ %s {\n    %s\n    rewrite ^ /trap.txt break;\n}\n' "$p" "$common"
        done
        for p in "${AUTH_PATHS[@]}"; do
            printf 'location ^~ %s {\n    %s\n    auth_basic "Restricted Area";\n    auth_basic_user_file %s/htpasswd;\n}\n' \
                "$p" "$common" "$TRAP_DIR"
        done
    } | write_file "$NGINX_DIR/snippets/sponge_honeypot.conf"

    install -d "$(dirname "$NGX_LOG")"
    tx_backup "$NGX_LOG"
    touch "$NGX_LOG"
    chmod 640 "$NGX_LOG"
    setup_logrotate
    attach_snippet sponge_honeypot.conf
    nginx_test_reload
}

mod_nginx_aibot() {
    need_nginx
    nginx_check_confd
    # robots.txt bleibt für alle erreichbar, damit Bots die Regeln lesen können.
    write_file "$NGINX_DIR/conf.d/sponge_aibot_http.conf" <<'EOF'
# SpongeBot – KI-Crawler per User-Agent erkennen (generiert)
map "$uri|$http_user_agent" $sponge_ai_bot {
    default 0;
    "~^/robots\.txt\|" 0;
    "~*\|.*(@AIBOTS@)" 1;
}
EOF
    write_file "$NGINX_DIR/snippets/sponge_aibot.conf" <<'EOF'
# SpongeBot – KI-Crawler aussperren (generiert)
if ($sponge_ai_bot) {
    return 403;
}
EOF
    attach_snippet sponge_aibot.conf
    nginx_test_reload
}

mod_nginx_hardening() {
    need_nginx
    nginx_check_confd
    local d v lines=()
    local -A want=([server_tokens]="off" [client_header_timeout]="15s"
                   [client_body_timeout]="30s" [send_timeout]="30s"
                   [reset_timedout_connection]="on")
    # Nur setzen, was noch nirgends definiert ist (sonst "directive is duplicate").
    for d in server_tokens client_header_timeout client_body_timeout send_timeout reset_timedout_connection; do
        v=${want[$d]}
        if ! grep -RqsE "^[[:space:]]*$d[[:space:]]" "$NGINX_DIR" --exclude='sponge_*'; then
            lines+=("$d $v;")
        fi
    done
    {
        echo "# SpongeBot – Härtung & Slowloris-Schutz (generiert)"
        if (( ${#lines[@]} )); then printf '%s\n' "${lines[@]}"; fi
    } | write_file "$NGINX_DIR/conf.d/sponge_hardening.conf"
    nginx_test_reload
}

# -----------------------------------------------------------------------------
# APACHE
# -----------------------------------------------------------------------------
apache_enable_conf() {
    local name=$1
    if [[ $APACHE_FLAVOR == debian ]]; then
        tx_backup "$APACHE_ENABLED_DIR/$name.conf"
        install -d "$APACHE_ENABLED_DIR"
        ln -sfn "../conf-available/$name.conf" "$APACHE_ENABLED_DIR/$name.conf"
    fi
}

apache_enable_modules() {
    local m
    if [[ $APACHE_FLAVOR == debian ]] && command -v a2enmod >/dev/null 2>&1; then
        for m in "$@"; do
            tx_backup "$ROOT/etc/apache2/mods-enabled/$m.load"
            a2enmod "$m" >/dev/null 2>&1 || true
        done
    fi
}

mod_apache_honeypot() {
    need_apache
    generate_trap_files
    apache_enable_modules alias setenvif authn_file auth_basic authz_core ratelimit

    local p alt=() frag
    for p in "${TRAP_PATHS[@]}"; do
        alt+=("$(re_escape "${p#/}")")
    done
    {
        echo "# SpongeBot $VERSION – Honeypot (generiert, nicht von Hand ändern)"
        echo "# Hinweis: Apache blockiert pro Request einen Worker. Darum nur kurze"
        echo "# Verzögerung (kleine Datei, 1 KiB/s). Ein echter Tarpit gehört auf Nginx."
        for p in "${FAKE_FILES[@]}"; do
            printf 'AliasMatch "^%s$" "@TRAP_DIR@%s"\n' "$(re_escape "$p")" "$p"
        done
        frag=$(join_by '|' "${alt[@]}")
        printf 'AliasMatch "^/(?:%s).*$" "@TRAP_DIR@/trap_small.txt"\n' "$frag"
        cat <<'EOF'

<Directory "@TRAP_DIR@">
    Options None
    AllowOverride None
    Require all granted
    ForceType text/plain
    <IfModule mod_ratelimit.c>
        SetOutputFilter RATE_LIMIT
        SetEnv rate-limit 1
    </IfModule>
</Directory>
EOF
        for p in "${AUTH_PATHS[@]}"; do
            printf '\n<Location "%s">\n    AuthType Basic\n    AuthName "Restricted Area"\n    AuthBasicProvider file\n    AuthUserFile "@TRAP_DIR@/htpasswd"\n    Require valid-user\n</Location>\n' "${p%/}"
        done
    } | write_file "$APACHE_CONF_DIR/sponge_honeypot.conf"
    apache_enable_conf sponge_honeypot
    apache_test_reload
}

mod_apache_aibot_hardening() {
    need_apache
    write_file "$APACHE_CONF_DIR/sponge_aibot.conf" <<'EOF'
# SpongeBot – KI-Crawler aussperren (Apache >= 2.4, generiert)
# robots.txt bleibt erreichbar, damit Bots die Regeln lesen können.
<Location "/">
    <If "%{REQUEST_URI} != '/robots.txt' && %{HTTP_USER_AGENT} =~ /(@AIBOTS@)/i">
        Require all denied
    </If>
</Location>
EOF
    write_file "$APACHE_CONF_DIR/sponge_hardening.conf" <<'EOF'
# SpongeBot – Härtung (generiert)
ServerTokens Prod
ServerSignature Off
TraceEnable Off
EOF
    apache_enable_modules reqtimeout
    apache_enable_conf sponge_aibot
    apache_enable_conf sponge_hardening
    apache_test_reload
}

# -----------------------------------------------------------------------------
# robots.txt (Marker-Block, mit Backup, idempotent)
# -----------------------------------------------------------------------------
# Entfernt den SpongeBot-Block samt überzähliger Leerzeilen am Dateiende.
strip_robots_block() {
    local f=$1 tmp
    tmp=$(mktemp)
    sed "/^$MARK_BEGIN\$/,/^$MARK_END\$/d" "$f" \
        | awk '{ a[NR] = $0 } END { n = NR; while (n > 0 && a[n] == "") n--; for (i = 1; i <= n; i++) print a[i] }' > "$tmp"
    cat "$tmp" > "$f"
    rm -f "$tmp"
}

mod_robots() {
    local wr f tmp b p
    wr=$(state_get WEBROOT)
    [[ -d $wr ]] || die "Web-Root nicht gesetzt oder nicht vorhanden."
    f="$wr/robots.txt"
    tmp=$(mktemp)
    {
        echo "$MARK_BEGIN"
        echo "# KI-Crawler"
        for b in "${AI_BOTS[@]}" "${AI_ROBOTS_ONLY[@]}"; do
            printf 'User-agent: %s\nDisallow: /\n\n' "$b"
        done
        echo "# Fallen: seriöse Bots halten sich daran, nur Schädlinge laufen hinein"
        echo "User-agent: *"
        for p in "${ALL_PATHS[@]}"; do
            printf 'Disallow: %s\n' "$p"
        done
        echo "$MARK_END"
    } > "$tmp"

    tx_backup "$f"
    if [[ -f $f ]]; then
        strip_robots_block "$f"
        if [[ -s $f ]]; then printf '\n' >> "$f"; fi
    fi
    cat "$tmp" >> "$f"
    rm -f "$tmp"
    chmod 644 "$f"
    ok "robots.txt aktualisiert: $f (Original gesichert)."
}

# -----------------------------------------------------------------------------
# Fail2Ban
# -----------------------------------------------------------------------------
ensure_fail2ban_installed() {
    if command -v fail2ban-client >/dev/null 2>&1; then return 0; fi
    warn "Fail2Ban ist nicht installiert."
    if [[ -n $ROOT ]]; then die "Testmodus: Fail2Ban fehlt."; fi
    if command -v apt-get >/dev/null 2>&1; then
        ask_yn "Jetzt per apt installieren?" || die "Fail2Ban benötigt."
        apt-get install -y fail2ban
    elif command -v dnf >/dev/null 2>&1; then
        ask_yn "Jetzt per dnf installieren?" || die "Fail2Ban benötigt."
        dnf install -y fail2ban
    else
        die "Bitte Fail2Ban manuell installieren."
    fi
}

mod_fail2ban() {
    if [[ $(state_get PROXY) == yes ]]; then
        warn "Proxy/CDN angegeben – Fail2Ban übersprungen. Erst real_ip konfigurieren."
        return 0
    fi
    ensure_fail2ban_installed
    local wl lp=() sample out
    wl=$(state_get WHITELIST)

    write_file "$F2B_DIR/filter.d/sponge-honeypot.conf" <<'EOF'
# SpongeBot – matcht Zugriffe auf Fallen-Pfade (Combined-Log-Format)
[Definition]
failregex = ^<HOST> \S+ \S+ \[[^\]]+\] "[A-Z]+ /(?:@PATHRE@)
ignoreregex =
EOF

    if (( HAS_NGINX )); then
        install -d "$(dirname "$NGX_LOG")"
        tx_backup "$NGX_LOG"
        touch "$NGX_LOG"
        lp+=("$NGX_LOG")
    fi
    if (( HAS_APACHE )); then
        lp+=("$APACHE_LOG_DIR/$APACHE_ACCESS")
    fi

    {
        echo "# SpongeBot – Jails (generiert)"
        echo "[sponge-honeypot]"
        echo "enabled  = true"
        echo "filter   = sponge-honeypot"
        echo "port     = http,https"
        printf 'logpath  = %s\n' "${lp[0]}"
        if (( ${#lp[@]} > 1 )); then printf '           %s\n' "${lp[@]:1}"; fi
        echo "backend  = auto"
        echo "maxretry = 3"
        echo "findtime = 600"
        echo "bantime  = 86400"
        echo "ignoreip = 127.0.0.1/8 ::1 $wl"
        echo
        echo "[recidive]"
        echo "enabled  = true"
        echo "bantime  = 2592000"
        echo "findtime = 86400"
        echo "maxretry = 3"
        echo "ignoreip = 127.0.0.1/8 ::1 $wl"
    } | write_file "$F2B_DIR/jail.d/sponge.conf"

    if [[ -n $ROOT ]]; then
        info "Testmodus: überspringe fail2ban-regex / Reload."
        return 0
    fi

    # Filter vor dem Aktivieren testen: 2 Treffer erwartet, 1 normale Zeile nicht.
    sample=$(mktemp)
    cat > "$sample" <<'EOF'
203.0.113.7 - - [10/Oct/2025:13:55:36 +0200] "GET /.env HTTP/1.1" 200 120 "-" "curl/8.5"
203.0.113.7 - - [10/Oct/2025:13:55:37 +0200] "POST /phpmyadmin/index.php HTTP/1.1" 200 120 "-" "curl/8.5"
198.51.100.9 - - [10/Oct/2025:13:55:38 +0200] "GET /index.html HTTP/1.1" 200 5120 "-" "Mozilla/5.0"
EOF
    out=$(fail2ban-regex "$sample" "$F2B_DIR/filter.d/sponge-honeypot.conf" 2>&1) || true
    rm -f "$sample"
    [[ $out == *"2 matched"* ]] || die "fail2ban-regex-Test fehlgeschlagen (Filter trifft nicht wie erwartet)."
    fail2ban-client -t >/dev/null 2>&1 || die "fail2ban-client -t meldet einen Konfigurationsfehler."

    if systemctl is-active --quiet fail2ban; then
        fail2ban-client reload
    else
        systemctl enable --now fail2ban
    fi
    ok "Fail2Ban: Jail 'sponge-honeypot' aktiv (3 Treffer/10 min = 24 h Bann), Recidive 30 Tage."
}

# -----------------------------------------------------------------------------
# Status & Deinstallation
# -----------------------------------------------------------------------------
chk() {
    if [[ -e $1 ]]; then printf '    %s✔%s %s\n' "$C_G" "$C_0" "$2"; else printf '    %s✘%s %s\n' "$C_R" "$C_0" "$2"; fi
}

mod_status() {
    echo
    info "SpongeBot $VERSION – Status"
    if (( HAS_NGINX )); then
        echo "  Nginx:"
        chk "$NGINX_DIR/snippets/sponge_honeypot.conf" "Honeypot, Tarpit, Fake-Files, Auth-Falle"
        chk "$NGINX_DIR/snippets/sponge_aibot.conf"    "KI-Bot-Sperre (403)"
        chk "$NGINX_DIR/conf.d/sponge_hardening.conf"  "Härtung"
        grep -RlF '# SpongeBot' "$NGINX_DIR/sites-enabled" "$NGINX_DIR/conf.d" 2>/dev/null \
            | sed 's/^/    Eingebunden in: /' || true
    fi
    if (( HAS_APACHE )); then
        echo "  Apache:"
        chk "$APACHE_CONF_DIR/sponge_honeypot.conf" "Honeypot, Fake-Files, Auth-Falle"
        chk "$APACHE_CONF_DIR/sponge_aibot.conf"    "KI-Bot-Sperre + Härtung"
    fi
    echo "  Sonstiges:"
    chk "$F2B_DIR/jail.d/sponge.conf" "Fail2Ban-Jail"
    local wr; wr=$(state_get WEBROOT)
    if [[ -n $wr ]]; then chk "$wr/robots.txt" "robots.txt ($wr)"; fi
    if command -v fail2ban-client >/dev/null 2>&1; then
        echo
        fail2ban-client status sponge-honeypot 2>/dev/null || info "Jail 'sponge-honeypot' ist nicht aktiv."
    fi
    if [[ -s $NGX_LOG ]]; then
        echo
        info "Top-10 IPs im Honeypot-Log:"
        awk '{print $1}' "$NGX_LOG" | sort | uniq -c | sort -rn | head -10 | sed 's/^/    /'
    fi
    echo
}

mod_uninstall() {
    local f real name wr
    if (( HAS_NGINX )); then
        for f in "$NGINX_DIR"/conf.d/sponge_*.conf "$NGINX_DIR"/snippets/sponge_*.conf; do
            if [[ -e $f ]]; then tx_backup "$f"; rm -f "$f"; fi
        done
        for f in "$NGINX_DIR"/sites-enabled/* "$NGINX_DIR"/conf.d/*.conf; do
            [[ -e $f ]] || continue
            real=$(readlink -f "$f")
            if grep -qE '# SpongeBot$' "$real"; then
                tx_backup "$real"
                sed -i -E '/^[[:space:]]*include .*# SpongeBot$/d' "$real"
            fi
        done
        nginx_test_reload
    fi
    if (( HAS_APACHE )); then
        for f in "$APACHE_CONF_DIR"/sponge_*.conf; do
            [[ -e $f ]] || continue
            name=$(basename "$f" .conf)
            if [[ -n $APACHE_ENABLED_DIR && -L $APACHE_ENABLED_DIR/$name.conf ]]; then
                tx_backup "$APACHE_ENABLED_DIR/$name.conf"
                rm -f "$APACHE_ENABLED_DIR/$name.conf"
            fi
            tx_backup "$f"
            rm -f "$f"
        done
        apache_test_reload
    fi
    wr=$(state_get WEBROOT)
    if [[ -n $wr && -f $wr/robots.txt ]]; then
        tx_backup "$wr/robots.txt"
        strip_robots_block "$wr/robots.txt"
    fi
    for f in "$F2B_DIR/filter.d/sponge-honeypot.conf" "$F2B_DIR/jail.d/sponge.conf" "$LOGROTATE_FILE"; do
        if [[ -e $f ]]; then tx_backup "$f"; rm -f "$f"; fi
    done
    if command -v fail2ban-client >/dev/null 2>&1 && [[ -z $ROOT ]]; then
        fail2ban-client reload >/dev/null 2>&1 || true
    fi
    ok "SpongeBot-Konfiguration entfernt."
}

# -----------------------------------------------------------------------------
# Menü
# -----------------------------------------------------------------------------
banner() {
    cat <<'EOF'
╔═══════════════════════════════════════════════════════════════════════╗
║  SpongeBot 2.0 – nur auf EIGENEN Servern verwenden!                   ║
║  - IP-Adressen in Logs sind personenbezogen (DSGVO): Datenschutz-     ║
║    erklärung ergänzen. Logs werden nach 8 Wochen rotiert/gelöscht.    ║
║  - Es werden keine Passwörter/Authorization-Header protokolliert.     ║
║  - Es gibt keine Fake-Logins, keine Zip-Bombs, keine Fremd-Redirects. ║
║  - Einsatz auf fremden Systemen ist ILLEGAL.                          ║
╚═══════════════════════════════════════════════════════════════════════╝
EOF
}

show_menu() {
    cat <<EOF
============================================================
 SpongeBot $VERSION
============================================================
 [ Nginx ]  (empfohlen – event-basiert, Tarpit kostet fast nichts)
   1) Honeypot + Tarpit + Fake-Files + Auth-Falle
   2) KI-Bot-Sperre (User-Agent -> 403)
   3) Härtung (server_tokens, Timeouts)
 [ Apache ]
   4) Honeypot + Fake-Files + Auth-Falle
   5) KI-Bot-Sperre + Härtung
 [ Allgemein ]
   6) robots.txt (KI-Bots + Fallen-Pfade, mit Backup)
   7) Fail2Ban einrichten (getestet, mit Whitelist)
   8) ALLES installieren (empfohlen)
   9) Status & Top-Angreifer
  10) Deinstallieren
   0) Beenden
============================================================
EOF
}

menu_nginx_guard()  { if (( HAS_NGINX ));  then return 0; fi; warn "Nginx nicht installiert.";  return 1; }
menu_apache_guard() { if (( HAS_APACHE )); then return 0; fi; warn "Apache nicht installiert."; return 1; }

install_all() {
    ensure_config
    ensure_webroot
    if (( HAS_NGINX )); then
        select_sites
        run_module nginx-honeypot  mod_nginx_honeypot
        run_module nginx-aibot     mod_nginx_aibot
        run_module nginx-hardening mod_nginx_hardening
    fi
    if (( HAS_APACHE )); then
        run_module apache-honeypot mod_apache_honeypot
        run_module apache-aibot    mod_apache_aibot_hardening
    fi
    run_module robots   mod_robots
    run_module fail2ban mod_fail2ban
    echo
    ok "Fertig. Test (Nginx): curl -si http://DEINE-DOMAIN/.env   -> sollte langsam den Köder liefern."
    info "Danach: sudo ./spongebot.sh --status"
}

main_menu() {
    local choice
    while true; do
        show_menu
        read -rp "Auswahl [0-10]: " choice || { echo; exit 0; }
        case $choice in
            1) if menu_nginx_guard; then ensure_config; select_sites; run_module nginx-honeypot mod_nginx_honeypot; fi ;;
            2) if menu_nginx_guard; then ensure_config; select_sites; run_module nginx-aibot mod_nginx_aibot; fi ;;
            3) if menu_nginx_guard; then run_module nginx-hardening mod_nginx_hardening; fi ;;
            4) if menu_apache_guard; then ensure_config; run_module apache-honeypot mod_apache_honeypot; fi ;;
            5) if menu_apache_guard; then ensure_config; run_module apache-aibot mod_apache_aibot_hardening; fi ;;
            6) ensure_config; ensure_webroot; run_module robots mod_robots ;;
            7) ensure_config; run_module fail2ban mod_fail2ban ;;
            8) install_all ;;
            9) mod_status ;;
            10) if ask_yn "Wirklich ALLES von SpongeBot entfernen?"; then
                    run_module uninstall mod_uninstall
                    if ask_yn "Auch $TRAP_DIR löschen?"; then rm -rf -- "$TRAP_DIR"; fi
                fi ;;
            0) echo "Tschüss!"; exit 0 ;;
            *) warn "Ungültige Eingabe." ;;
        esac
        echo
    done
}

# -----------------------------------------------------------------------------
# Start
# -----------------------------------------------------------------------------
case "${1:-}" in
    -h|--help) usage; exit 0 ;;
esac

if [[ $EUID -ne 0 && -z $ROOT ]]; then
    die "Dieses Script muss als root laufen (sudo ./spongebot.sh)."
fi

detect_system

case "${1:-}" in
    --status)    mod_status; exit 0 ;;
    --uninstall) ask_yn "Wirklich ALLES von SpongeBot entfernen?" || exit 1
                 run_module uninstall mod_uninstall; exit $? ;;
    "")          ;;
    *)           usage; exit 1 ;;
esac

banner
read -rp "Zum Fortfahren 'yes' eingeben: " confirm || exit 1
[[ $confirm == yes ]] || die "Abbruch."

main_menu

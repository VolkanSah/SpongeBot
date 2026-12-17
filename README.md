# 🧽 SpongeBot.sh (experimentell)

Server-side honeypot, tarpit and bot defense for Nginx and Apache.

Use only on your own servers or with explicit permission. Running it on systems you do not own is illegal.

## What it does

- Honeypot: trap paths (.env, .git/, phpmyadmin, wp-login.php and more) serve bait files and get logged
- Tarpit: small bait file with limit_rate keeps scanners busy (Nginx only)
- Auth trap: real 401 with a random unknown password, no credentials are logged
- AI bot block: 403 by user-agent (GPTBot, ClaudeBot, CCBot, ...) plus a robots.txt block
- Hardening: server_tokens off, timeouts, Slowloris protection
- Fail2Ban: jail on the honeypot log, whitelist, filter tested with fail2ban-regex before activation
- Every change is a transaction: backup, config test, reload, automatic rollback on failure

## Usage

```bash
sudo ./spongebot.sh            # interactive menu
sudo ./spongebot.sh --status   # status and top attackers
sudo ./spongebot.sh --uninstall
./spongebot.sh --help
```

Test without root:

```bash
SPONGE_ROOT=/tmp/sb-sandbox ./spongebot.sh
```

## Requirements

- Nginx and/or Apache (Debian or RHEL layout)
- root (or SPONGE_ROOT for a test run)
- Fail2Ban, optional, installable from the menu

## Notes

- Set your whitelist IP first, or you can lock yourself out
- Behind Cloudflare or another proxy? Set up real_ip_header before Fail2Ban
- Real WordPress on the server? The installer asks before turning wp-login.php and friends into traps
- Honeypot paths must not be in your sitemap
- Logs contain IP addresses, personal data under GDPR, deleted after 8 weeks
- Edit AI_BOTS in the script if you want search or assistant bots to reach you

## Uninstall

`sudo ./spongebot.sh --uninstall` removes configs, snippets, the robots.txt block, the Fail2Ban jail and logrotate.

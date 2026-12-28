# Security Policy

SpongeBot is experimental software that runs as root and modifies Nginx, Apache, Fail2Ban and logrotate configurations.

## Supported Versions

Only the latest commit on the default branch receives security fixes.

## Reporting a Vulnerability

Do not open a public issue for security vulnerabilities.

Use GitHub's private vulnerability reporting (Security tab, "Report a vulnerability").

Include:
- Affected script or config snippet
- Web server (Nginx or Apache) and OS layout (Debian or RHEL)
- Steps to reproduce or a proof of concept
- Whether the issue affects a live system or only `SPONGE_ROOT` sandbox mode

## In Scope

- Privilege escalation, command injection or unsafe path handling in `spongebot.sh`
- Broken backup, config validation or rollback logic that leaves services exposed or broken
- Unintended credential or personal data logging (for example in the 401 auth trap or honeypot logs)
- Fail2Ban filter bugs that allow log injection or bypasses

## Out of Scope

- Self-lockout caused by missing whitelist IPs or missing `real_ip_header` behind a proxy
- Blocking real routes (such as `wp-login.php`) after confirming the installer prompt
- Reports about the tarpit, honeypot or bot blocking behavior itself
- Running SpongeBot on servers without explicit authorization

## Legal

Use SpongeBot only on systems you own or have explicit permission to manage.

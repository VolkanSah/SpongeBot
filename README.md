# SpongeBot
SpongeBot: Your server's sponge against AI bots, scrapers and script-kiddies. A collection of clever hardening tactics and tricks for Apache &amp; Nginx. Waste their CPU, fake your systems, and let unwanted traffic drown in its own requests.

------------------------------------------------------------------------
Deutsch orginal
### Wie du das im Apache- und Nginx-Gespann perfektionierst

Da du jetzt Nginx und Apache zusammenbaust, kannst du dieses Verwirrspiel sogar noch auf die Spitze treiben und die Angreifer im Kreis schicken.

Du kannst deinem Apache (oder Nginx an der Front) beibringen, bei TYPO3-Anfragen nicht nur stumpf einen Fehler zu werfen, sondern den Bot so richtig zu beschäftigen.

**1. Gefälschte Header mitschicken:**
Lass den Nginx an der Front im HTTP-Header behaupten, die Seite liefe auf einem PHP-TYPO3-Stack (selbst wenn Nginx im Server-Tag steht):

```nginx
# In der Nginx-Konfiguration
add_header X-Powered-By "TYPO3 CMS";
add_header X-Redirected-By "TYPO3 CMS Core";

```

**2. Die Bots in eine Endlosschleife schicken (Der Apache-Troll):**
Wenn ein Bot versucht, die TYPO3-Backend-Pfade aufzurufen, fängst du das im Apache (oder Nginx) ab. Anstatt ihm einfach ein `404` zu geben (womit der Bot weiß, dass hier nichts ist), leitet deine `.htaccess` oder Config den Bot auf eine riesige, komprimierte Datei um, die seine CPU grillt, oder schickt ihn in eine endlose Weiterleitung.

Beispiel für deine Apache-Ebene (für alle typischen TYPO3-Ordner):

apache
<IfModule mod_rewrite.c>
    RewriteEngine On
    # Wenn einer nach TYPO3-Logins sucht, schick ihn zu einer 10GB-Müll-Datei oder tarne es
    RewriteRule ^typo3/(.*)$ https://httpbin.org/delay/10 [R=301,L]
</IfModule>


*(Hier wird der Bot bei jeder Anfrage künstlich 10 Sekunden lang in der Warteschleife gehalten, was seine Scraper-Ressourcen komplett blockiert).*


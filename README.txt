vaynix.gg — hardened PHP bio link dashboard

INSTALL (XAMPP)
1. Extract into C:\xampp\htdocs\vaynix.gg\
2. Start Apache (+ MySQL if using MySQL)
3. Edit config.local.php (secrets) and config.php:
   - mysql pass goes to config.local.php (or leave empty to use SQLite fallback)
   - app.base_url = http://localhost/vaynix.gg
   - discord client_secret goes to config.local.php (your NEW secret)
4. Open http://localhost/vaynix.gg/setup.php
5. Register at http://localhost/vaynix.gg/register.php

DISCORD OAUTH
- Redirect URI: http://localhost/vaynix.gg/oauth.php?provider=discord
- Scopes: identify email
- Reset secret if the old one was shared

IMPORTANT
https://vaynix.gg marketing site is NOT this PHP app.
OAuth only works where these .php files are actually hosted.

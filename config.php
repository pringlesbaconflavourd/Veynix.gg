<?php
declare(strict_types=1);

/**
 * vaynix.gg - Configuration
 * Prefer MySQL/MariaDB. SQLite is a solid fallback.
 * Never commit real production credentials.
 */

$config = [
  'mysql' => [
    'enabled'  => true,
    'host'     => '127.0.0.1',
    'port'     => 3306,
    'dbname'   => 'vaynix',
    'user'     => 'vaynixdata',
    'pass'     => '/X/uPc[kkW]E1.h!',   // set in config.local.php
    'charset'  => 'utf8mb4',
  ],

  'sqlite' => [
    'path' => __DIR__ . '/data/vaynix.db',
  ],

  'security' => [
    'password_min_length' => 8,
    'password_algo'       => defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_DEFAULT,
    'max_login_attempts'  => 8,
    'lockout_minutes'     => 15,
    'session_name'        => 'VAYNIXSESSID',
    'csrf_token_name'     => '_csrf',
    'rate_limit_window'   => 60,
    'rate_limit_max'      => 30,
  ],

  'app' => [
    'brand'    => 'vaynix.gg',
    'debug'    => false,
    'timezone' => 'UTC',
    // XAMPP example: 'http://localhost/vaynix.gg'
    // Production PHP host example: 'https://app.vaynix.gg'
    // MUST match where these PHP files actually run (not the Next.js marketing site)
    'base_url' => 'https://vortexhub.eu/vaynix.gg',
  ],

  /**
   * OAuth - Discord redirect must be exactly:
   *   {base_url}/oauth.php?provider=discord
   * Google:
   *   {base_url}/oauth.php?provider=google
   */
  'oauth' => [
    'google' => [
      'enabled'       => true,
      'client_id'     => '',
      'client_secret' => '',
      'scopes'        => 'openid email profile',
    ],
    'discord' => [
      'enabled'       => true,
      'client_id'     => '1571776802567749733',
      'client_secret' => 'v95s5Pxbij7vxK78eva9--jmkAmdMO2b',   // set in config.local.php
      'scopes'        => 'identify email',
    ],
  ],
];

// Secrets live in config.local.php (not shared / not committed), e.g.:
//   <?php return ['mysql' => ['pass' => '...'], 'oauth' => ['discord' => ['client_secret' => '...']]];
$localFile = __DIR__ . '/config.local.php';
if (is_file($localFile)) {
  $local = require $localFile;
  if (is_array($local)) {
    $config = array_replace_recursive($config, $local);
  }
}

return $config;

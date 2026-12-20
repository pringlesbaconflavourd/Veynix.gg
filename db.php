<?php
declare(strict_types=1);

/**
 * vaynix.gg — Hardened storage layer
 * MySQL primary → SQLite fallback
 * Transactions, rate limiting, CSRF, secure sessions, Argon2id, lockouts
 */

$config = require __DIR__ . '/config.php';
date_default_timezone_set($config['app']['timezone']);

/* ------------------------------------------------------------------ */
/*  Low-level helpers                                                  */
/* ------------------------------------------------------------------ */

function vaynix_cfg(?string $key = null) {
  static $cfg = null;
  if ($cfg === null) $cfg = require __DIR__ . '/config.php';
  if ($key === null) return $cfg;
  $parts = explode('.', $key);
  $v = $cfg;
  foreach ($parts as $p) {
    if (!is_array($v) || !array_key_exists($p, $v)) return null;
    $v = $v[$p];
  }
  return $v;
}

function vaynix_storage_dir(): string {
  $dir = __DIR__ . '/data';
  if (!is_dir($dir)) {
    mkdir($dir, 0750, true);
  }
  // Deny web access to data/
  $ht = $dir . '/.htaccess';
  if (!file_exists($ht)) {
    file_put_contents($ht, "Require all denied\nDeny from all\n");
  }
  return $dir;
}

function vaynix_client_ip(): string {
  return $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
}

/* ------------------------------------------------------------------ */
/*  Database connection (MySQL → SQLite)                               */
/* ------------------------------------------------------------------ */

/** Last connection error (safe to show in UI when setup fails) */
function vaynix_db_last_error(?string $set = null): string {
  static $err = '';
  if ($set !== null) $err = $set;
  return $err;
}

/** @return PDO|null */
function vaynix_pdo(): ?PDO {
  static $pdo = null;
  static $tried = false;
  if ($tried) return $pdo;
  $tried = true;
  $errors = [];

  $mysql = vaynix_cfg('mysql');
  if (!empty($mysql['enabled'])) {
    if (!extension_loaded('pdo_mysql')) {
      $errors[] = 'pdo_mysql extension is not enabled in php.ini';
    } else {
      try {
        $dsn = sprintf(
          'mysql:host=%s;port=%d;dbname=%s;charset=%s',
          $mysql['host'],
          (int)$mysql['port'],
          $mysql['dbname'],
          $mysql['charset']
        );
        $pdo = new PDO($dsn, $mysql['user'], $mysql['pass'], [
          PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
          PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
          PDO::ATTR_EMULATE_PREPARES   => false,
          PDO::ATTR_PERSISTENT         => false,
          PDO::MYSQL_ATTR_INIT_COMMAND => "SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci",
        ]);
        vaynix_migrate_mysql($pdo);
        vaynix_db_last_error('');
        return $pdo;
      } catch (Throwable $e) {
        $errors[] = 'MySQL: ' . $e->getMessage();
        error_log('vaynix MySQL connect failed: ' . $e->getMessage());
        $pdo = null;
      }
    }
  }

  // SQLite fallback — always try when MySQL is down
  if (extension_loaded('pdo_sqlite')) {
    try {
      $dir = vaynix_storage_dir();
      if (!is_writable($dir)) {
        throw new RuntimeException('data/ folder is not writable (path: ' . $dir . ')');
      }
      $path = vaynix_cfg('sqlite.path') ?: ($dir . DIRECTORY_SEPARATOR . 'vaynix.db');
      // Ensure parent exists
      $parent = dirname($path);
      if (!is_dir($parent)) {
        mkdir($parent, 0750, true);
      }
      $isNew = !file_exists($path);
      $pdo = new PDO('sqlite:' . $path, null, null, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false,
      ]);
      $pdo->exec('PRAGMA foreign_keys = ON');
      $pdo->exec('PRAGMA journal_mode = WAL');
      $pdo->exec('PRAGMA synchronous = NORMAL');
      $pdo->exec('PRAGMA busy_timeout = 5000');
      $pdo->exec('PRAGMA temp_store = MEMORY');
      if ($isNew) {
        vaynix_migrate_sqlite($pdo);
      } else {
        vaynix_ensure_sqlite_schema($pdo);
      }
      vaynix_db_last_error('');
      return $pdo;
    } catch (Throwable $e) {
      $errors[] = 'SQLite: ' . $e->getMessage();
      error_log('vaynix SQLite connect failed: ' . $e->getMessage());
      $pdo = null;
    }
  } else {
    $errors[] = 'pdo_sqlite extension is not enabled in php.ini';
  }

  vaynix_db_last_error(implode(' | ', $errors));
  return null;
}

/** Friendly message when DB is down */
function vaynix_db_unavailable_message(): string {
  $detail = vaynix_db_last_error();
  $base = 'Database unavailable. ';
  if ($detail !== '') {
    // Keep it short but actionable
    return $base . $detail;
  }
  return $base . 'Enable pdo_mysql or pdo_sqlite in php.ini, create the MySQL database, or make data/ writable.';
}

function vaynix_is_mysql(PDO $pdo): bool {
  return $pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql';
}

/* ------------------------------------------------------------------ */
/*  Schema / migrations                                                */
/* ------------------------------------------------------------------ */

function vaynix_migrate_mysql(PDO $pdo): void {
  $pdo->exec("CREATE TABLE IF NOT EXISTS users (
    id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    username        VARCHAR(32)  NOT NULL,
    email           VARCHAR(191) NOT NULL,
    password_hash   VARCHAR(255) NOT NULL,
    uid             INT UNSIGNED NOT NULL,
    profile_views   INT UNSIGNED NOT NULL DEFAULT 0,
    failed_attempts TINYINT UNSIGNED NOT NULL DEFAULT 0,
    locked_until    DATETIME NULL DEFAULT NULL,
    last_login_at   DATETIME NULL DEFAULT NULL,
    last_login_ip   VARCHAR(45) NULL DEFAULT NULL,
    created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uq_username (username),
    UNIQUE KEY uq_email (email),
    UNIQUE KEY uq_uid (uid),
    KEY idx_locked (locked_until)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

  $pdo->exec("CREATE TABLE IF NOT EXISTS site_stats (
    `key`   VARCHAR(64) NOT NULL PRIMARY KEY,
    `value` BIGINT UNSIGNED NOT NULL DEFAULT 0
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

  $pdo->exec("CREATE TABLE IF NOT EXISTS rate_limits (
    id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    ip_hash     CHAR(64) NOT NULL,
    endpoint    VARCHAR(64) NOT NULL,
    hits        INT UNSIGNED NOT NULL DEFAULT 1,
    window_start INT UNSIGNED NOT NULL,
    UNIQUE KEY uq_ip_ep (ip_hash, endpoint),
    KEY idx_window (window_start)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

  $pdo->exec("CREATE TABLE IF NOT EXISTS audit_log (
    id         BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id    INT UNSIGNED NULL,
    action     VARCHAR(64) NOT NULL,
    ip         VARCHAR(45) NOT NULL,
    meta       JSON NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_user (user_id),
    KEY idx_action (action)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");


  $pdo->exec("CREATE TABLE IF NOT EXISTS profile_settings (
    user_id INT UNSIGNED PRIMARY KEY,
    display_name VARCHAR(64) NULL,
    description TEXT NULL,
    layout VARCHAR(32) NOT NULL DEFAULT 'simplistic',
    animation VARCHAR(32) NOT NULL DEFAULT 'unfold',
    accent_color VARCHAR(16) NOT NULL DEFAULT '#7c3aed',
    text_color VARCHAR(16) NOT NULL DEFAULT '#ffffff',
    bg_color VARCHAR(16) NOT NULL DEFAULT '#000000',
    icon_color VARCHAR(16) NOT NULL DEFAULT '#ffffff',
    location VARCHAR(64) NULL,
    cursor_effect VARCHAR(32) NOT NULL DEFAULT 'none',
    cursor_color VARCHAR(16) NOT NULL DEFAULT '#832cbf',
    opacity INT NOT NULL DEFAULT 80,
    blur_px INT NOT NULL DEFAULT 0,
    monochrome_icons TINYINT NOT NULL DEFAULT 0,
    animated_title TINYINT NOT NULL DEFAULT 1,
    volume_control TINYINT NOT NULL DEFAULT 1,
    hide_views TINYINT NOT NULL DEFAULT 0,
    typewriter_enabled TINYINT NOT NULL DEFAULT 0,
    typewriter_texts TEXT NULL,
    typewriter_speed INT NOT NULL DEFAULT 50,
    enter_text VARCHAR(128) NULL,
    enter_subtitle VARCHAR(255) NULL,
    meta_title VARCHAR(128) NULL,
    meta_description VARCHAR(255) NULL,
    avatar_path VARCHAR(255) NULL,
    bg_path VARCHAR(255) NULL,
    data_json JSON NULL,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    CONSTRAINT fk_profile_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

  $pdo->exec("CREATE TABLE IF NOT EXISTS user_links (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id INT UNSIGNED NOT NULL,
    platform VARCHAR(32) NOT NULL,
    url VARCHAR(512) NOT NULL,
    label VARCHAR(64) NULL,
    sort_order INT NOT NULL DEFAULT 0,
    visible TINYINT NOT NULL DEFAULT 1,
    clicks INT UNSIGNED NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_user (user_id),
    CONSTRAINT fk_links_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

  $pdo->exec("CREATE TABLE IF NOT EXISTS profile_views_log (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id INT UNSIGNED NOT NULL,
    viewer_ip_hash CHAR(64) NOT NULL,
    country VARCHAR(64) NULL,
    device VARCHAR(16) NULL DEFAULT 'desktop',
    referrer VARCHAR(255) NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_user_time (user_id, created_at),
    CONSTRAINT fk_views_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

  $cnt = (int)$pdo->query('SELECT COUNT(*) FROM site_stats')->fetchColumn();
  if ($cnt === 0) {
    $seed = [
      'profile_views' => 101000000,
      'users'         => 2520000,
      'file_uploads'  => 650000,
      'subscribers'   => 60000,
    ];
    $st = $pdo->prepare('INSERT INTO site_stats (`key`, `value`) VALUES (?, ?)');
    foreach ($seed as $k => $v) $st->execute([$k, $v]);
  }

}

function vaynix_migrate_sqlite(PDO $pdo): void {
  $pdo->exec("CREATE TABLE users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT NOT NULL COLLATE NOCASE,
    email           TEXT NOT NULL COLLATE NOCASE,
    password_hash   TEXT NOT NULL,
    uid             INTEGER NOT NULL,
    profile_views   INTEGER NOT NULL DEFAULT 0,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until    TEXT NULL,
    last_login_at   TEXT NULL,
    last_login_ip   TEXT NULL,
    created_at      TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at      TEXT NOT NULL DEFAULT (datetime('now'))
  )");
  $pdo->exec('CREATE UNIQUE INDEX uq_users_username ON users(username)');
  $pdo->exec('CREATE UNIQUE INDEX uq_users_email ON users(email)');
  $pdo->exec('CREATE UNIQUE INDEX uq_users_uid ON users(uid)');

  $pdo->exec("CREATE TABLE site_stats (
    key   TEXT PRIMARY KEY,
    value INTEGER NOT NULL DEFAULT 0
  )");

  $pdo->exec("CREATE TABLE rate_limits (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_hash      TEXT NOT NULL,
    endpoint     TEXT NOT NULL,
    hits         INTEGER NOT NULL DEFAULT 1,
    window_start INTEGER NOT NULL
  )");
  $pdo->exec('CREATE UNIQUE INDEX uq_rate_ip_ep ON rate_limits(ip_hash, endpoint)');

  $pdo->exec("CREATE TABLE audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NULL,
    action     TEXT NOT NULL,
    ip         TEXT NOT NULL,
    meta       TEXT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  )");

  $seed = [
    'profile_views' => 101000000,
    'users'         => 2520000,
    'file_uploads'  => 650000,
    'subscribers'   => 60000,
  ];
  $st = $pdo->prepare('INSERT INTO site_stats (key, value) VALUES (?, ?)');
  foreach ($seed as $k => $v) $st->execute([$k, $v]);

}

function vaynix_ensure_sqlite_schema(PDO $pdo): void {
  // SQLite ALTER TABLE cannot use non-constant defaults like datetime('now')
  $cols = $pdo->query("PRAGMA table_info(users)")->fetchAll(PDO::FETCH_COLUMN, 1);
  $needed = [
    'failed_attempts' => 'INTEGER NOT NULL DEFAULT 0',
    'locked_until'    => 'TEXT NULL',
    'last_login_at'   => 'TEXT NULL',
    'last_login_ip'   => 'TEXT NULL',
    'updated_at'      => 'TEXT NULL',
  ];
  foreach ($needed as $col => $def) {
    if (!in_array($col, $cols, true)) {
      $pdo->exec("ALTER TABLE users ADD COLUMN $col $def");
    }
  }
  $tables = $pdo->query("SELECT name FROM sqlite_master WHERE type='table'")->fetchAll(PDO::FETCH_COLUMN);
  if (!in_array('rate_limits', $tables, true)) {
    $pdo->exec("CREATE TABLE rate_limits (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      ip_hash TEXT NOT NULL,
      endpoint TEXT NOT NULL,
      hits INTEGER NOT NULL DEFAULT 1,
      window_start INTEGER NOT NULL
    )");
    $pdo->exec('CREATE UNIQUE INDEX uq_rate_ip_ep ON rate_limits(ip_hash, endpoint)');
  }
  if (!in_array('audit_log', $tables, true)) {
    $pdo->exec("CREATE TABLE audit_log (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NULL,
      action TEXT NOT NULL,
      ip TEXT NOT NULL,
      meta TEXT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    )");
  }
  if (!in_array('profile_settings', $tables, true)) {
    $pdo->exec("CREATE TABLE profile_settings (
      user_id INTEGER PRIMARY KEY,
      display_name TEXT NULL,
      description TEXT NULL,
      layout TEXT NOT NULL DEFAULT 'simplistic',
      animation TEXT NOT NULL DEFAULT 'unfold',
      accent_color TEXT NOT NULL DEFAULT '#7c3aed',
      text_color TEXT NOT NULL DEFAULT '#ffffff',
      bg_color TEXT NOT NULL DEFAULT '#000000',
      icon_color TEXT NOT NULL DEFAULT '#ffffff',
      location TEXT NULL,
      cursor_effect TEXT NOT NULL DEFAULT 'none',
      cursor_color TEXT NOT NULL DEFAULT '#832cbf',
      opacity INTEGER NOT NULL DEFAULT 80,
      blur_px INTEGER NOT NULL DEFAULT 0,
      monochrome_icons INTEGER NOT NULL DEFAULT 0,
      animated_title INTEGER NOT NULL DEFAULT 1,
      volume_control INTEGER NOT NULL DEFAULT 1,
      hide_views INTEGER NOT NULL DEFAULT 0,
      typewriter_enabled INTEGER NOT NULL DEFAULT 0,
      typewriter_texts TEXT NULL,
      typewriter_speed INTEGER NOT NULL DEFAULT 50,
      enter_text TEXT NULL,
      enter_subtitle TEXT NULL,
      meta_title TEXT NULL,
      meta_description TEXT NULL,
      avatar_path TEXT NULL,
      bg_path TEXT NULL,
      data_json TEXT NULL,
      updated_at TEXT NULL
    )");
  }
  if (!in_array('user_links', $tables, true)) {
    $pdo->exec("CREATE TABLE user_links (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      platform TEXT NOT NULL,
      url TEXT NOT NULL,
      label TEXT NULL,
      sort_order INTEGER NOT NULL DEFAULT 0,
      visible INTEGER NOT NULL DEFAULT 1,
      clicks INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    )");
    $pdo->exec("CREATE INDEX IF NOT EXISTS idx_links_user ON user_links(user_id)");
  }
  if (!in_array('profile_views_log', $tables, true)) {
    $pdo->exec("CREATE TABLE profile_views_log (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      viewer_ip_hash TEXT NOT NULL,
      country TEXT NULL,
      device TEXT DEFAULT 'desktop',
      referrer TEXT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    )");
    $pdo->exec("CREATE INDEX IF NOT EXISTS idx_views_user ON profile_views_log(user_id)");
  }
}

/* ------------------------------------------------------------------ */
/*  Rate limiting                                                      */
/* ------------------------------------------------------------------ */

function vaynix_rate_limit(string $endpoint, ?int $max = null, ?int $window = null): bool {
  $pdo = vaynix_pdo();
  if (!$pdo) return true;

  $max    = $max    ?? (int)vaynix_cfg('security.rate_limit_max');
  $window = $window ?? (int)vaynix_cfg('security.rate_limit_window');
  $ipHash = hash('sha256', vaynix_client_ip() . '|' . $endpoint);
  $now    = time();

  try {
    $pdo->beginTransaction();

    $st = $pdo->prepare('SELECT id, hits, window_start FROM rate_limits WHERE ip_hash = ? AND endpoint = ?');
    $st->execute([$ipHash, $endpoint]);
    $row = $st->fetch();

    if (!$row) {
      $pdo->prepare('INSERT INTO rate_limits (ip_hash, endpoint, hits, window_start) VALUES (?, ?, 1, ?)')
          ->execute([$ipHash, $endpoint, $now]);
      $pdo->commit();
      return true;
    }

    if (($now - (int)$row['window_start']) > $window) {
      $pdo->prepare('UPDATE rate_limits SET hits = 1, window_start = ? WHERE id = ?')
          ->execute([$now, $row['id']]);
      $pdo->commit();
      return true;
    }

    if ((int)$row['hits'] >= $max) {
      $pdo->commit();
      return false;
    }

    $pdo->prepare('UPDATE rate_limits SET hits = hits + 1 WHERE id = ?')->execute([$row['id']]);
    $pdo->commit();
    return true;
  } catch (Throwable $e) {
    if ($pdo->inTransaction()) $pdo->rollBack();
    return true;
  }
}

/* ------------------------------------------------------------------ */
/*  CSRF                                                               */
/* ------------------------------------------------------------------ */

function vaynix_csrf_token(): string {
  vaynix_session_start();
  $name = vaynix_cfg('security.csrf_token_name');
  if (empty($_SESSION[$name]) || !is_string($_SESSION[$name])) {
    $_SESSION[$name] = bin2hex(random_bytes(32));
  }
  return $_SESSION[$name];
}

function vaynix_csrf_field(): string {
  $name = htmlspecialchars(vaynix_cfg('security.csrf_token_name'), ENT_QUOTES, 'UTF-8');
  $tok  = htmlspecialchars(vaynix_csrf_token(), ENT_QUOTES, 'UTF-8');
  return '<input type="hidden" name="' . $name . '" value="' . $tok . '">';
}

function vaynix_csrf_verify(): bool {
  vaynix_session_start();
  $name = vaynix_cfg('security.csrf_token_name');
  $sent = $_POST[$name] ?? '';
  $real = $_SESSION[$name] ?? '';
  if (!is_string($sent) || !is_string($real) || $real === '') return false;
  return hash_equals($real, $sent);
}

/* ------------------------------------------------------------------ */
/*  Sessions                                                           */
/* ------------------------------------------------------------------ */

function vaynix_session_start(): void {
  if (session_status() === PHP_SESSION_ACTIVE) return;

  $name = vaynix_cfg('security.session_name') ?: 'VAYNIXSESSID';
  session_name($name);

  $secure = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
         || (isset($_SERVER['SERVER_PORT']) && (int)$_SERVER['SERVER_PORT'] === 443);

  session_set_cookie_params([
    'lifetime' => 0,
    'path'     => '/',
    'domain'   => '',
    'secure'   => $secure,
    'httponly' => true,
    'samesite' => 'Lax',
  ]);

  ini_set('session.use_strict_mode', '1');
  ini_set('session.use_only_cookies', '1');
  ini_set('session.cookie_httponly', '1');
  ini_set('session.cookie_samesite', 'Lax');
  if ($secure) ini_set('session.cookie_secure', '1');

  session_start();

  if (!isset($_SESSION['_created'])) {
    $_SESSION['_created'] = time();
  } elseif (time() - (int)$_SESSION['_created'] > 1800) {
    session_regenerate_id(true);
    $_SESSION['_created'] = time();
  }
}

function vaynix_current_user(): ?array {
  vaynix_session_start();
  if (empty($_SESSION['vaynix_user_id'])) return null;
  $user = vaynix_user_by_id((int)$_SESSION['vaynix_user_id']);
  if (!$user) {
    vaynix_logout();
    return null;
  }
  return $user;
}

function vaynix_login_user(array $user): void {
  vaynix_session_start();
  session_regenerate_id(true);
  $_SESSION['vaynix_user_id'] = (int)$user['id'];
  $_SESSION['vaynix_user']    = $user['username'];
  $_SESSION['vaynix_email']   = $user['email'];
  $_SESSION['_created']     = time();
}

function vaynix_logout(): void {
  vaynix_session_start();
  $_SESSION = [];
  if (ini_get('session.use_cookies')) {
    $p = session_get_cookie_params();
    setcookie(session_name(), '', [
      'expires'  => time() - 42000,
      'path'     => $p['path'],
      'domain'   => $p['domain'],
      'secure'   => $p['secure'],
      'httponly' => $p['httponly'],
      'samesite' => $p['samesite'] ?? 'Lax',
    ]);
  }
  session_destroy();
}

/* ------------------------------------------------------------------ */
/*  Audit log                                                          */
/* ------------------------------------------------------------------ */

function vaynix_audit(?int $userId, string $action, array $meta = []): void {
  $pdo = vaynix_pdo();
  if (!$pdo) return;
  try {
    $metaJson = $meta ? json_encode($meta, JSON_UNESCAPED_UNICODE) : null;
    $pdo->prepare('INSERT INTO audit_log (user_id, action, ip, meta) VALUES (?, ?, ?, ?)')
        ->execute([$userId, $action, vaynix_client_ip(), $metaJson]);
  } catch (Throwable $e) {
    // never break the app
  }
}

/* ------------------------------------------------------------------ */
/*  Stats                                                              */
/* ------------------------------------------------------------------ */

function vaynix_stat(string $key): int {
  $pdo = vaynix_pdo();
  if (!$pdo) return 0;
  $col = vaynix_is_mysql($pdo) ? '`key`' : 'key';
  $st = $pdo->prepare("SELECT value FROM site_stats WHERE $col = ?");
  $st->execute([$key]);
  $row = $st->fetch();
  return $row ? (int)$row['value'] : 0;
}

function vaynix_bump_stat(string $key, int $by = 1): void {
  $pdo = vaynix_pdo();
  if (!$pdo) return;
  $col = vaynix_is_mysql($pdo) ? '`key`' : 'key';
  $pdo->prepare("UPDATE site_stats SET value = value + ? WHERE $col = ?")->execute([$by, $key]);
}

function vaynix_all_stats(): array {
  return [
    'profile_views' => vaynix_stat('profile_views'),
    'users'         => vaynix_stat('users'),
    'file_uploads'  => vaynix_stat('file_uploads'),
    'subscribers'   => vaynix_stat('subscribers'),
  ];
}

/* ------------------------------------------------------------------ */
/*  Users                                                              */
/* ------------------------------------------------------------------ */

function vaynix_next_uid(): int {
  $pdo = vaynix_pdo();
  if (!$pdo) return 810000 + random_int(1, 9999);
  $max = (int)$pdo->query('SELECT COALESCE(MAX(uid), 810000) FROM users')->fetchColumn();
  return $max + random_int(1, 7);
}

function vaynix_user_by_username(string $username): ?array {
  $pdo = vaynix_pdo();
  if (!$pdo) return null;
  $st = $pdo->prepare('SELECT * FROM users WHERE username = ? LIMIT 1');
  $st->execute([$username]);
  $row = $st->fetch();
  return $row ?: null;
}

function vaynix_user_by_email(string $email): ?array {
  $pdo = vaynix_pdo();
  if (!$pdo) return null;
  $st = $pdo->prepare('SELECT * FROM users WHERE email = ? LIMIT 1');
  $st->execute([strtolower(trim($email))]);
  $row = $st->fetch();
  return $row ?: null;
}

function vaynix_user_by_id(int $id): ?array {
  $pdo = vaynix_pdo();
  if (!$pdo) return null;
  $st = $pdo->prepare('SELECT * FROM users WHERE id = ? LIMIT 1');
  $st->execute([$id]);
  $row = $st->fetch();
  return $row ?: null;
}

function vaynix_is_locked(array $user): bool {
  if (empty($user['locked_until'])) return false;
  $until = strtotime($user['locked_until']);
  return $until !== false && $until > time();
}

function vaynix_register(string $username, string $email, string $password): array {
  $username = preg_replace('/[^a-z0-9._-]/i', '', strtolower(trim($username)));
  $email    = strtolower(trim($email));
  $minLen   = (int)vaynix_cfg('security.password_min_length');

  if (strlen($username) < 2 || strlen($username) > 32) {
    return ['ok' => false, 'error' => 'Username must be 2–32 characters (a-z, 0-9, . _ -).'];
  }
  if (!filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($email) > 191) {
    return ['ok' => false, 'error' => 'Invalid email address.'];
  }
  if (strlen($password) < $minLen) {
    return ['ok' => false, 'error' => "Password must be at least {$minLen} characters."];
  }
  if (!preg_match('/[A-Za-z]/', $password) || !preg_match('/[0-9]/', $password)) {
    return ['ok' => false, 'error' => 'Password must contain at least one letter and one number.'];
  }

  $pdo = vaynix_pdo();
  if (!$pdo) return ['ok' => false, 'error' => vaynix_db_unavailable_message()];

  try {
    $pdo->beginTransaction();

    $c = $pdo->prepare('SELECT id FROM users WHERE username = ? OR email = ? LIMIT 1');
    $c->execute([$username, $email]);
    if ($c->fetch()) {
      $pdo->rollBack();
      return ['ok' => false, 'error' => 'Username or email already taken.'];
    }

    $uid  = vaynix_next_uid();
    $hash = password_hash($password, vaynix_cfg('security.password_algo'));

    $pdo->prepare('INSERT INTO users (username, email, password_hash, uid, profile_views)
                   VALUES (?, ?, ?, ?, 0)')
        ->execute([$username, $email, $hash, $uid]);

    $id = (int)$pdo->lastInsertId();
    vaynix_bump_stat('users', 1);

    $pdo->commit();

    $user = vaynix_user_by_id($id);
    vaynix_audit($id, 'register', ['username' => $username]);
    return ['ok' => true, 'user' => $user];
  } catch (Throwable $e) {
    if ($pdo->inTransaction()) $pdo->rollBack();
    if (vaynix_cfg('app.debug')) error_log('register: ' . $e->getMessage());
    return ['ok' => false, 'error' => 'Registration failed. Please try again.'];
  }
}

function vaynix_login_email(string $email, string $password): array {
  $email = strtolower(trim($email));
  if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
    return ['ok' => false, 'error' => 'Please enter a valid email address.'];
  }
  if ($password === '') {
    return ['ok' => false, 'error' => 'Password is required.'];
  }

  $pdo = vaynix_pdo();
  if (!$pdo) return ['ok' => false, 'error' => vaynix_db_unavailable_message()];

  $user = vaynix_user_by_email($email);
  if (!$user) {
    usleep(random_int(200000, 450000));
    return ['ok' => false, 'error' => 'Invalid email or password.'];
  }

  if (vaynix_is_locked($user)) {
    return ['ok' => false, 'error' => 'Account temporarily locked due to too many failed attempts. Try again later.'];
  }

  if (!password_verify($password, $user['password_hash'])) {
    $attempts = (int)$user['failed_attempts'] + 1;
    $max      = (int)vaynix_cfg('security.max_login_attempts');
    $lockMin  = (int)vaynix_cfg('security.lockout_minutes');

    if ($attempts >= $max) {
      $until = date('Y-m-d H:i:s', time() + $lockMin * 60);
      $pdo->prepare('UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?')
          ->execute([$attempts, $until, $user['id']]);
      vaynix_audit((int)$user['id'], 'login_locked', ['attempts' => $attempts]);
      return ['ok' => false, 'error' => "Too many failed attempts. Account locked for {$lockMin} minutes."];
    }

    $pdo->prepare('UPDATE users SET failed_attempts = ? WHERE id = ?')
        ->execute([$attempts, $user['id']]);
    vaynix_audit((int)$user['id'], 'login_failed', ['attempts' => $attempts]);
    return ['ok' => false, 'error' => 'Invalid email or password.'];
  }

  $pdo->prepare('UPDATE users SET failed_attempts = 0, locked_until = NULL,
                 last_login_at = ?, last_login_ip = ? WHERE id = ?')
      ->execute([date('Y-m-d H:i:s'), vaynix_client_ip(), $user['id']]);

  if (password_needs_rehash($user['password_hash'], vaynix_cfg('security.password_algo'))) {
    $newHash = password_hash($password, vaynix_cfg('security.password_algo'));
    $pdo->prepare('UPDATE users SET password_hash = ? WHERE id = ?')->execute([$newHash, $user['id']]);
  }

  $user = vaynix_user_by_id((int)$user['id']);
  vaynix_audit((int)$user['id'], 'login_success');
  return ['ok' => true, 'user' => $user];
}

function vaynix_ensure_oauth_columns(PDO $pdo): void {
  $isMysql = vaynix_is_mysql($pdo);
  try {
    if ($isMysql) {
      $cols = $pdo->query('SHOW COLUMNS FROM users')->fetchAll(PDO::FETCH_COLUMN);
      $add = [];
      if (!in_array('google_id', $cols, true)) $add[] = 'ADD COLUMN google_id VARCHAR(64) NULL';
      if (!in_array('discord_id', $cols, true)) $add[] = 'ADD COLUMN discord_id VARCHAR(64) NULL';
      if (!in_array('google_email', $cols, true)) $add[] = 'ADD COLUMN google_email VARCHAR(191) NULL';
      if (!in_array('discord_username', $cols, true)) $add[] = 'ADD COLUMN discord_username VARCHAR(64) NULL';
      if (!in_array('oauth_avatar', $cols, true)) $add[] = 'ADD COLUMN oauth_avatar VARCHAR(512) NULL';
      if ($add) $pdo->exec('ALTER TABLE users ' . implode(', ', $add));
      try { $pdo->exec('CREATE UNIQUE INDEX uq_google_id ON users(google_id)'); } catch (Throwable $e) {}
      try { $pdo->exec('CREATE UNIQUE INDEX uq_discord_id ON users(discord_id)'); } catch (Throwable $e) {}
    } else {
      $cols = $pdo->query('PRAGMA table_info(users)')->fetchAll(PDO::FETCH_ASSOC);
      $names = array_column($cols, 'name');
      foreach (['google_id'=>'TEXT','discord_id'=>'TEXT','google_email'=>'TEXT','discord_username'=>'TEXT','oauth_avatar'=>'TEXT'] as $c=>$type) {
        if (!in_array($c, $names, true)) {
          $pdo->exec("ALTER TABLE users ADD COLUMN $c $type NULL");
        }
      }
      try { $pdo->exec('CREATE UNIQUE INDEX IF NOT EXISTS uq_google_id ON users(google_id)'); } catch (Throwable $e) {}
      try { $pdo->exec('CREATE UNIQUE INDEX IF NOT EXISTS uq_discord_id ON users(discord_id)'); } catch (Throwable $e) {}
    }
  } catch (Throwable $e) {
    error_log('oauth columns: ' . $e->getMessage());
  }
}

function vaynix_oauth_cfg(string $provider): ?array {
  $cfg = vaynix_cfg('oauth.' . $provider);
  if (!is_array($cfg) || empty($cfg['enabled'])) return null;
  if (empty($cfg['client_id']) || empty($cfg['client_secret'])) return null;
  return $cfg;
}

function vaynix_base_url(): string {
  $configured = trim((string)(vaynix_cfg('app.base_url') ?: ''));
  if ($configured !== '') return rtrim($configured, '/');
  $https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || ((int)($_SERVER['SERVER_PORT'] ?? 80) === 443);
  $scheme = $https ? 'https' : 'http';
  $host = $_SERVER['HTTP_HOST'] ?? 'localhost';
  $dir = rtrim(str_replace('\\\\', '/', dirname($_SERVER['SCRIPT_NAME'] ?? '')), '/');
  if (str_ends_with($dir, '/oauth.php') || str_ends_with($dir, '/oauth')) {
    $dir = dirname($dir);
  }
  // When called from oauth.php, dirname is the app root already if oauth is in root
  $script = basename($_SERVER['SCRIPT_NAME'] ?? '');
  if ($script === 'oauth.php') {
    $dir = rtrim(str_replace('\\\\', '/', dirname($_SERVER['SCRIPT_NAME'] ?? '')), '/');
  }
  return $scheme . '://' . $host . ($dir === '/' ? '' : $dir);
}

function vaynix_oauth_redirect_uri(string $provider): string {
  return vaynix_base_url() . '/oauth.php?provider=' . urlencode($provider);
}

function vaynix_oauth_authorize_url(string $provider, string $intent = 'login'): array {
  $cfg = vaynix_oauth_cfg($provider);
  if (!$cfg) {
    return ['ok' => false, 'error' => ucfirst($provider) . ' OAuth is not configured. Add client_id and client_secret in config.php.'];
  }
  $state = bin2hex(random_bytes(16));
  $_SESSION['oauth_state'] = $state;
  $_SESSION['oauth_provider'] = $provider;
  $_SESSION['oauth_intent'] = in_array($intent, ['login', 'link'], true) ? $intent : 'login';

  $redirect = vaynix_oauth_redirect_uri($provider);
  if ($provider === 'google') {
    $url = 'https://accounts.google.com/o/oauth2/v2/auth?' . http_build_query([
      'client_id' => $cfg['client_id'],
      'redirect_uri' => $redirect,
      'response_type' => 'code',
      'scope' => $cfg['scopes'] ?? 'openid email profile',
      'state' => $state,
      'access_type' => 'online',
      'prompt' => 'select_account',
    ]);
  } else {
    $url = 'https://discord.com/api/oauth2/authorize?' . http_build_query([
      'client_id' => $cfg['client_id'],
      'redirect_uri' => $redirect,
      'response_type' => 'code',
      'scope' => $cfg['scopes'] ?? 'identify email',
      'state' => $state,
      'prompt' => 'consent',
    ]);
  }
  return ['ok' => true, 'url' => $url];
}

function vaynix_oauth_http(string $url, array $opts = []): array {
  $ch = curl_init($url);
  $headers = $opts['headers'] ?? [];
  curl_setopt_array($ch, [
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_TIMEOUT => 20,
    CURLOPT_SSL_VERIFYPEER => true,
    CURLOPT_HTTPHEADER => $headers,
  ]);
  if (!empty($opts['post'])) {
    curl_setopt($ch, CURLOPT_POST, true);
    curl_setopt($ch, CURLOPT_POSTFIELDS, $opts['post']);
  }
  $body = curl_exec($ch);
  $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
  $err = curl_error($ch);
  curl_close($ch);
  if ($body === false) return ['ok' => false, 'error' => $err ?: 'HTTP request failed'];
  $json = json_decode($body, true);
  return ['ok' => $code >= 200 && $code < 300, 'code' => $code, 'json' => is_array($json) ? $json : null, 'raw' => $body];
}

function vaynix_oauth_exchange(string $provider, string $code): array {
  $cfg = vaynix_oauth_cfg($provider);
  if (!$cfg) return ['ok' => false, 'error' => 'Provider not configured'];
  $redirect = vaynix_oauth_redirect_uri($provider);

  if ($provider === 'google') {
    $res = vaynix_oauth_http('https://oauth2.googleapis.com/token', [
      'post' => http_build_query([
        'code' => $code,
        'client_id' => $cfg['client_id'],
        'client_secret' => $cfg['client_secret'],
        'redirect_uri' => $redirect,
        'grant_type' => 'authorization_code',
      ]),
      'headers' => ['Content-Type: application/x-www-form-urlencoded'],
    ]);
    if (!$res['ok'] || empty($res['json']['access_token'])) {
      return ['ok' => false, 'error' => 'Google token exchange failed'];
    }
    $token = $res['json']['access_token'];
    $info = vaynix_oauth_http('https://www.googleapis.com/oauth2/v3/userinfo', [
      'headers' => ['Authorization: Bearer ' . $token],
    ]);
    if (!$info['ok'] || empty($info['json']['sub'])) {
      return ['ok' => false, 'error' => 'Failed to fetch Google profile'];
    }
    $j = $info['json'];
    return [
      'ok' => true,
      'provider' => 'google',
      'id' => (string)$j['sub'],
      'email' => (string)($j['email'] ?? ''),
      'name' => (string)($j['name'] ?? ($j['given_name'] ?? 'user')),
      'avatar' => (string)($j['picture'] ?? ''),
      'username_hint' => preg_replace('/[^a-z0-9._]/i', '', strtolower(explode('@', (string)($j['email'] ?? 'user'))[0])) ?: 'user',
    ];
  }

  // Discord
  $res = vaynix_oauth_http('https://discord.com/api/oauth2/token', [
    'post' => http_build_query([
      'code' => $code,
      'client_id' => $cfg['client_id'],
      'client_secret' => $cfg['client_secret'],
      'redirect_uri' => $redirect,
      'grant_type' => 'authorization_code',
    ]),
    'headers' => ['Content-Type: application/x-www-form-urlencoded'],
  ]);
  if (!$res['ok'] || empty($res['json']['access_token'])) {
    return ['ok' => false, 'error' => 'Discord token exchange failed'];
  }
  $token = $res['json']['access_token'];
  $info = vaynix_oauth_http('https://discord.com/api/users/@me', [
    'headers' => ['Authorization: Bearer ' . $token],
  ]);
  if (!$info['ok'] || empty($info['json']['id'])) {
    return ['ok' => false, 'error' => 'Failed to fetch Discord profile'];
  }
  $j = $info['json'];
  $avatar = '';
  if (!empty($j['avatar'])) {
    $avatar = 'https://cdn.discordapp.com/avatars/' . $j['id'] . '/' . $j['avatar'] . '.png';
  }
  $uname = (string)($j['username'] ?? 'user');
  $decorationAsset = '';
  if (!empty($j['avatar_decoration_data']) && is_array($j['avatar_decoration_data'])) {
    $rawAsset = (string)($j['avatar_decoration_data']['asset'] ?? '');
    if (preg_match('/^[a-zA-Z0-9_-]{1,160}$/', $rawAsset)) $decorationAsset = $rawAsset;
  }
  $decorationUrl = $decorationAsset !== ''
    ? 'https://cdn.discordapp.com/avatar-decoration-presets/' . rawurlencode($decorationAsset) . '.png?size=256&passthrough=true'
    : '';
  return [
    'ok' => true,
    'provider' => 'discord',
    'id' => (string)$j['id'],
    'email' => (string)($j['email'] ?? ''),
    'name' => $uname,
    'avatar' => $avatar,
    'username_hint' => preg_replace('/[^a-z0-9._]/i', '', strtolower($uname)) ?: 'user',
    'discord_username' => $uname,
    'avatar_decoration_asset' => $decorationAsset,
    'avatar_decoration_url' => $decorationUrl,
  ];
}

function vaynix_user_by_oauth(string $provider, string $oauthId): ?array {
  $pdo = vaynix_pdo();
  if (!$pdo || $oauthId === '') return null;
  vaynix_ensure_oauth_columns($pdo);
  $col = $provider === 'google' ? 'google_id' : 'discord_id';
  $st = $pdo->prepare("SELECT * FROM users WHERE $col = ? LIMIT 1");
  $st->execute([$oauthId]);
  $row = $st->fetch();
  return $row ?: null;
}

function vaynix_link_oauth(int $userId, array $identity): array {
  $pdo = vaynix_pdo();
  if (!$pdo) return ['ok' => false, 'error' => 'Database unavailable'];
  vaynix_ensure_oauth_columns($pdo);
  $provider = $identity['provider'];
  $col = $provider === 'google' ? 'google_id' : 'discord_id';
  // already linked to someone else?
  $existing = vaynix_user_by_oauth($provider, $identity['id']);
  if ($existing && (int)$existing['id'] !== $userId) {
    return ['ok' => false, 'error' => ucfirst($provider) . ' account is already linked to another user.'];
  }
  try {
    if ($provider === 'google') {
      $pdo->prepare('UPDATE users SET google_id = ?, google_email = ?, oauth_avatar = COALESCE(?, oauth_avatar), updated_at = CURRENT_TIMESTAMP WHERE id = ?')
        ->execute([$identity['id'], $identity['email'] ?: null, $identity['avatar'] ?: null, $userId]);
    } else {
      $pdo->prepare('UPDATE users SET discord_id = ?, discord_username = ?, oauth_avatar = COALESCE(?, oauth_avatar), updated_at = CURRENT_TIMESTAMP WHERE id = ?')
        ->execute([$identity['id'], $identity['discord_username'] ?? $identity['name'], $identity['avatar'] ?: null, $userId]);
    }
    if ($provider === 'discord') {
      vaynix_save_profile_extra($userId, [
        'avatar_decoration_asset' => (string)($identity['avatar_decoration_asset'] ?? ''),
        'avatar_decoration_url' => (string)($identity['avatar_decoration_url'] ?? ''),
      ]);
    }
    vaynix_audit($userId, 'oauth_link', ['provider' => $provider]);
    return ['ok' => true];
  } catch (Throwable $e) {
    return ['ok' => false, 'error' => 'Could not link account'];
  }
}

function vaynix_unlink_oauth(int $userId, string $provider): array {
  $pdo = vaynix_pdo();
  if (!$pdo) return ['ok' => false, 'error' => 'Database unavailable'];
  if (!in_array($provider, ['google', 'discord'], true)) return ['ok' => false, 'error' => 'Invalid provider'];
  vaynix_ensure_oauth_columns($pdo);
  $user = vaynix_user_by_id($userId);
  if (!$user) return ['ok' => false, 'error' => 'User not found'];
  // Must keep at least password or another oauth
  $hasPassword = !empty($user['password_hash']) && strlen((string)$user['password_hash']) > 20;
  $other = $provider === 'google' ? !empty($user['discord_id']) : !empty($user['google_id']);
  if (!$hasPassword && !$other) {
    return ['ok' => false, 'error' => 'Set a password before unlinking your only login method.'];
  }
  try {
    if ($provider === 'google') {
      $pdo->prepare('UPDATE users SET google_id = NULL, google_email = NULL, updated_at = CURRENT_TIMESTAMP WHERE id = ?')->execute([$userId]);
    } else {
      $pdo->prepare('UPDATE users SET discord_id = NULL, discord_username = NULL, updated_at = CURRENT_TIMESTAMP WHERE id = ?')->execute([$userId]);
    }
    vaynix_audit($userId, 'oauth_unlink', ['provider' => $provider]);
    return ['ok' => true];
  } catch (Throwable $e) {
    return ['ok' => false, 'error' => 'Could not unlink'];
  }
}

function vaynix_login_or_register_oauth(array $identity): array {
  $pdo = vaynix_pdo();
  if (!$pdo) return ['ok' => false, 'error' => 'Database unavailable'];
  vaynix_ensure_oauth_columns($pdo);

  $existing = vaynix_user_by_oauth($identity['provider'], $identity['id']);
  if ($existing) {
    if (($identity['provider'] ?? '') === 'discord') {
      vaynix_save_profile_extra((int)$existing['id'], [
        'avatar_decoration_asset' => (string)($identity['avatar_decoration_asset'] ?? ''),
        'avatar_decoration_url' => (string)($identity['avatar_decoration_url'] ?? ''),
      ]);
    }
    vaynix_login_user($existing);
    vaynix_audit((int)$existing['id'], 'oauth_login', ['provider' => $identity['provider']]);
    return ['ok' => true, 'user' => $existing];
  }

  // Match by email if present
  if ($identity['email'] !== '') {
    $byEmail = vaynix_user_by_email($identity['email']);
    if ($byEmail) {
      $link = vaynix_link_oauth((int)$byEmail['id'], $identity);
      if (!$link['ok']) return $link;
      $byEmail = vaynix_user_by_id((int)$byEmail['id']);
      vaynix_login_user($byEmail);
      return ['ok' => true, 'user' => $byEmail];
    }
  }

  // Create new user
  $base = $identity['username_hint'] ?: 'user';
  $base = substr(preg_replace('/[^a-z0-9._]/i', '', $base) ?: 'user', 0, 20);
  $username = $base;
  $i = 0;
  while (vaynix_user_by_username($username)) {
    $i++;
    $username = substr($base, 0, 16) . $i;
    if ($i > 50) {
      $username = 'user' . bin2hex(random_bytes(3));
      break;
    }
  }
  $email = $identity['email'] !== '' ? $identity['email'] : ($identity['provider'] . '_' . $identity['id'] . '@oauth.local');
  // unique email
  if (vaynix_user_by_email($email)) {
    $email = $identity['provider'] . '_' . $identity['id'] . '@oauth.local';
  }
  $hash = password_hash(bin2hex(random_bytes(32)), vaynix_cfg('security.password_algo') ?: PASSWORD_DEFAULT);
  $uid = vaynix_next_uid();
  try {
    $pdo->beginTransaction();
    $pdo->prepare('INSERT INTO users (username, email, password_hash, uid, google_id, discord_id, google_email, discord_username, oauth_avatar) VALUES (?,?,?,?,?,?,?,?,?)')
      ->execute([
        $username,
        $email,
        $hash,
        $uid,
        $identity['provider'] === 'google' ? $identity['id'] : null,
        $identity['provider'] === 'discord' ? $identity['id'] : null,
        $identity['provider'] === 'google' ? ($identity['email'] ?: null) : null,
        $identity['provider'] === 'discord' ? ($identity['discord_username'] ?? $identity['name']) : null,
        $identity['avatar'] ?: null,
      ]);
    $id = (int)$pdo->lastInsertId();
    $pdo->prepare('INSERT INTO profile_settings (user_id, display_name) VALUES (?,?)')->execute([$id, $identity['name'] ?: $username]);
    vaynix_bump_stat('users', 1);
    $pdo->commit();
    $user = vaynix_user_by_id($id);
    if (($identity['provider'] ?? '') === 'discord') {
      vaynix_save_profile_extra($id, [
        'avatar_decoration_asset' => (string)($identity['avatar_decoration_asset'] ?? ''),
        'avatar_decoration_url' => (string)($identity['avatar_decoration_url'] ?? ''),
      ]);
    }
    vaynix_login_user($user);
    vaynix_audit($id, 'oauth_register', ['provider' => $identity['provider']]);
    return ['ok' => true, 'user' => $user];
  } catch (Throwable $e) {
    if ($pdo->inTransaction()) $pdo->rollBack();
    error_log('oauth register: ' . $e->getMessage());
    return ['ok' => false, 'error' => 'Could not create account'];
  }
}

function vaynix_login_oauth(string $provider): array {
  $res = vaynix_oauth_authorize_url($provider, 'login');
  if (!$res['ok']) return $res;
  return ['ok' => true, 'redirect' => $res['url']];
}

function vaynix_connections_status(?array $user): array {
  if (!$user) {
    return ['google' => false, 'discord' => false, 'google_email' => null, 'discord_username' => null];
  }
  return [
    'google' => !empty($user['google_id']),
    'discord' => !empty($user['discord_id']),
    'google_email' => $user['google_email'] ?? null,
    'discord_username' => $user['discord_username'] ?? null,
  ];
}

function vaynix_inc_views(int $userId, int $by = 1): void {
  $pdo = vaynix_pdo();
  if (!$pdo) return;
  try {
    $pdo->beginTransaction();
    $pdo->prepare('UPDATE users SET profile_views = profile_views + ? WHERE id = ?')
        ->execute([$by, $userId]);
    vaynix_bump_stat('profile_views', $by);
    $pdo->commit();
  } catch (Throwable $e) {
    if ($pdo->inTransaction()) $pdo->rollBack();
  }
}

function vaynix_format(int $n): string {
  return number_format($n);
}

function vaynix_security_headers(): void {
  if (headers_sent()) return;
  header('X-Content-Type-Options: nosniff');
  header('X-Frame-Options: DENY');
  header('Referrer-Policy: strict-origin-when-cross-origin');
  header('Permissions-Policy: geolocation=(), microphone=(), camera=()');
  header("Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com https://fonts.googleapis.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdn.tailwindcss.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: https://cdn.discordapp.com https://media.discordapp.net; connect-src 'self'");
}


/* ------------------------------------------------------------------ */
/*  Profile settings & links                                           */
/* ------------------------------------------------------------------ */

function vaynix_default_profile(): array {
  return [
    'display_name' => null,
    'description' => null,
    'layout' => 'simplistic',
    'animation' => 'unfold',
    'accent_color' => '#7c3aed',
    'text_color' => '#ffffff',
    'bg_color' => '#000000',
    'icon_color' => '#ffffff',
    'location' => null,
    'cursor_effect' => 'none',
    'cursor_color' => '#832cbf',
    'opacity' => 100,
    'blur_px' => 0,
    'monochrome_icons' => 0,
    'animated_title' => 1,
    'volume_control' => 1,
    'hide_views' => 0,
    'typewriter_enabled' => 1,
    'typewriter_texts' => '[]',
    'typewriter_speed' => 50,
    'enter_text' => 'enter',
    'enter_subtitle' => null,
    'meta_title' => null,
    'meta_description' => null,
    'avatar_path' => null,
    'bg_path' => null,
    'data_json' => null,
  ];
}

/** Decode profile data_json extras (presence, badges, audio). */
function vaynix_uploads_dir(int $userId): string {
  $dir = __DIR__ . '/data/uploads/' . $userId;
  if (!is_dir($dir)) {
    mkdir($dir, 0755, true);
  }
  return $dir;
}

function vaynix_handle_asset_upload(int $userId, string $field, array $file): array {
  if (($file['error'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_NO_FILE) {
    return ['ok' => true, 'skipped' => true];
  }
  if (($file['error'] ?? 0) !== UPLOAD_ERR_OK) {
    return ['ok' => false, 'error' => 'Upload failed (code ' . (int)$file['error'] . ')'];
  }
  $size = (int)($file['size'] ?? 0);
  if ($size <= 0 || $size > 8 * 1024 * 1024) {
    return ['ok' => false, 'error' => 'File must be under 8MB'];
  }
  $finfo = new finfo(FILEINFO_MIME_TYPE);
  $mime = $finfo->file($file['tmp_name']) ?: '';
  $map = [
    'avatar' => ['image/jpeg'=>'jpg','image/png'=>'png','image/webp'=>'webp','image/gif'=>'gif'],
    'background' => ['image/jpeg'=>'jpg','image/png'=>'png','image/webp'=>'webp','image/gif'=>'gif'],
    'audio' => ['audio/mpeg'=>'mp3','audio/mp3'=>'mp3','audio/ogg'=>'ogg','audio/wav'=>'wav','audio/x-wav'=>'wav','audio/webm'=>'webm'],
  ];
  if (!isset($map[$field][$mime])) {
    return ['ok' => false, 'error' => 'Unsupported file type: ' . $mime];
  }
  $ext = $map[$field][$mime];
  $dir = vaynix_uploads_dir($userId);
  $name = $field . '_' . bin2hex(random_bytes(4)) . '.' . $ext;
  $dest = $dir . '/' . $name;
  if (!move_uploaded_file($file['tmp_name'], $dest)) {
    return ['ok' => false, 'error' => 'Could not save file'];
  }
  // relative web path from app root
  $web = 'data/uploads/' . $userId . '/' . $name;
  return ['ok' => true, 'path' => $web];
}

function vaynix_profile_extra(array $profile): array {
  $defaults = [
    'discord_status' => 'offline',
    'discord_activity' => '',
    'discord_idle_text' => '',
    'profile_font' => 'Inter',
    'background_effect' => 'none',
    'username_effect' => 'none',
    'profile_widget' => 'discord',
    'discord_guild_tag' => false,
    'discord_show_badges' => true,
    'glow_username' => false,
    'glow_socials' => false,
    'glow_badges' => false,
    'profile_gradient' => false,
    'gradient_color' => '#a855f7',
    'background_effect_color' => '#a855f7',
    'use_discord_avatar' => false,
    'discord_avatar_decoration' => false,
    'avatar_decoration_asset' => '',
    'avatar_decoration_url' => '',
    'avatar_ring' => 'purple',
    'custom_cursor_url' => '',
    'audio_url' => '',
    'audio_title' => 'Soundtrack',
    'badges' => ['million' => true, 'verified' => true, 'premium' => true, 'gifter' => true, 'hone' => false],
    'monochrome_badges' => true,
    'badge_color' => '#ffffff',
  ];
  $raw = $profile['data_json'] ?? null;
  if (is_string($raw) && $raw !== '') {
    $decoded = json_decode($raw, true);
    if (is_array($decoded)) {
      $defaults = array_merge($defaults, $decoded);
      if (isset($decoded['badges']) && is_array($decoded['badges'])) {
        $defaults['badges'] = array_merge(
          ['million' => false, 'verified' => false, 'premium' => false, 'gifter' => false, 'hone' => false],
          $decoded['badges']
        );
      }
    }
  }
  return $defaults;
}

/** Merge extras into data_json and persist. */
function vaynix_save_profile_extra(int $userId, array $extra): bool {
  $profile = vaynix_get_profile($userId);
  $current = vaynix_profile_extra($profile);
  $merged = array_merge($current, $extra);
  if (isset($extra['badges']) && is_array($extra['badges'])) {
    $merged['badges'] = array_merge($current['badges'] ?? [], $extra['badges']);
  }
  return vaynix_save_profile($userId, [
    'data_json' => json_encode($merged, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
  ]);
}

function vaynix_get_profile(int $userId): array {
  $pdo = vaynix_pdo();
  $defaults = vaynix_default_profile();
  if (!$pdo) return $defaults;
  $st = $pdo->prepare('SELECT * FROM profile_settings WHERE user_id = ? LIMIT 1');
  $st->execute([$userId]);
  $row = $st->fetch();
  if (!$row) {
    // create empty row
    try {
      $pdo->prepare('INSERT INTO profile_settings (user_id) VALUES (?)')->execute([$userId]);
    } catch (Throwable $e) {}
    return array_merge($defaults, ['user_id' => $userId]);
  }
  return array_merge($defaults, $row);
}

function vaynix_save_profile(int $userId, array $data): bool {
  $pdo = vaynix_pdo();
  if (!$pdo) return false;
  $allowed = array_keys(vaynix_default_profile());
  $sets = [];
  $vals = [];
  foreach ($allowed as $k) {
    if (!array_key_exists($k, $data)) continue;
    $sets[] = "$k = ?";
    $vals[] = $data[$k];
  }
  if (!$sets) return true;
  vaynix_get_profile($userId);
  $vals[] = $userId;
  $sql = 'UPDATE profile_settings SET ' . implode(', ', $sets) . ' WHERE user_id = ?';
  try {
    $pdo->beginTransaction();
    $pdo->prepare($sql)->execute($vals);
    $pdo->commit();
    return true;
  } catch (Throwable $e) {
    if ($pdo->inTransaction()) $pdo->rollBack();
    error_log('save_profile: ' . $e->getMessage());
    return false;
  }
}

function vaynix_get_links(int $userId): array {
  $pdo = vaynix_pdo();
  if (!$pdo) return [];
  $st = $pdo->prepare('SELECT * FROM user_links WHERE user_id = ? ORDER BY sort_order ASC, id ASC');
  $st->execute([$userId]);
  return $st->fetchAll() ?: [];
}

function vaynix_add_link(int $userId, string $platform, string $url, ?string $label = null): array {
  $pdo = vaynix_pdo();
  if (!$pdo) return ['ok' => false, 'error' => 'DB unavailable'];
  $platform = preg_replace('/[^a-z0-9_]/', '', strtolower($platform));
  $url = trim($url);
  if ($url === '' || strlen($url) > 512) return ['ok' => false, 'error' => 'Invalid URL'];
  if (!preg_match('#^https?://#i', $url)) $url = 'https://' . $url;
  try {
    $pdo->prepare('INSERT INTO user_links (user_id, platform, url, label, sort_order) VALUES (?,?,?,?,?)')
        ->execute([$userId, $platform, $url, $label, 0]);
    return ['ok' => true, 'id' => (int)$pdo->lastInsertId()];
  } catch (Throwable $e) {
    return ['ok' => false, 'error' => 'Could not save link'];
  }
}

function vaynix_delete_link(int $userId, int $linkId): bool {
  $pdo = vaynix_pdo();
  if (!$pdo) return false;
  $st = $pdo->prepare('DELETE FROM user_links WHERE id = ? AND user_id = ?');
  $st->execute([$linkId, $userId]);
  return $st->rowCount() > 0;
}

function vaynix_record_profile_view(int $userId, ?string $referrer = null): void {
  $pdo = vaynix_pdo();
  if (!$pdo) return;
  $ipHash = hash('sha256', vaynix_client_ip() . '|view');
  // simple anti-spam: same IP within 30 min counts once
  try {
    $st = $pdo->prepare("SELECT id FROM profile_views_log WHERE user_id = ? AND viewer_ip_hash = ? AND created_at > datetime('now', '-30 minutes') LIMIT 1");
    if (vaynix_is_mysql($pdo)) {
      $st = $pdo->prepare("SELECT id FROM profile_views_log WHERE user_id = ? AND viewer_ip_hash = ? AND created_at > (NOW() - INTERVAL 30 MINUTE) LIMIT 1");
    }
    $st->execute([$userId, $ipHash]);
    if ($st->fetch()) return;

    $ua = $_SERVER['HTTP_USER_AGENT'] ?? '';
    $device = 'desktop';
    if (preg_match('/Mobile|Android|iPhone/i', $ua)) $device = 'mobile';
    elseif (preg_match('/iPad|Tablet/i', $ua)) $device = 'tablet';

    $pdo->prepare('INSERT INTO profile_views_log (user_id, viewer_ip_hash, country, device, referrer) VALUES (?,?,?,?,?)')
        ->execute([$userId, $ipHash, null, $device, $referrer ? substr($referrer, 0, 255) : null]);
    vaynix_inc_views($userId, 1);
  } catch (Throwable $e) {
    // fallback: still bump counter
    vaynix_inc_views($userId, 1);
  }
}

function vaynix_analytics_summary(int $userId, int $days = 3): array {
  $pdo = vaynix_pdo();
  $out = [
    'views' => 0,
    'clicks' => 0,
    'devices' => ['desktop' => 0, 'mobile' => 0, 'tablet' => 0],
    'daily' => [],
  ];
  if (!$pdo) return $out;
  try {
    if (vaynix_is_mysql($pdo)) {
      $st = $pdo->prepare("SELECT COUNT(*) FROM profile_views_log WHERE user_id = ? AND created_at > (NOW() - INTERVAL ? DAY)");
      $st->execute([$userId, $days]);
      $out['views'] = (int)$st->fetchColumn();

      $st = $pdo->prepare("SELECT device, COUNT(*) c FROM profile_views_log WHERE user_id = ? AND created_at > (NOW() - INTERVAL ? DAY) GROUP BY device");
      $st->execute([$userId, $days]);
      foreach ($st->fetchAll() as $r) {
        $d = $r['device'] ?: 'desktop';
        if (isset($out['devices'][$d])) $out['devices'][$d] = (int)$r['c'];
      }
    } else {
      $st = $pdo->prepare("SELECT COUNT(*) FROM profile_views_log WHERE user_id = ? AND created_at > datetime('now', ?)");
      $st->execute([$userId, "-{$days} days"]);
      $out['views'] = (int)$st->fetchColumn();

      $st = $pdo->prepare("SELECT device, COUNT(*) c FROM profile_views_log WHERE user_id = ? AND created_at > datetime('now', ?) GROUP BY device");
      $st->execute([$userId, "-{$days} days"]);
      foreach ($st->fetchAll() as $r) {
        $d = $r['device'] ?: 'desktop';
        if (isset($out['devices'][$d])) $out['devices'][$d] = (int)$r['c'];
      }
    }
    $st = $pdo->prepare('SELECT COALESCE(SUM(clicks),0) FROM user_links WHERE user_id = ?');
    $st->execute([$userId]);
    $out['clicks'] = (int)$st->fetchColumn();
  } catch (Throwable $e) {}
  return $out;
}


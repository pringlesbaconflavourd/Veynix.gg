<?php
declare(strict_types=1);
/**
 * One-time setup / health check. Delete this file after DB works.
 */
header('Content-Type: text/html; charset=utf-8');
$config = require __DIR__ . '/config.php';
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>vaynix.gg — Setup</title>
  <style>
    body { font-family: system-ui, sans-serif; background:#0a0a0c; color:#e4e4e7; padding:2rem; max-width:720px; margin:0 auto; }
    h1 { font-size:1.25rem; }
    .ok { color:#4ade80; }
    .bad { color:#f87171; }
    .box { background:#121214; border:1px solid #27272a; border-radius:12px; padding:1rem 1.25rem; margin:1rem 0; }
    code { background:#1c1c1f; padding:2px 6px; border-radius:4px; font-size:0.85em; }
    pre { background:#1c1c1f; padding:12px; border-radius:8px; overflow:auto; font-size:12px; }
  </style>
</head>
<body>
  <h1>vaynix.gg database setup</h1>
<?php
$checks = [];

$checks[] = [
  'label' => 'PHP version',
  'ok' => version_compare(PHP_VERSION, '8.0.0', '>='),
  'info' => PHP_VERSION,
];
$checks[] = [
  'label' => 'pdo_mysql',
  'ok' => extension_loaded('pdo_mysql'),
  'info' => extension_loaded('pdo_mysql') ? 'loaded' : 'MISSING — enable extension=pdo_mysql in php.ini and restart Apache',
];
$checks[] = [
  'label' => 'pdo_sqlite',
  'ok' => extension_loaded('pdo_sqlite'),
  'info' => extension_loaded('pdo_sqlite') ? 'loaded' : 'MISSING — enable extension=pdo_sqlite in php.ini and restart Apache',
];

$dataDir = __DIR__ . '/data';
$writable = is_dir($dataDir) && is_writable($dataDir);
$checks[] = [
  'label' => 'data/ writable',
  'ok' => $writable,
  'info' => $writable ? $dataDir : 'Create data/ and allow write (IIS/XAMPP user)',
];

foreach ($checks as $c) {
  $cls = $c['ok'] ? 'ok' : 'bad';
  $mark = $c['ok'] ? 'OK' : 'FAIL';
  echo "<div class=\"box\"><strong class=\"$cls\">[$mark]</strong> {$c['label']}<br><span style=\"opacity:.8;font-size:13px\">{$c['info']}</span></div>";
}

echo '<h2 style="margin-top:2rem;font-size:1rem">MySQL connection test</h2>';
$mysql = $config['mysql'];
if (empty($mysql['enabled'])) {
  echo '<div class="box">MySQL disabled in config.php — SQLite only.</div>';
} elseif (!extension_loaded('pdo_mysql')) {
  echo '<div class="box bad">Cannot test — pdo_mysql missing.</div>';
} else {
  try {
    $dsn = sprintf('mysql:host=%s;port=%d;dbname=%s;charset=%s',
      $mysql['host'], (int)$mysql['port'], $mysql['dbname'], $mysql['charset']);
    $pdo = new PDO($dsn, $mysql['user'], $mysql['pass'], [
      PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
    ]);
    echo '<div class="box ok"><strong>[OK]</strong> Connected to MySQL database <code>' . htmlspecialchars($mysql['dbname']) . '</code></div>';
  } catch (Throwable $e) {
    echo '<div class="box bad"><strong>[FAIL]</strong> ' . htmlspecialchars($e->getMessage()) . '</div>';
    echo '<div class="box"><strong>Fix in phpMyAdmin / MySQL:</strong><pre>';
    echo "CREATE DATABASE IF NOT EXISTS `{$mysql['dbname']}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;\n";
    echo "CREATE USER IF NOT EXISTS '{$mysql['user']}'@'localhost' IDENTIFIED BY '***';\n";
    echo "GRANT ALL PRIVILEGES ON `{$mysql['dbname']}`.* TO '{$mysql['user']}'@'localhost';\n";
    echo "FLUSH PRIVILEGES;\n";
    echo "</pre>";
    echo 'Or set <code>mysql.enabled => false</code> in config.php to use SQLite only.</div>';
  }
}

echo '<h2 style="margin-top:2rem;font-size:1rem">SQLite test</h2>';
if (!extension_loaded('pdo_sqlite')) {
  echo '<div class="box bad">pdo_sqlite not loaded.</div>';
} else {
  try {
    if (!is_dir($dataDir)) mkdir($dataDir, 0750, true);
    $path = $dataDir . '/vaynix.db';
    $pdo = new PDO('sqlite:' . $path);
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $pdo->exec('CREATE TABLE IF NOT EXISTS _setup_test (id INTEGER)');
    $pdo->exec('DROP TABLE IF EXISTS _setup_test');
    echo '<div class="box ok"><strong>[OK]</strong> SQLite works at <code>' . htmlspecialchars($path) . '</code></div>';
  } catch (Throwable $e) {
    echo '<div class="box bad"><strong>[FAIL]</strong> ' . htmlspecialchars($e->getMessage()) . '</div>';
  }
}

echo '<p style="margin-top:2rem;opacity:.6;font-size:13px">Delete <code>setup.php</code> when everything is green.</p>';
?>
</body>
</html>

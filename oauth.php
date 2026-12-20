<?php
declare(strict_types=1);
require_once __DIR__ . '/db.php';
vaynix_security_headers();
vaynix_session_start();

$provider = strtolower(trim((string)($_GET['provider'] ?? '')));
if (!in_array($provider, ['google', 'discord'], true)) {
  http_response_code(400);
  echo 'Invalid provider';
  exit;
}

// Start flow: /oauth.php?provider=google&intent=login|link
if (!isset($_GET['code']) && !isset($_GET['error'])) {
  $intent = (string)($_GET['intent'] ?? 'login');
  if ($intent === 'link') {
    $user = vaynix_current_user();
    if (!$user) {
      header('Location: login.php');
      exit;
    }
  }
  $res = vaynix_oauth_authorize_url($provider, $intent);
  if (!$res['ok']) {
    $target = $intent === 'link' ? 'account.php?tab=settings&oauth_error=' : 'login.php?error=';
    header('Location: ' . $target . urlencode($res['error'] ?? 'OAuth error'));
    exit;
  }
  header('Location: ' . $res['url']);
  exit;
}

// Provider error
if (!empty($_GET['error'])) {
  $msg = (string)($_GET['error_description'] ?? $_GET['error']);
  $intent = (string)($_SESSION['oauth_intent'] ?? 'login');
  $target = $intent === 'link' ? 'account.php?tab=settings&oauth_error=' : 'login.php?error=';
  header('Location: ' . $target . urlencode($msg));
  exit;
}

// Callback
$state = (string)($_GET['state'] ?? '');
$sessState = (string)($_SESSION['oauth_state'] ?? '');
$sessProvider = (string)($_SESSION['oauth_provider'] ?? '');
$intent = (string)($_SESSION['oauth_intent'] ?? 'login');
unset($_SESSION['oauth_state'], $_SESSION['oauth_provider'], $_SESSION['oauth_intent']);

if ($state === '' || !hash_equals($sessState, $state) || $sessProvider !== $provider) {
  header('Location: login.php?error=' . urlencode('Invalid OAuth state. Try again.'));
  exit;
}

$code = (string)($_GET['code'] ?? '');
if ($code === '') {
  header('Location: login.php?error=' . urlencode('Missing authorization code'));
  exit;
}

$identity = vaynix_oauth_exchange($provider, $code);
if (empty($identity['ok'])) {
  $target = $intent === 'link' ? 'account.php?tab=settings&oauth_error=' : 'login.php?error=';
  header('Location: ' . $target . urlencode($identity['error'] ?? 'OAuth failed'));
  exit;
}

if ($intent === 'link') {
  $user = vaynix_current_user();
  if (!$user) {
    header('Location: login.php');
    exit;
  }
  $res = vaynix_link_oauth((int)$user['id'], $identity);
  if (!$res['ok']) {
    header('Location: account.php?tab=settings&oauth_error=' . urlencode($res['error'] ?? 'Link failed'));
    exit;
  }
  header('Location: account.php?tab=settings&oauth_ok=' . urlencode(ucfirst($provider) . ' connected'));
  exit;
}

// Login / register
$res = vaynix_login_or_register_oauth($identity);
if (!$res['ok']) {
  header('Location: login.php?error=' . urlencode($res['error'] ?? 'Login failed'));
  exit;
}
header('Location: account.php');
exit;

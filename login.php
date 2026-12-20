<?php
declare(strict_types=1);
require_once __DIR__ . '/db.php';
vaynix_security_headers();
vaynix_session_start();
$brand = vaynix_cfg('app.brand') ?: 'vaynix.gg';
$error = isset($_GET['error']) ? (string)$_GET['error'] : '';

if (vaynix_current_user()) {
  header('Location: account.php');
  exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
  if (!vaynix_csrf_verify()) {
    $error = 'Invalid security token. Please refresh and try again.';
  } elseif (!vaynix_rate_limit('login', 12, 60)) {
    $error = 'Too many attempts. Please wait a minute and try again.';
  } else {
    $action = (string)($_POST['action'] ?? 'email');
    if ($action === 'google' || $action === 'discord') {
      $res = vaynix_login_oauth($action);
      if ($res['ok'] && !empty($res['redirect'])) {
        header('Location: ' . $res['redirect']);
        exit;
      }
      $error = $res['error'] ?? 'OAuth failed.';
    } else {
      $email    = trim((string)($_POST['email'] ?? ''));
      $password = (string)($_POST['password'] ?? '');
      $res = vaynix_login_email($email, $password);
      if ($res['ok']) {
        vaynix_login_user($res['user']);
        header('Location: account.php');
        exit;
      }
      $error = $res['error'] ?? 'Login failed.';
    }
  }
}
$hadEmail = $_SERVER['REQUEST_METHOD'] === 'POST' && trim((string)($_POST['email'] ?? '')) !== '';
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Login — <?= htmlspecialchars($brand) ?></title>
  <link rel="icon" href="logo.png" />
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet" />
  <style>
    *, *::before, *::after { box-sizing: border-box; }
    html, body { height: 100%; }
    body {
      margin: 0;
      font-family: Inter, system-ui, -apple-system, "Segoe UI", sans-serif;
      background: #090909;
      color: #fff;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 16px;
      -webkit-font-smoothing: antialiased;
    }
    .card {
      width: 100%;
      max-width: 358px;
      background: #131313;
      border: 1px solid #1e1e1e;
      border-radius: 24px;
      padding: 22px 23px 26px;
      animation: cardIn .45s cubic-bezier(.2,.8,.2,1) both;
    }
    @keyframes cardIn { from { opacity: 0; transform: translateY(10px) scale(.985); } to { opacity: 1; transform: none; } }

    .logo { display: block; height: 40px; width: auto; margin: 4px 0 22px; }
    h1 { margin: 0; font-size: 17px; font-weight: 600; letter-spacing: -.01em; color: #fff; }
    .sub { margin: 9px 0 17px; font-size: 12px; line-height: 1.5; color: #a3a3a8; }

    .error {
      margin-bottom: 14px; padding: 9px 12px; border-radius: 12px;
      background: rgba(239,68,68,.1); border: 1px solid rgba(239,68,68,.25);
      font-size: 12px; color: #fca5a5;
    }

    label { display: block; font-size: 12.5px; font-weight: 500; color: #fff; margin: 0 0 8px 2px; }
    .field { position: relative; }
    .field svg {
      position: absolute; left: 10px; top: 50%; transform: translateY(-50%);
      width: 20px; height: 20px; color: #4d4d52; pointer-events: none;
    }
    .field input {
      width: 100%; height: 38px;
      background: #0c0c0c; border: 1px solid transparent; border-radius: 12px;
      padding: 0 12px 0 37px;
      font: inherit; font-size: 12px; color: #fff;
      transition: border-color .2s, box-shadow .2s;
    }
    .field input::placeholder { color: #75757a; }
    .field input:focus { outline: none; border-color: #3d2848; box-shadow: 0 0 0 3px rgba(139,75,170,.1); }
    .field input:-webkit-autofill {
      -webkit-text-fill-color: #fff; -webkit-box-shadow: 0 0 0 40px #0c0c0c inset; caret-color: #fff;
    }

    /* password reveal animation */
    .reveal {
      display: grid;
      grid-template-rows: 0fr;
      opacity: 0;
      transform: translateY(-6px);
      transition: grid-template-rows .45s cubic-bezier(.22,1,.36,1),
                  opacity .35s ease .05s,
                  transform .45s cubic-bezier(.22,1,.36,1),
                  margin-top .45s cubic-bezier(.22,1,.36,1);
      margin-top: 0;
    }
    .reveal > .inner { overflow: hidden; min-height: 0; }
    .reveal.open { grid-template-rows: 1fr; opacity: 1; transform: none; margin-top: 12px; }
    .reveal .inner > .pad { padding: 2px 1px 3px; }
    noscript + .reveal, .nojs .reveal { grid-template-rows: 1fr; opacity: 1; transform: none; margin-top: 12px; }

    .btn {
      display: flex; align-items: center; justify-content: center; gap: 9px;
      width: 100%; height: 36px;
      font: inherit; font-size: 12.5px; font-weight: 500; color: #fff;
      text-decoration: none; cursor: pointer;
      transition: background .2s, border-color .2s, transform .1s;
    }
    .btn:active { transform: scale(.992); }
    .btn-main {
      background: #3b2644; border: 1px solid #5c3a6c; border-radius: 999px;
      margin-top: 12px;
    }
    .btn-main:hover { background: #452c50; border-color: #6e447f; }
    .btn-oauth { background: #101010; border: 1px solid #1d1d1d; border-radius: 12px; height: 37px; margin-bottom: 11px; }
    .btn-oauth:hover { background: #171717; border-color: #2a2a2a; }
    .btn-oauth svg { width: 15px; height: 15px; flex: none; }

    .or {
      display: flex; align-items: center; gap: 12px;
      margin: 17px 0 17px; font-size: 9px; font-weight: 600; letter-spacing: .1em; color: #85858a;
    }
    .or::before, .or::after { content: ""; flex: 1; height: 1px; background: #1e1e1e; }

    .links { text-align: center; font-size: 12px; color: #d4d4d8; line-height: 1; margin-top: 19px; }
    .links p { margin: 0 0 15px; }
    .links p:last-child { margin-bottom: 0; }
    .links a { color: #c8a3e8; text-decoration: none; transition: color .15s; }
    .links a:hover { color: #e0c4f7; }
  </style>
</head>
<body>
  <noscript><style>.reveal { grid-template-rows: 1fr !important; opacity: 1 !important; transform: none !important; margin-top: 12px !important; }</style></noscript>
  <div class="card">
    <img src="assets/logo.png" alt="vaynix" width="32" height="32" class="w-8 h-8 rounded-lg object-contain group-hover:scale-105 transition-transform">

    <h1>Log in to your account</h1>
    <p class="sub">Access your profile, links, and premium settings with the same account everywhere.</p>

    <?php if ($error): ?>
      <div class="error"><?= htmlspecialchars($error) ?></div>
    <?php endif; ?>

    <form method="post" id="loginForm" autocomplete="on" novalidate>
      <?= vaynix_csrf_field() ?>
      <input type="hidden" name="action" value="email" />

      <label for="email">Email</label>
      <div class="field">
        <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M20 4H8a2 2 0 0 0-2 2v1H4a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-1h2a2 2 0 0 0 2-2V6a2 2 0 0 0-2-2zM16 18H4V9.6l6 3.9 6-3.9V18zm-6-6.2L4 8h12l-6 3.8zM20 15h-2V9a2 2 0 0 0-2-2H8V6h12v9z"/></svg>
        <input id="email" name="email" type="email" autocomplete="email" inputmode="email"
               value="<?= htmlspecialchars((string)($_POST['email'] ?? '')) ?>"
               placeholder="Your email address" />
      </div>

      <div class="reveal<?= $hadEmail ? ' open' : '' ?>" id="pwWrap" aria-hidden="<?= $hadEmail ? 'false' : 'true' ?>">
        <div class="inner"><div class="pad">
          <label for="password">Password</label>
          <div class="field">
            <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M18 8h-1V6a5 5 0 0 0-10 0v2H6a2 2 0 0 0-2 2v10a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V10a2 2 0 0 0-2-2zM9 6a3 3 0 0 1 6 0v2H9V6zm9 14H6V10h12v10z"/></svg>
            <input id="password" name="password" type="password" minlength="4"
                   autocomplete="current-password" placeholder="Your password"
                   <?= $hadEmail ? '' : 'tabindex="-1"' ?> />
          </div>
        </div></div>
      </div>

      <button type="submit" class="btn btn-main">Log in</button>
    </form>

    <div class="or">OR</div>

    <a class="btn btn-oauth" href="oauth.php?provider=google&amp;intent=login">
      <svg viewBox="0 0 48 48" aria-hidden="true"><path fill="#EA4335" d="M24 9.5c3.5 0 6.6 1.2 9.1 3.6l6.8-6.8C35.8 2.4 30.3 0 24 0 14.6 0 6.5 5.4 2.6 13.2l7.9 6.1C12.4 13.5 17.7 9.5 24 9.5z"/><path fill="#4285F4" d="M46.5 24.5c0-1.6-.1-3.1-.4-4.5H24v9h12.7c-.6 3-2.3 5.5-4.8 7.2l7.5 5.8c4.4-4.1 7.1-10.1 7.1-17.5z"/><path fill="#FBBC05" d="M10.5 28.7A14.5 14.5 0 0 1 9.5 24c0-1.6.3-3.2.8-4.7l-7.9-6.1A24 24 0 0 0 0 24c0 3.9.9 7.5 2.6 10.8l7.9-6.1z"/><path fill="#34A853" d="M24 48c6.5 0 11.9-2.1 15.9-5.8l-7.5-5.8c-2.1 1.4-4.9 2.3-8.4 2.3-6.3 0-11.6-4-13.5-9.8l-7.9 6.1C6.5 42.6 14.6 48 24 48z"/></svg>
      Continue with Google
    </a>
    <a class="btn btn-oauth" href="oauth.php?provider=discord&amp;intent=login" style="margin-bottom:0">
      <svg viewBox="0 0 24 24" fill="#fff" aria-hidden="true"><path d="M20.317 4.37a19.79 19.79 0 0 0-4.885-1.515.074.074 0 0 0-.079.037c-.21.375-.444.864-.608 1.25a18.27 18.27 0 0 0-5.487 0 12.64 12.64 0 0 0-.617-1.25.077.077 0 0 0-.079-.037A19.74 19.74 0 0 0 3.677 4.37a.07.07 0 0 0-.032.027C.533 9.046-.32 13.58.099 18.057a.082.082 0 0 0 .031.057 19.9 19.9 0 0 0 5.993 3.03.078.078 0 0 0 .084-.028 14.09 14.09 0 0 0 1.226-1.994.076.076 0 0 0-.041-.106 13.1 13.1 0 0 1-1.872-.892.077.077 0 0 1-.008-.128 10.2 10.2 0 0 0 .372-.292.074.074 0 0 1 .077-.01c3.928 1.793 8.18 1.793 12.062 0a.074.074 0 0 1 .078.01c.12.098.246.198.373.292a.077.077 0 0 1-.006.127 12.3 12.3 0 0 1-1.873.892.077.077 0 0 0-.041.107c.36.698.772 1.362 1.225 1.993a.076.076 0 0 0 .084.028 19.84 19.84 0 0 0 6.002-3.03.077.077 0 0 0 .032-.054c.5-5.177-.838-9.674-3.549-13.66a.061.061 0 0 0-.031-.03zM8.02 15.33c-1.183 0-2.157-1.085-2.157-2.419 0-1.333.956-2.419 2.157-2.419 1.21 0 2.176 1.095 2.157 2.42 0 1.333-.956 2.418-2.157 2.418zm7.975 0c-1.183 0-2.157-1.085-2.157-2.419 0-1.333.955-2.419 2.157-2.419 1.21 0 2.176 1.095 2.157 2.42 0 1.333-.946 2.418-2.157 2.418z"/></svg>
      Continue with Discord
    </a>

    <div class="links">
      <p>Lost account access? <a href="recover.php">Recover account</a></p>
      <p>Are you new to <?= htmlspecialchars($brand) ?>? <a href="register.php">Create an account</a></p>
    </div>
  </div>

  <script>
  (function () {
    var form = document.getElementById('loginForm');
    var email = document.getElementById('email');
    var pass = document.getElementById('password');
    var wrap = document.getElementById('pwWrap');
    var re = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

    function setOpen(open) {
      if (wrap.classList.contains('open') === open) return;
      wrap.classList.toggle('open', open);
      wrap.setAttribute('aria-hidden', open ? 'false' : 'true');
      pass.tabIndex = open ? 0 : -1;
    }

    function check() { setOpen(re.test(email.value.trim())); }

    email.addEventListener('input', check);
    email.addEventListener('change', check);
    email.addEventListener('keydown', function (e) {
      if (e.key === 'Enter' && re.test(email.value.trim()) && !pass.value) {
        e.preventDefault();
        setOpen(true);
        setTimeout(function () { pass.focus(); }, 280);
      }
    });

    form.addEventListener('submit', function (e) {
      if (!re.test(email.value.trim())) {
        e.preventDefault();
        email.focus();
        return;
      }
      if (!wrap.classList.contains('open')) {
        e.preventDefault();
        setOpen(true);
        setTimeout(function () { pass.focus(); }, 280);
        return;
      }
      if (pass.value.length < 4) {
        e.preventDefault();
        pass.focus();
      }
    });

    /* browser autofill can fill the email without an input event */
    setTimeout(check, 150);
    setTimeout(check, 600);
    check();
  })();
  </script>
</body>
</html>
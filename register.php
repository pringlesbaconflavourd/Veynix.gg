<?php
declare(strict_types=1);
require_once __DIR__ . '/db.php';
vaynix_security_headers();
vaynix_session_start();
$brand = vaynix_cfg('app.brand') ?: 'vaynix.gg';
$error = '';
$username = '';
$step = 1;

if (vaynix_current_user()) {
  header('Location: account.php');
  exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
  if (!vaynix_csrf_verify()) {
    $error = 'Invalid security token. Please refresh and try again.';
  } elseif (!vaynix_rate_limit('register', 8, 120)) {
    $error = 'Too many attempts. Please wait a bit and try again.';
  } else {
    $step = (int)($_POST['step'] ?? 1);
    if ($step === 1) {
      $username = preg_replace('/[^a-z0-9._-]/i', '', strtolower(trim((string)($_POST['username'] ?? ''))));
      if (strlen($username) < 2) {
        $error = 'Username must be at least 2 characters.';
        $step = 1;
      } elseif (vaynix_user_by_username($username)) {
        $error = 'This username is already taken.';
        $step = 1;
      } else {
        $step = 2;
      }
    } elseif ($step === 2) {
      $username = preg_replace('/[^a-z0-9._-]/i', '', strtolower(trim((string)($_POST['username'] ?? ''))));
      $email    = trim((string)($_POST['email'] ?? ''));
      $password = (string)($_POST['pass'] ?? '');
      $res = vaynix_register($username, $email, $password);
      if ($res['ok']) {
        vaynix_login_user($res['user']);
        header('Location: account.php');
        exit;
      }
      $error = $res['error'] ?? 'Registration failed.';
      $step = 2;
    }
  }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Sign Up — <?= htmlspecialchars($brand) ?></title>
  <link rel="icon" href="assets/logo.png" />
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
    .step { animation: stepIn .4s cubic-bezier(.22,1,.36,1) both; }
    @keyframes stepIn { from { opacity: 0; transform: translateX(14px); } to { opacity: 1; transform: none; } }

    .logo { display: block; height: 40px; width: auto; margin: 4px 0 22px; }
    h1 { margin: 0; font-size: 17px; font-weight: 600; letter-spacing: -.01em; color: #fff; }
    .sub { margin: 9px 0 17px; font-size: 12px; line-height: 1.5; color: #a3a3a8; }
    .sub b { font-weight: 500; color: #c8a3e8; }

    .error {
      margin-bottom: 14px; padding: 9px 12px; border-radius: 12px;
      background: rgba(239,68,68,.1); border: 1px solid rgba(239,68,68,.25);
      font-size: 12px; color: #fca5a5;
    }

    label { display: block; font-size: 12.5px; font-weight: 500; color: #fff; margin: 0 0 8px 2px; }
    .field { position: relative; margin-bottom: 12px; }
    .field svg {
      position: absolute; left: 10px; top: 50%; transform: translateY(-50%);
      width: 20px; height: 20px; color: #5a5a5f; pointer-events: none;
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
    .hint { margin: -4px 0 12px 2px; font-size: 11px; color: #75757a; }

    .btn {
      display: flex; align-items: center; justify-content: center;
      width: 100%; height: 36px;
      font: inherit; font-size: 12.5px; font-weight: 500; color: #fff;
      cursor: pointer;
      transition: background .2s, border-color .2s, color .2s, transform .1s;
    }
    .btn:active { transform: scale(.992); }
    .btn-main {
      background: #3b2644; border: 1px solid #5c3a6c; border-radius: 999px;
      margin-top: 4px;
    }
    .btn-main:hover { background: #452c50; border-color: #6e447f; }
    .btn-main:disabled {
      background: #2f1f36; border-color: #46304f; color: #b9b3bf; cursor: default; transform: none;
    }

    .links { text-align: center; font-size: 12px; color: #d4d4d8; line-height: 1; margin-top: 19px; }
    .links a { color: #c8a3e8; text-decoration: none; transition: color .15s; }
    .links a:hover { color: #e0c4f7; }
  </style>
</head>
<body>
  <div class="card">
    <img class="logo" src="assets/logo.png" alt="<?= htmlspecialchars($brand) ?>" />

    <?php if ($step === 1): ?>
      <div class="step">
        <h1>Create your account</h1>
        <p class="sub">Build your profile, share your links, and customize everything in one place.</p>

        <?php if ($error): ?><div class="error"><?= htmlspecialchars($error) ?></div><?php endif; ?>

        <form method="post" id="regForm" autocomplete="off">
          <?= vaynix_csrf_field() ?>
          <input type="hidden" name="step" value="1" />

          <label for="username">Username</label>
          <div class="field">
            <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M12 12a4.5 4.5 0 1 0 0-9 4.5 4.5 0 0 0 0 9zm0 2c-3.6 0-8 1.8-8 5v2h16v-2c0-3.2-4.4-5-8-5z"/></svg>
            <input id="username" name="username" type="text" required maxlength="32"
                   pattern="[a-zA-Z0-9._\-]{2,32}" autocapitalize="off" spellcheck="false"
                   value="<?= htmlspecialchars($username) ?>"
                   placeholder="<?= htmlspecialchars($brand) ?>/username" />
          </div>

          <button type="submit" class="btn btn-main" id="contBtn">Continue</button>
        </form>
      </div>
    <?php else: ?>
      <div class="step">
        <h1>Almost there</h1>
        <p class="sub">Finish creating <b><?= htmlspecialchars($brand) ?>/<?= htmlspecialchars($username) ?></b></p>

        <?php if ($error): ?><div class="error"><?= htmlspecialchars($error) ?></div><?php endif; ?>

        <form method="post" id="regForm">
          <?= vaynix_csrf_field() ?>
          <input type="hidden" name="step" value="2" />
          <input type="hidden" name="username" value="<?= htmlspecialchars($username) ?>" />

          <label for="email">Email</label>
          <div class="field">
            <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M20 4H8a2 2 0 0 0-2 2v1H4a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-1h2a2 2 0 0 0 2-2V6a2 2 0 0 0-2-2zM16 18H4V9.6l6 3.9 6-3.9V18zm-6-6.2L4 8h12l-6 3.8zM20 15h-2V9a2 2 0 0 0-2-2H8V6h12v9z"/></svg>
            <input id="email" name="email" type="email" required autocomplete="email"
                   value="<?= htmlspecialchars((string)($_POST['email'] ?? '')) ?>"
                   placeholder="Your email address" />
          </div>

          <label for="pass">Password</label>
          <div class="field">
            <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M18 8h-1V6a5 5 0 0 0-10 0v2H6a2 2 0 0 0-2 2v10a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V10a2 2 0 0 0-2-2zM9 6a3 3 0 0 1 6 0v2H9V6zm9 14H6V10h12v10z"/></svg>
            <input id="pass" name="pass" type="password" required minlength="8" autocomplete="new-password"
                   placeholder="Your password" />
          </div>
          <p class="hint">At least 8 characters, one letter and one number</p>

          <button type="submit" class="btn btn-main" id="contBtn">Create account</button>
        </form>
      </div>
    <?php endif; ?>

    <p class="links">
      Already have an account? <a href="login.php">Sign In</a>
    </p>
  </div>

  <script>
  (function () {
    var btn = document.getElementById('contBtn');
    var user = document.getElementById('username');
    if (!btn || !user) return;
    function sync() {
      var clean = user.value.replace(/[^a-z0-9._-]/gi, '');
      if (clean !== user.value) user.value = clean;
      btn.disabled = clean.length < 2;
    }
    user.addEventListener('input', sync);
    sync();
  })();
  </script>
</body>
</html>
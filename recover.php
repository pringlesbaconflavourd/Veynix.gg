<?php
declare(strict_types=1);
$brand = 'vaynix.gg';
$done = isset($_GET['done']);
?>
<!DOCTYPE html>
<html lang="en" class="dark">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Recover account — <?= htmlspecialchars($brand) ?></title>
  <script src="https://cdn.tailwindcss.com"></script>
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap" rel="stylesheet" />
  <style>
    body {
      font-family: Inter, system-ui, sans-serif;
      background: #0a0a0b;
      margin: 0;
    }
    .top-bar {
      height: 3px;
      background: linear-gradient(90deg, #4c1d95 0%, #6d28d9 50%, #3b0764 100%);
    }
    .card {
      background: #111113;
      border: 1px solid #1e1e22;
    }
    .opt {
      background: #141417;
      border: 1px solid #222227;
      transition: background .15s, border-color .15s;
    }
    .opt:hover {
      background: #1a1a1f;
      border-color: #2f2f38;
    }
    .logo {
      width: 44px;
      height: 44px;
      object-fit: contain;
      display: block;
    }
  </style>
</head>
<body class="min-h-screen flex flex-col">
  <div class="top-bar w-full"></div>

  <div class="flex-1 flex items-center justify-center p-4">
    <div class="w-full max-w-[440px] card rounded-2xl px-8 py-9 shadow-2xl shadow-black/60">
      <div class="mb-5">
        <img class="logo" src="assets/logo.png" alt="<?= htmlspecialchars($brand) ?>" />
      </div>

      <?php if ($done): ?>
        <h1 class="text-[22px] font-bold text-white tracking-tight">Check your inbox</h1>
        <p class="text-[13.5px] text-[#8e8e98] mt-1.5 leading-relaxed mb-6">
          If an account exists for that option, we sent recovery instructions. You can close this window.
        </p>
        <a href="login.php" class="block w-full py-2.5 rounded-xl bg-[#6d28d9] hover:brightness-110 text-sm font-semibold text-white text-center transition-all">
          Back to Login
        </a>
      <?php else: ?>
        <h1 class="text-[22px] font-bold text-white tracking-tight">Recover your account</h1>
        <p class="text-[13.5px] text-[#8e8e98] mt-1.5 leading-relaxed mb-6">
          Experiencing trouble logging in? Select an issue below to start the recovery process.
        </p>

        <div class="space-y-2.5">
          <?php
          $options = [
            ['Forgot password', 'key', 'reset.php'],
            ['Lost access to email', 'mail', 'start.php?type=lost_email_access'],
            ['Lost 2FA device', 'lock', 'start.php?type=lost_2fa_device'],
            ['Lost recovery codes', 'codes', 'start.php?type=lost_recovery_codes'],
            ['Lost both email and 2FA', 'user', 'start.php?type=lost_email_and_2fa'],
            ['Forgot email', 'help', 'start.php?type=forgot_email'],
            ['My account was hacked', 'shield', 'start.php?type=compromised_account'],
          ];
          foreach ($options as $opt):
          ?>
          <a href="<?= htmlspecialchars($opt[2]) ?>" class="opt flex items-center gap-3.5 w-full px-4 py-3 rounded-xl text-[13.5px] font-medium text-[#e4e4e7]">
            <span class="w-6 h-6 rounded-md bg-[#1c1c21] flex items-center justify-center text-[#9ca3af] shrink-0">
              <?php if ($opt[1] === 'key'): ?>
                <svg class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                  <circle cx="7.5" cy="15.5" r="5.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/>
                </svg>
              <?php elseif ($opt[1] === 'mail'): ?>
                <svg class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                  <rect width="20" height="16" x="2" y="4" rx="2"/><path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7"/>
                </svg>
              <?php elseif ($opt[1] === 'lock'): ?>
                <svg class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                  <rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>
                </svg>
              <?php elseif ($opt[1] === 'codes'): ?>
                <svg class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                  <rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/><circle cx="12" cy="16" r="1"/>
                </svg>
              <?php elseif ($opt[1] === 'user'): ?>
                <svg class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                  <path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/>
                </svg>
              <?php elseif ($opt[1] === 'help'): ?>
                <svg class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                  <circle cx="12" cy="12" r="10"/><path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3"/><path d="M12 17h.01"/>
                </svg>
              <?php else: ?>
                <svg class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                  <path d="M12 10a2 2 0 0 0-2 2c0 1.02-.1 2.51-.26 4"/><path d="M14 13.12c0 2.38 0 6.38-1 8.88"/><path d="M17.29 21.02c.12-.6.43-2.3.5-3.02"/><path d="M2 12a10 10 0 0 1 18-6"/><path d="M2 16h.01"/><path d="M21.8 16c.2-2 .131-5.354 0-6"/><path d="M9 6.8a6 6 0 0 1 9 5.2c0 .47 0 1.17-.02 2"/>
                </svg>
              <?php endif; ?>
            </span>
            <span><?= htmlspecialchars($opt[0]) ?></span>
          </a>
          <?php endforeach; ?>
        </div>
      <?php endif; ?>
    </div>
  </div>
</body>
</html>
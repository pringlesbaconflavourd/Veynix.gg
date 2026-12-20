<?php
declare(strict_types=1);
$brand = 'vaynix.gg';

$allowedTypes = [
    'lost_email_access',
    'lost_2fa_device',
    'lost_recovery_codes',
    'lost_email_and_2fa',
    'forgot_email',
    'compromised_account',
];

$type = (string)($_GET['type'] ?? 'lost_email_access');
if (!in_array($type, $allowedTypes, true)) {
    $type = 'lost_email_access';
}

$identifier = '';
$submitted = false;
$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $identifier = trim((string)($_POST['identifier'] ?? ''));
    if ($identifier === '') {
        $error = 'Please enter your username or email.';
    } else {
        $submitted = true;
    }
}
?>
<!DOCTYPE html>
<html lang="en" class="dark">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Verify ownership — <?= htmlspecialchars($brand) ?></title>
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
    .field-box {
      background: #141417;
      border: 1px solid #222227;
      transition: border-color .15s, background .15s;
    }
    .field-box:focus-within {
      border-color: #6d28d9;
      background: #16161a;
    }
    .hint-box {
      background: #141417;
      border: 1px solid #1f1f24;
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

      <?php if ($submitted): ?>
        <h1 class="text-[22px] font-bold text-white tracking-tight">Verification started</h1>
        <p class="text-[13.5px] text-[#8e8e98] mt-1.5 leading-relaxed mb-6">
          We recorded your recovery request for <span class="text-zinc-200 font-medium"><?= htmlspecialchars($identifier) ?></span>. Follow the next steps or return to login.
        </p>
        <a href="login.php" class="block w-full py-2.5 rounded-xl bg-[#4c2873] hover:bg-[#5a3088] text-sm font-semibold text-white text-center transition-colors">
          Back to Login
        </a>
      <?php else: ?>
        <h1 class="text-[22px] font-bold text-white tracking-tight">Verify ownership</h1>
        <p class="text-[13.5px] text-[#8e8e98] mt-1.5 leading-relaxed mb-6">
          Provide the username or email of the account you're trying to recover.
        </p>

        <?php if ($error !== ''): ?>
          <div class="mb-4 px-3.5 py-2.5 rounded-xl bg-red-500/10 border border-red-500/30 text-[12.5px] text-red-300">
            <?= htmlspecialchars($error) ?>
          </div>
        <?php endif; ?>

        <form method="post" action="start.php?type=<?= htmlspecialchars($type) ?>" class="space-y-4">
          <div>
            <label for="identifier" class="block text-[13px] font-semibold text-[#e4e4e7] mb-2">
              Username or email
            </label>
            <div class="field-box flex items-center gap-3 w-full px-3.5 py-3 rounded-xl">
              <span class="text-[#71717a] shrink-0">
                <svg class="w-4 h-4" viewBox="0 0 24 24" fill="currentColor">
                  <path d="M12 12a4.5 4.5 0 1 0-4.5-4.5A4.5 4.5 0 0 0 12 12zm0 2c-4.42 0-8 2.24-8 5v1h16v-1c0-2.76-3.58-5-8-5z"/>
                </svg>
              </span>
              <input
                id="identifier"
                name="identifier"
                type="text"
                autocomplete="username"
                autocorrect="off"
                placeholder="Enter your username or email"
                value="<?= htmlspecialchars($identifier) ?>"
                class="w-full bg-transparent text-[13.5px] text-white placeholder-[#6b6b76] focus:outline-none"
                required
              />
            </div>
          </div>

          <div class="hint-box rounded-xl px-4 py-3 text-[12.5px] text-[#8e8e98] leading-snug">
            Use a device and location where you usually sign in, like home. Avoid VPNs or proxies.
          </div>

          <button
            type="submit"
            class="w-full py-2.5 rounded-xl bg-[#4c2873] hover:bg-[#5a3088] active:scale-[0.99] text-[13.5px] font-semibold text-white transition-all cursor-pointer"
          >
            Continue
          </button>
        </form>
      <?php endif; ?>
    </div>
  </div>
</body>
</html>
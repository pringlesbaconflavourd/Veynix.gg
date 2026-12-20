<?php
declare(strict_types=1);
$brand = 'vaynix.gg';
$email = '';
$sent = false;
$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $email = trim((string)($_POST['email'] ?? ''));
    if ($email === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $error = 'Please enter a valid email address.';
    } else {
        $sent = true;
    }
}
?>
<!DOCTYPE html>
<html lang="en" class="dark">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Reset password — <?= htmlspecialchars($brand) ?></title>
  <script src="https://cdn.tailwindcss.com"></script>
  <link href="https://fonts.googleapis.com/css2?family=Onest:wght@300;400;500;600;700&display=swap" rel="stylesheet" />
  <style>
    body {
      font-family: 'Onest', Inter, system-ui, sans-serif;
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
    .input-box {
      background: #141417;
      border: 1px solid #222227;
      transition: border-color .15s, background .15s;
    }
    .input-box:focus-within {
      border-color: #6d28d9;
      background: #16161a;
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
    <div class="w-full max-w-[420px] card rounded-2xl px-8 py-9 shadow-2xl shadow-black/60">
      <div class="mb-5">
        <img class="logo" src="assets/logo.png" alt="<?= htmlspecialchars($brand) ?>" />
      </div>

      <?php if ($sent): ?>
        <h1 class="text-[22px] font-bold text-white tracking-tight">Check your inbox</h1>
        <p class="text-[13.5px] text-[#8e8e98] mt-1.5 leading-relaxed mb-6">
          If an account is linked with <span class="text-zinc-200 font-medium"><?= htmlspecialchars($email) ?></span>, we will send a reset link.
        </p>
        <a href="login.php" class="block w-full py-2.5 rounded-xl bg-[#6d28d9] hover:brightness-110 text-sm font-semibold text-white text-center transition-all">
          Back to Login
        </a>
      <?php else: ?>
        <h1 class="text-[22px] font-bold text-white tracking-tight">Reset your password</h1>
        <p class="text-[13.5px] text-[#8e8e98] mt-1.5 leading-relaxed mb-6">
          If an account is linked with your email, we will send a reset link.
        </p>

        <?php if ($error !== ''): ?>
          <div class="mb-4 px-3.5 py-2.5 rounded-xl bg-red-500/10 border border-red-500/30 text-[12.5px] text-red-300">
            <?= htmlspecialchars($error) ?>
          </div>
        <?php endif; ?>

        <form method="post" action="" class="space-y-4">
          <div>
            <label for="email" class="block text-[12.5px] font-medium text-[#c4c4cc] mb-2">Email</label>
            <div class="input-box flex items-center gap-3 w-full px-3.5 py-2.5 rounded-xl">
              <span class="text-[#7c7c86] shrink-0">
                <svg class="w-4 h-4" viewBox="0 0 24 24" fill="currentColor">
                  <path d="M3 21q-.825 0-1.412-.587T1 19V6.5h2V19h16.5v2zm4-4q-.825 0-1.412-.587T5 15V5q0-.825.588-1.412T7 3h14q.825 0 1.413.588T23 5v10q0 .825-.587 1.413T21 17zm7-4.7l7-4.875V5l-7 4.85L7 5v2.425z"></path>
                </svg>
              </span>
              <input
                id="email"
                name="email"
                type="email"
                autocomplete="email"
                autocorrect="off"
                placeholder="example@mail.com"
                value="<?= htmlspecialchars($email) ?>"
                class="w-full bg-transparent text-[13.5px] text-white placeholder-[#5c5c66] focus:outline-none"
                required
              />
            </div>
          </div>

          <button
            type="submit"
            class="w-full py-2.5 rounded-xl bg-[#6d28d9] hover:brightness-110 active:scale-[0.99] text-[13.5px] font-semibold text-white transition-all cursor-pointer"
          >
            Submit
          </button>
        </form>

        <p class="mt-6 text-center text-[12px] text-[#71717a]">
          <a href="login.php" class="text-purple-400 hover:text-purple-300 transition-colors">← Back to Login</a>
        </p>
      <?php endif; ?>
    </div>
  </div>
</body>
</html>
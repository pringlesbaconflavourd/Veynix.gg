<?php
declare(strict_types=1);
require_once __DIR__ . '/db.php';
vaynix_security_headers();
vaynix_session_start();
$brand = 'vaynix.gg';
$year  = (int) date('Y');
$user = vaynix_current_user();
/**
 * Live stats straight from the database.
 * Finds the PDO connection from db.php, then counts from whichever of the
 * usual tables/columns exist. Falls back to vaynix_all_stats() if no DB found.
 */
function vaynix_stats_pdo(): ?PDO {
  foreach (['vaynix_db', 'vaynix_pdo', 'vaynix_get_db', 'vaynix_connect', 'get_db', 'db', 'pdo'] as $fn) {
    if (function_exists($fn)) {
      try { $r = $fn(); if ($r instanceof PDO) return $r; } catch (Throwable $e) {}
    }
  }
  foreach (['pdo', 'db', 'dbh', 'conn', 'DB'] as $g) {
    if (isset($GLOBALS[$g]) && $GLOBALS[$g] instanceof PDO) return $GLOBALS[$g];
  }
  return null;
}

function vaynix_stats_try(PDO $pdo, array $queries, array &$used): ?int {
  foreach ($queries as $q) {
    try {
      $st = $pdo->query($q);
      if ($st) {
        $v = $st->fetchColumn();
        if ($v !== false && $v !== null) { $used[] = $q; return (int) $v; }
      }
    } catch (Throwable $e) { /* table/column missing, try next */ }
  }
  return null;
}

function vaynix_live_stats(): array {
  $pdo = vaynix_stats_pdo();
  $fallback = function_exists('vaynix_all_stats') ? vaynix_all_stats() : [];
  $out = [
    'users' => 0, 'profile_views' => 0, 'file_uploads' => 0, 'subscribers' => 0,
    '_source' => 'fallback', '_used' => [],
  ];
  if (!$pdo) {
    return array_merge($out, array_intersect_key($fallback, $out));
  }
  $used = [];
  $users = vaynix_stats_try($pdo, [
    'SELECT COUNT(*) FROM users', 'SELECT COUNT(*) FROM accounts', 'SELECT COUNT(*) FROM user',
  ], $used);
  $views = vaynix_stats_try($pdo, [
    'SELECT COALESCE(SUM(views),0) FROM users',
    'SELECT COALESCE(SUM(profile_views),0) FROM users',
    'SELECT COALESCE(SUM(view_count),0) FROM users',
    'SELECT COALESCE(SUM(views),0) FROM profiles',
    'SELECT COALESCE(SUM(profile_views),0) FROM profiles',
    'SELECT COALESCE(SUM(view_count),0) FROM profiles',
    'SELECT COUNT(*) FROM profile_views',
    'SELECT COUNT(*) FROM views',
    'SELECT COUNT(*) FROM visits',
  ], $used);
  $files = vaynix_stats_try($pdo, [
    'SELECT COUNT(*) FROM uploads', 'SELECT COUNT(*) FROM files',
    'SELECT COUNT(*) FROM file_uploads', 'SELECT COUNT(*) FROM images',
  ], $used);
  $subs = vaynix_stats_try($pdo, [
    'SELECT COUNT(*) FROM users WHERE is_premium = 1',
    'SELECT COUNT(*) FROM users WHERE premium = 1',
    "SELECT COUNT(*) FROM users WHERE plan IN ('premium','Premium','pro','lifetime')",
    "SELECT COUNT(*) FROM users WHERE LOWER(plan) <> 'free' AND plan IS NOT NULL AND plan <> ''",
    'SELECT COUNT(*) FROM subscriptions', 'SELECT COUNT(*) FROM subscribers',
    'SELECT COUNT(*) FROM premium_users',
  ], $used);

  $out['users']         = $users ?? 0;
  $out['profile_views'] = $views ?? 0;
  $out['file_uploads']  = $files ?? 0;
  $out['subscribers']   = $subs  ?? 0;
  $out['_source']       = 'database';
  $out['_used']         = $used;
  return $out;
}

/**
 * Avatar (pfp) resolver for the nav dropdown.
 * 1) looks at the logged-in user array, 2) looks straight in the DB,
 * 3) looks for an uploaded file on disk. Returns a web path / URL or ''.
 */
function vaynix_avatar_dirs(): array {
  return ['uploads/avatars', 'uploads/avatar', 'uploads/pfp', 'uploads/pfps', 'uploads/profile', 'uploads/profiles',
          'uploads/profile_pictures', 'uploads', 'assets/avatars', 'assets/pfp', 'assets/uploads', 'avatars', 'pfp',
          'storage/avatars', 'storage/uploads', 'public/uploads/avatars'];
}

function vaynix_avatar_from_row($row): string {
  if (!is_array($row)) return '';
  foreach (['avatar', 'avatar_url', 'avatar_path', 'pfp', 'pfp_url', 'profile_picture', 'profile_pic', 'picture', 'image', 'photo'] as $k) {
    if (!empty($row[$k]) && is_string($row[$k])) return trim($row[$k]);
  }
  foreach ($row as $k => $v) {
    if (!is_string($k) || !is_string($v)) continue;
    $v = trim($v);
    if ($v === '' || !preg_match('/(avatar|pfp|profile_?(pic|picture|image|img|photo)|picture|photo|image|icon)/i', $k)) continue;
    if (preg_match('/(banner|background|bg|cover|audio|video|music|decor|border|effect|count|enabled|show|hide|_id$)/i', $k)) continue;
    if (preg_match('#^(https?:)?//#i', $v) || strpos($v, 'data:image/') === 0 || preg_match('#\.(png|jpe?g|gif|webp|avif|svg)(\?.*)?$#i', $v)) return $v;
  }
  return '';
}

function vaynix_avatar_from_db(array $user): string {
  $pdo = vaynix_stats_pdo();
  if (!$pdo) return '';
  $id = $user['id'] ?? null;
  $name = (string) ($user['username'] ?? '');
  $tries = [];
  foreach (['users', 'profiles', 'user_profiles', 'accounts'] as $t) {
    if ($id !== null && $id !== '') {
      $tries[] = ["SELECT * FROM $t WHERE id = ? LIMIT 1", $id];
      $tries[] = ["SELECT * FROM $t WHERE user_id = ? LIMIT 1", $id];
    }
    if ($name !== '') $tries[] = ["SELECT * FROM $t WHERE username = ? LIMIT 1", $name];
  }
  foreach ($tries as [$sql, $param]) {
    try {
      $st = $pdo->prepare($sql);
      $st->execute([$param]);
      $a = vaynix_avatar_from_row($st->fetch(PDO::FETCH_ASSOC) ?: []);
      if ($a !== '') return $a;
    } catch (Throwable $e) { /* table/column missing, try next */ }
  }
  return '';
}

function vaynix_user_avatar(array $user, string $uname): string {
  $a = vaynix_avatar_from_row($user);
  if ($a === '') $a = vaynix_avatar_from_db($user);

  if ($a === '') {
    $imgExt = ['png', 'jpg', 'jpeg', 'gif', 'webp', 'avif'];
    $ids = array_filter([(string) ($user['id'] ?? ''), $uname], 'strlen');
    foreach (vaynix_avatar_dirs() as $dir) {
      foreach ($ids as $name) {
        foreach (['', 'avatar_', 'avatar-', 'pfp_', 'user_'] as $pre) {
          foreach (glob(__DIR__ . '/' . $dir . '/' . $pre . $name . '*.*') ?: [] as $f) {
            if (in_array(strtolower(pathinfo($f, PATHINFO_EXTENSION)), $imgExt, true)) {
              return $dir . '/' . basename($f);
            }
          }
        }
      }
    }
    return '';
  }

  if (preg_match('#^(https?:)?//#i', $a) || strpos($a, 'data:') === 0) return $a;
  $a = ltrim(str_replace('\\', '/', $a), '/');
  if (is_file(__DIR__ . '/' . $a)) return $a;
  $base = basename($a);
  foreach (vaynix_avatar_dirs() as $dir) {
    if (is_file(__DIR__ . '/' . $dir . '/' . $base)) return $dir . '/' . $base;
  }
  return $a;
}

$stats = vaynix_live_stats();
?>
<!DOCTYPE html>
<html lang="en" class="dark">
<head>
  <!-- stats source: <?= htmlspecialchars($stats['_source']) ?> | <?= htmlspecialchars(implode(' ;; ', $stats['_used'])) ?> -->
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title><?= htmlspecialchars($brand) ?> | Home</title>
  <meta name="description" content="vaynix.gg is your go-to for modern, feature-rich link-in-bio pages and fast, secure file hosting." />
  <script src="https://cdn.tailwindcss.com"></script>
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800;900&display=swap" rel="stylesheet" />
  <script>
    tailwind.config = {
      darkMode: 'class',
      theme: {
        extend: {
          fontFamily: { sans: ['Inter', 'system-ui', 'sans-serif'] },
          colors: {
            ink: '#070709',
            panel: '#0d0d11',
            line: '#1c1c24',
            accent: '#a855f7',
          },
          animation: {
            'fade-up': 'fadeUp 0.7s cubic-bezier(0.22,1,0.36,1) both',
            'float': 'float 6s ease-in-out infinite',
            'pulse-soft': 'pulseSoft 3s ease-in-out infinite',
          },
          keyframes: {
            fadeUp: {
              '0%': { opacity: '0', transform: 'translateY(18px)' },
              '100%': { opacity: '1', transform: 'translateY(0)' },
            },
            float: {
              '0%,100%': { transform: 'translateY(0)' },
              '50%': { transform: 'translateY(-10px)' },
            },
            pulseSoft: {
              '0%,100%': { opacity: '0.5' },
              '50%': { opacity: '1' },
            },
          },
        },
      },
    };
  </script>
  <style>
    * { box-sizing: border-box; }
    html { scroll-behavior: smooth; }
    body {
      background: #070709;
      color: #f4f4f6;
      font-family: Inter, system-ui, sans-serif;
      overflow-x: hidden;
      margin: 0;
    }
    ::-webkit-scrollbar { width: 6px; height: 6px; }
    ::-webkit-scrollbar-track { background: #070709; }
    ::-webkit-scrollbar-thumb { background: #2a2a35; border-radius: 999px; }
    ::-webkit-scrollbar-thumb:hover { background: #6b21a8; }

    /* Gun silhouette pattern */
    .bg-guns {
      background-color: #070709;
      background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='160' height='120' viewBox='0 0 160 120'%3E%3Cpath fill='%23a855f7' fill-opacity='0.045' d='M20 55h55l18 12v18H20V55zm18-18h28v18H38V37z'/%3E%3C/svg%3E");
      background-size: 180px 140px;
    }

    .nav-pill {
      background: rgba(13,13,17,0.82);
      backdrop-filter: blur(18px);
      -webkit-backdrop-filter: blur(18px);
      border: 1px solid rgba(255,255,255,0.06);
      box-shadow: 0 8px 40px rgba(0,0,0,0.55);
    }

    .glass-card {
      background: linear-gradient(160deg, rgba(27,17,34,0.95) 0%, rgba(13,13,17,0.98) 100%);
      border: 1px solid rgba(74,39,89,0.45);
      box-shadow: 0 20px 60px rgba(0,0,0,0.45);
    }

    .stat-card {
      background: rgba(13,13,17,0.9);
      border: 1px solid #1c1c24;
      transition: border-color 0.25s ease, transform 0.25s ease, box-shadow 0.25s ease;
    }
    .stat-card:hover {
      border-color: #4a2759;
      transform: translateY(-2px);
      box-shadow: 0 12px 40px rgba(168,85,247,0.12);
    }

    .btn-primary {
      background: linear-gradient(135deg, #9333ea 0%, #7c3aed 100%);
      box-shadow: 0 8px 28px rgba(147,51,234,0.35);
      transition: transform 0.2s ease, box-shadow 0.2s ease, filter 0.2s ease;
    }
    .btn-primary:hover {
      filter: brightness(1.08);
      transform: translateY(-1px);
      box-shadow: 0 12px 36px rgba(147,51,234,0.45);
    }
    .btn-primary:active { transform: translateY(0); }

    .btn-ghost {
      border: 1px solid rgba(255,255,255,0.12);
      transition: border-color 0.2s ease, background 0.2s ease;
    }
    .btn-ghost:hover {
      border-color: rgba(255,255,255,0.28);
      background: rgba(255,255,255,0.04);
    }

    /* User dropdown */
    .user-btn {
      background: linear-gradient(135deg, #3a1f4a 0%, #2b1739 100%);
      border: 1px solid #5a3573;
      transition: background 0.2s ease, border-color 0.2s ease;
    }
    .user-btn:hover { background: linear-gradient(135deg, #442457 0%, #321a42 100%); border-color: #6d4088; }
    .user-chev { transition: transform 0.25s ease; }
    #user-menu.open .user-chev { transform: rotate(180deg); }

    .user-panel {
      position: absolute;
      left: -11px;
      right: -21px;
      top: calc(100% + 14px);
      background: #131013;
      border: 1px solid rgba(255,255,255,0.06);
      border-radius: 14px;
      box-shadow: 0 18px 50px rgba(0,0,0,0.7);
      overflow: hidden;
      opacity: 0;
      visibility: hidden;
      transform: translateY(-6px) scale(0.98);
      transform-origin: top right;
      transition: opacity 0.18s ease, transform 0.18s ease, visibility 0.18s;
      z-index: 60;
    }
    #user-menu.open .user-panel { opacity: 1; visibility: visible; transform: translateY(0) scale(1); }

    .user-item {
      display: block;
      padding: 5px 18px;
      font-size: 13px;
      white-space: nowrap;
      font-weight: 500;
      transition: background 0.15s ease;
    }
    .user-item:hover { background: rgba(255,255,255,0.05); }

    /* Language dropdown */
    .lang-btn { transition: border-color 0.2s ease, background 0.2s ease; }
    .lang-chev { transition: transform 0.25s ease; }
    #lang-menu.open .lang-chev { transform: rotate(180deg); }
    .lang-panel {
      position: absolute; left: 0; bottom: calc(100% + 8px); width: 100%; min-width: 240px; max-height: 300px;
      overflow-y: auto; padding: 6px; background: #101014; border: 1px solid #23232c; border-radius: 14px;
      box-shadow: 0 20px 60px rgba(0,0,0,0.7); opacity: 0; visibility: hidden; transform: translateY(6px);
      transition: opacity 0.18s ease, transform 0.18s ease, visibility 0.18s; z-index: 70; list-style: none; margin: 0;
    }
    #lang-menu.open .lang-panel { opacity: 1; visibility: visible; transform: translateY(0); }
    .lang-item {
      display: flex; align-items: center; gap: 10px; width: 100%; padding: 8px 10px; border-radius: 9px;
      font-size: 14px; color: #d4d4d8; text-align: left; transition: background 0.15s ease;
    }
    .lang-item:hover { background: rgba(255,255,255,0.06); }
    .lang-item[aria-selected="true"] { background: rgba(168,85,247,0.14); color: #fff; }
    .lang-panel::-webkit-scrollbar { width: 4px; }

    details summary::-webkit-details-marker { display: none; }
    details[open] summary .chev { transform: rotate(180deg); }
    details summary .chev { transition: transform 0.25s ease; }

    .device-glow {
      box-shadow: 0 0 0 1px rgba(168,85,247,0.25), 0 30px 80px rgba(0,0,0,0.7);
    }

    .claim-input:focus-within {
      border-color: rgba(168,85,247,0.55);
      box-shadow: 0 0 0 3px rgba(168,85,247,0.12);
    }

    .reveal { opacity: 0; transform: translateY(20px); transition: opacity 0.7s cubic-bezier(0.22,1,0.36,1), transform 0.7s cubic-bezier(0.22,1,0.36,1); }
    .reveal.visible { opacity: 1; transform: translateY(0); }

    .hero-title {
      letter-spacing: -0.03em;
      text-shadow: 0 0 80px rgba(168,85,247,0.25);
    }

    /* Smooth chart line */
    .chart-line {
      stroke-dasharray: 400;
      stroke-dashoffset: 400;
      animation: drawLine 2.2s ease forwards 0.4s;
    }
    @keyframes drawLine {
      to { stroke-dashoffset: 0; }
    }
  </style>
</head>
<body class="bg-guns antialiased selection:bg-purple-500/30 selection:text-purple-100">

  <!-- Ambient glow -->
  <div class="pointer-events-none fixed inset-0 overflow-hidden">
    <div class="absolute -top-40 left-1/2 -translate-x-1/2 w-[900px] h-[480px] rounded-full bg-purple-700/15 blur-[140px]"></div>
    <div class="absolute bottom-0 right-0 w-[500px] h-[400px] rounded-full bg-violet-900/10 blur-[120px]"></div>
  </div>

  <!-- ===================== NAV ===================== -->
  <header class="fixed top-0 inset-x-0 z-50 pt-4 px-4">
    <div class="max-w-5xl mx-auto">
      <nav class="nav-pill rounded-full h-14 flex items-center justify-between px-3 sm:px-5">
        <a href="index.php" class="flex items-center gap-2.5 group shrink-0">
          <img src="assets/logo.png" alt="vaynix" width="32" height="32" class="w-8 h-8 rounded-lg object-contain group-hover:scale-105 transition-transform" />
          <span class="font-extrabold text-[17px] tracking-tight text-white hidden sm:inline"><?= htmlspecialchars($brand) ?></span>
        </a>

        <div class="hidden md:flex items-center gap-6 text-[13px] font-medium text-zinc-400">
          <a href="#faq" class="hover:text-white transition-colors"><span data-i18n="nh">Help Center</span></a>
          <button type="button" onclick="toast('Discord: discord.gg/vaynix')" class="hover:text-white transition-colors">Discord</button>
          <button type="button" onclick="toast('Coming soon')" class="hover:text-white transition-colors"><span data-i18n="nc">Compare</span></button>
          <button type="button" onclick="toast('Coming soon')" class="hover:text-white transition-colors"><span data-i18n="nl">Leaderboard</span></button>
          <a href="#pricing" class="hover:text-white transition-colors"><span data-i18n="np">Pricing</span></a>
        </div>

        <div class="flex items-center gap-2">
          <?php if ($user):
            $uname   = (string) $user['username'];
            $initial = strtoupper(substr($uname, 0, 1));
            $avatar  = vaynix_user_avatar((array) $user, $uname);
          ?>
            <!-- DEBUG user keys: <?= htmlspecialchars(implode(', ', array_keys((array) $user))) ?> | avatar=<?= htmlspecialchars($avatar) ?> -->
            <div class="relative" id="user-menu">
              <button type="button" id="user-menu-btn" aria-haspopup="true" aria-expanded="false"
                class="user-btn inline-flex items-center gap-2 pl-1.5 pr-3 py-1.5 rounded-full text-[13px] font-semibold text-white">
                <?php if ($avatar): ?>
                  <img src="<?= htmlspecialchars($avatar) ?>" alt="" class="w-6 h-6 rounded-full object-cover bg-zinc-800 shrink-0" onerror="this.style.display='none';this.nextElementSibling.style.display='flex'" /><span style="display:none" class="w-6 h-6 rounded-full bg-gradient-to-br from-purple-400 to-fuchsia-500 items-center justify-center text-[10px] font-bold shrink-0"><?= $initial ?></span>
                <?php else: ?>
                  <span class="w-6 h-6 rounded-full bg-gradient-to-br from-purple-400 to-fuchsia-500 flex items-center justify-center text-[10px] font-bold"><?= $initial ?></span>
                <?php endif; ?>
                <span data-i18n="md">Dashboard</span>
                <svg class="user-chev w-3.5 h-3.5 text-zinc-300" fill="none" stroke="currentColor" stroke-width="2.5" viewBox="0 0 24 24"><path d="M19 9l-7 7-7-7"/></svg>
              </button>

              <div id="user-menu-panel" class="user-panel" role="menu">
                <div class="flex items-center gap-2.5 px-3.5 pt-3.5 pb-[9px]">
                  <?php if ($avatar): ?>
                    <img src="<?= htmlspecialchars($avatar) ?>" alt="" class="w-6 h-6 rounded-full object-cover bg-zinc-800 shrink-0" onerror="this.style.display='none';this.nextElementSibling.style.display='flex'" /><span style="display:none" class="w-6 h-6 rounded-full bg-gradient-to-br from-purple-400 to-fuchsia-500 items-center justify-center text-[10px] font-bold shrink-0"><?= $initial ?></span>
                  <?php else: ?>
                    <span class="w-6 h-6 rounded-full bg-gradient-to-br from-purple-400 to-fuchsia-500 flex items-center justify-center text-[10px] font-bold"><?= $initial ?></span>
                  <?php endif; ?>
                  <span class="text-[14px] font-bold text-white truncate"><?= htmlspecialchars($uname) ?></span>
                </div>
                <div class="h-px bg-white/[0.07] mx-3"></div>
                <div class="pt-[5px] pb-2">
                  <a href="account.php" role="menuitem" class="user-item text-zinc-200"><span data-i18n="md">Dashboard</span></a>
                  <a href="profile.php?u=<?= urlencode($uname) ?>" role="menuitem" class="user-item text-zinc-300"><span data-i18n="mp">My Page</span></a>
                  <a href="login.php?switch=1" role="menuitem" class="user-item text-zinc-300"><span data-i18n="msw">Switch Accounts</span></a>
                  <a href="logout.php" role="menuitem" class="user-item text-red-400"><span data-i18n="mo">Logout</span></a>
                </div>
              </div>
            </div>
          <?php else: ?>
            <a href="login.php" class="hidden sm:inline-flex items-center px-3.5 py-1.5 rounded-full text-[13px] font-semibold text-zinc-300 hover:text-white transition-all"><span data-i18n="ni">Login</span></a>
            <a href="register.php" class="btn-primary inline-flex items-center px-4 py-2 rounded-full text-[13px] font-bold text-white"><span data-i18n="ns">Sign Up Free</span></a>
          <?php endif; ?>
        </div>
      </nav>
    </div>
  </header>

  <main class="relative z-10">
    <!-- ===================== HERO ===================== -->
    <section class="pt-32 sm:pt-40 pb-8 px-4 text-center">
      <div class="max-w-4xl mx-auto">
        <h1 data-i18n="ht" data-html class="hero-title text-4xl sm:text-6xl md:text-[4.25rem] font-black text-white leading-[1.05] tracking-tight animate-fade-up">
          Everything you want,<br class="hidden sm:block" /> right here.
        </h1>
        <p data-i18n="hs" data-html class="mt-5 max-w-2xl mx-auto text-base sm:text-lg text-zinc-400 leading-relaxed animate-fade-up" style="animation-delay:0.08s">
          <?= htmlspecialchars($brand) ?> is your go-to for modern, feature-rich link-in-bio pages and fast, secure file hosting
        </p>
        <div class="mt-8 flex flex-col sm:flex-row items-center justify-center gap-3 animate-fade-up" style="animation-delay:0.14s">
          <a href="register.php" class="btn-primary px-7 py-3 rounded-full text-sm font-bold text-white min-w-[160px]">
            <span data-i18n="h1">Sign Up for Free</span>
          </a>
          <a href="#pricing" class="btn-ghost px-7 py-3 rounded-full text-sm font-semibold text-white min-w-[160px]">
            <span data-i18n="h2">View Pricing</span>
          </a>
        </div>
      </div>

      <!-- Device showcase -->
      <div class="mt-16 sm:mt-20 max-w-6xl mx-auto relative px-2">
        <div class="flex items-end justify-center gap-3 sm:gap-5">
          <!-- Laptop -->
          <div class="hidden sm:block w-[44%] max-w-[420px] rounded-2xl border border-[#2a2a38] bg-[#0a0a0e] device-glow overflow-hidden transform -rotate-1 animate-fade-up" style="animation-delay:0.2s">
            <div class="h-7 bg-[#121218] border-b border-[#222] flex items-center px-3 gap-1.5">
              <span class="w-2.5 h-2.5 rounded-full bg-red-500/80"></span>
              <span class="w-2.5 h-2.5 rounded-full bg-yellow-500/80"></span>
              <span class="w-2.5 h-2.5 rounded-full bg-green-500/80"></span>
            </div>
            <div class="p-3 text-left">
              <div class="text-[10px] text-zinc-500 mb-2 font-medium">Account Overview</div>
              <div class="grid grid-cols-4 gap-1.5 mb-3">
                <div class="h-11 rounded-lg bg-[#1b1122] border border-[#2d1d36]"></div>
                <div class="h-11 rounded-lg bg-[#1b1122] border border-[#2d1d36]"></div>
                <div class="h-11 rounded-lg bg-[#1b1122] border border-[#2d1d36]"></div>
                <div class="h-11 rounded-lg bg-[#1b1122] border border-[#2d1d36]"></div>
              </div>
              <div class="h-24 rounded-lg bg-gradient-to-t from-purple-900/30 to-transparent border border-purple-900/20 relative overflow-hidden">
                <svg class="absolute bottom-0 left-0 w-full h-full" viewBox="0 0 240 80" preserveAspectRatio="none">
                  <defs>
                    <linearGradient id="g1" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stop-color="#a855f7" stop-opacity="0.35"/>
                      <stop offset="100%" stop-color="#a855f7" stop-opacity="0"/>
                    </linearGradient>
                  </defs>
                  <path class="chart-line" d="M0,65 Q30,50 50,40 T90,55 T130,25 T170,45 T210,20 T240,35" fill="none" stroke="#a855f7" stroke-width="2.2"/>
                  <path d="M0,65 Q30,50 50,40 T90,55 T130,25 T170,45 T210,20 T240,35 V80 H0 Z" fill="url(#g1)"/>
                </svg>
              </div>
            </div>
          </div>

          <!-- Phone 1 -->
          <div class="w-[30%] max-w-[190px] rounded-[1.5rem] border-2 border-[#3d2a4f] bg-[#0a0a0e] device-glow overflow-hidden transform rotate-2 animate-fade-up" style="animation-delay:0.28s">
            <div class="h-5 bg-black flex items-center justify-center"><div class="w-14 h-1 rounded-full bg-zinc-700"></div></div>
            <div class="p-3 text-center">
              <div class="w-14 h-14 mx-auto rounded-full bg-gradient-to-br from-purple-500 via-fuchsia-500 to-pink-500 mb-2 shadow-lg shadow-purple-500/30"></div>
              <div class="text-sm font-bold text-white">Azre</div>
              <div class="text-[10px] text-zinc-400 mb-2.5">GFX Artist · Owner</div>
              <div class="space-y-1.5">
                <div class="h-7 rounded-lg bg-[#1a1224] border border-[#3d2a4f]"></div>
                <div class="h-7 rounded-lg bg-[#1a1224] border border-[#3d2a4f]"></div>
                <div class="h-7 rounded-lg bg-[#1a1224] border border-[#3d2a4f]"></div>
              </div>
            </div>
          </div>

          <!-- Phone 2 -->
          <div class="w-[26%] max-w-[165px] rounded-[1.35rem] border-2 border-[#2a2a35] bg-[#0a0a0e] shadow-2xl overflow-hidden -rotate-1 animate-fade-up" style="animation-delay:0.34s">
            <div class="h-5 bg-black"></div>
            <div class="p-2.5 text-center">
              <div class="w-11 h-11 mx-auto rounded-full bg-[#5865F2] flex items-center justify-center text-white text-lg font-bold mb-1.5 shadow-lg shadow-indigo-500/30">D</div>
              <div class="text-[12px] font-bold text-white">hris</div>
              <div class="text-[9px] text-zinc-500 mb-1">guns.lol on top!</div>
              <div class="flex justify-center gap-1 mt-1">
                <span class="w-5 h-5 rounded-md bg-white/5"></span>
                <span class="w-5 h-5 rounded-md bg-white/5"></span>
                <span class="w-5 h-5 rounded-md bg-white/5"></span>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>

    <!-- ===================== STATS ===================== -->
    <section class="py-20 px-4">
      <div class="max-w-5xl mx-auto text-center">
        <h2 data-i18n="sh" data-html class="text-2xl sm:text-3xl md:text-4xl font-bold text-white reveal">
          Over <span class="text-purple-400"><?= vaynix_format((int)$stats['users']) ?></span> people use <?= htmlspecialchars($brand) ?> — What are you waiting for?
        </h2>
        <p data-i18n="ss" class="mt-3 text-sm sm:text-base text-zinc-400 max-w-xl mx-auto reveal">
          Create feature-rich, customizable and modern link-in-bio pages, along with fast and secure file hosting.
        </p>

        <div class="mt-10 grid grid-cols-2 md:grid-cols-4 gap-3 sm:gap-4">
          <div class="stat-card rounded-2xl p-5 reveal">
            <div class="text-2xl sm:text-3xl font-black text-white tracking-tight"><?= vaynix_format((int)$stats['profile_views']) ?>+</div>
            <div class="mt-1.5 text-xs text-zinc-400 flex items-center justify-center gap-1.5">
              <svg class="w-3.5 h-3.5 text-purple-400" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M15 12a3 3 0 11-6 0 3 3 0 016 0z"/><path d="M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z"/></svg>
              <span data-i18n="sv">Profile Views</span>
            </div>
          </div>
          <div class="stat-card rounded-2xl p-5 reveal">
            <div class="text-2xl sm:text-3xl font-black text-white tracking-tight"><?= vaynix_format((int)$stats['users']) ?>+</div>
            <div class="mt-1.5 text-xs text-zinc-400 flex items-center justify-center gap-1.5">
              <svg class="w-3.5 h-3.5 text-purple-400" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M17 21v-2a4 4 0 00-4-4H5a4 4 0 00-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 00-3-3.87M16 3.13a4 4 0 010 7.75"/></svg>
              <span data-i18n="su">Users</span>
            </div>
          </div>
          <div class="stat-card rounded-2xl p-5 reveal">
            <div class="text-2xl sm:text-3xl font-black text-white tracking-tight"><?= vaynix_format((int)$stats['file_uploads']) ?>+</div>
            <div class="mt-1.5 text-xs text-zinc-400 flex items-center justify-center gap-1.5">
              <svg class="w-3.5 h-3.5 text-purple-400" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8z"/><path d="M14 2v6h6M12 18v-6M9 15h6"/></svg>
              <span data-i18n="sf">File Uploads</span>
            </div>
          </div>
          <div class="stat-card rounded-2xl p-5 reveal">
            <div class="text-2xl sm:text-3xl font-black text-white tracking-tight"><?= vaynix_format((int)$stats['subscribers']) ?>+</div>
            <div class="mt-1.5 text-xs text-zinc-400 flex items-center justify-center gap-1.5">
              <svg class="w-3.5 h-3.5 text-purple-400" fill="currentColor" viewBox="0 0 24 24"><path d="M12 2l2.4 7.2H22l-6 4.8 2.4 7.2L12 16.8 5.6 21.2 8 14 2 9.2h7.6z"/></svg>
              <span data-i18n="sb">Subscribers</span>
            </div>
          </div>
        </div>

        <p data-i18n="cp" class="mt-10 text-sm text-zinc-400 reveal">Claim your profile and create an account in minutes!</p>
        <form action="signup.php" method="get" class="mt-4 max-w-md mx-auto reveal" onsubmit="return claimValidate(event)">
          <div class="claim-input flex items-center gap-2 p-1.5 rounded-2xl bg-[#0d0d11] border border-[#22222b] transition-all">
            <div class="flex items-center flex-1 px-3 py-2 min-w-0">
              <span class="text-zinc-500 font-mono text-sm shrink-0"><?= htmlspecialchars($brand) ?>/</span>
              <input id="claim-user" name="u" type="text" maxlength="20" placeholder="username" autocomplete="username"
                class="w-full bg-transparent text-white font-mono text-sm focus:outline-none placeholder:text-zinc-600 ml-1"
                pattern="[a-zA-Z0-9._-]{2,20}" />
            </div>
            <button type="submit" class="btn-primary shrink-0 px-5 py-2.5 rounded-xl text-sm font-bold text-white">
              <span data-i18n="cb">Claim Now</span>
            </button>
          </div>
          <p id="claim-err" class="mt-2 text-xs text-red-400 hidden"></p>
        </form>
      </div>
    </section>

    <!-- ===================== PRICING ===================== -->
    <section id="pricing" class="py-16 px-4">
      <div class="max-w-4xl mx-auto">
        <h2 data-i18n="ph" data-html class="text-2xl sm:text-3xl font-bold text-white text-center reveal">
          Explore our exclusive plans and join <span class="text-purple-400"><?= vaynix_format((int)$stats['subscribers']) ?>+</span> subscribers
        </h2>

        <div class="mt-12 grid grid-cols-1 md:grid-cols-2 gap-5 max-w-3xl mx-auto">
          <!-- Free -->
          <div class="rounded-2xl bg-[#0d0d11] border border-[#1a1a22] p-7 flex flex-col reveal">
            <div class="text-lg font-bold text-white"><span data-i18n="pf">Free</span></div>
            <div class="mt-1 text-3xl font-black text-white">0€ <span class="text-sm font-normal text-zinc-500"><span data-i18n="lt">/Lifetime</span></span></div>
            <p class="mt-2 text-xs text-zinc-400 leading-relaxed"><span data-i18n="fd">For beginners, link all your socials in one place.</span></p>
            <ul class="mt-6 space-y-2.5 text-sm text-zinc-300 flex-1">
              <li class="flex items-center gap-2.5"><span class="text-purple-400 font-bold">✓</span> <span data-i18n="f1">Basic Customization</span></li>
              <li class="flex items-center gap-2.5"><span class="text-purple-400 font-bold">✓</span> <span data-i18n="f2">Profile Analytics</span></li>
              <li class="flex items-center gap-2.5"><span class="text-purple-400 font-bold">✓</span> <span data-i18n="f3">Basic Effects</span></li>
              <li class="flex items-center gap-2.5"><span class="text-purple-400 font-bold">✓</span> <span data-i18n="f4">Add Your Socials</span></li>
            </ul>
            <a href="register.php" class="mt-7 w-full py-3 rounded-xl bg-[#15151b] hover:bg-[#1e1e26] border border-[#23232c] text-sm font-bold text-white text-center transition-all">
              <span data-i18n="gs">Get Started</span>
            </a>
          </div>

          <!-- Premium -->
          <div class="relative rounded-2xl glass-card p-7 flex flex-col reveal">
            <div class="absolute -top-3 right-6 px-3 py-1 rounded-full bg-purple-600 text-[10px] font-bold text-white tracking-wide"><span data-i18n="pop">Most Popular</span></div>
            <div class="flex items-center gap-2">
              <svg class="w-5 h-5 text-purple-400" fill="currentColor" viewBox="0 0 24 24"><path d="M12 2l2.4 7.2H22l-6 4.8 2.4 7.2L12 16.8 5.6 21.2 8 14 2 9.2h7.6z"/></svg>
              <span class="text-lg font-bold text-white"><span data-i18n="pr">Premium</span></span>
            </div>
            <div class="mt-1 text-3xl font-black text-white">7,99€ <span class="text-sm font-normal text-zinc-400"><span data-i18n="lt">/Lifetime</span></span></div>
            <p class="mt-1 text-xs text-purple-200/80"><span data-i18n="po">Pay once. Keep it forever.</span></p>
            <p class="mt-3 text-xs text-zinc-300 leading-relaxed"><span data-i18n="pd">The perfect plan to discover your creativity & unlock more features.</span></p>
            <ul class="mt-5 space-y-2.5 text-sm text-zinc-200 flex-1">
              <li class="flex items-center gap-2.5"><span class="text-purple-400 font-bold">✓</span> <span data-i18n="p1">Exclusive Badge</span></li>
              <li class="flex items-center gap-2.5"><span class="text-purple-400 font-bold">✓</span> <span data-i18n="p2">Profile Layouts</span></li>
              <li class="flex items-center gap-2.5"><span class="text-purple-400 font-bold">✓</span> <span data-i18n="p3">Custom Fonts</span></li>
              <li class="flex items-center gap-2.5"><span class="text-purple-400 font-bold">✓</span> <span data-i18n="p4">Typewriter Animation</span></li>
              <li class="flex items-center gap-2.5"><span class="text-purple-400 font-bold">✓</span> <span data-i18n="p5">Special Profile Effects</span></li>
              <li class="flex items-center gap-2.5"><span class="text-purple-400 font-bold">✓</span> <span data-i18n="p6">Advanced Customization</span></li>
              <li class="flex items-center gap-2.5"><span class="text-purple-400 font-bold">✓</span> <span data-i18n="p7">Metadata & SEO Customization</span></li>
            </ul>
            <a href="account.php" class="btn-primary mt-7 w-full py-3 rounded-xl text-sm font-bold text-white text-center">
              <span data-i18n="lm">Learn More</span>
            </a>
          </div>
        </div>
      </div>
    </section>

    <!-- ===================== FAQ ===================== -->
    <section id="faq" class="py-16 px-4">
      <div class="max-w-2xl mx-auto">
        <h2 data-i18n="fq" class="text-2xl sm:text-3xl font-bold text-white text-center mb-8 reveal">Frequently Asked Questions</h2>
        <div class="space-y-3">
          <?php
          $faqs = [
            ['What is ' . $brand . '?', $brand . ' is a modern link-in-bio platform with advanced customization, image hosting, Discord integration and premium effects.'],
            ['Is ' . $brand . ' free?', 'Yes. There is a free lifetime plan. Premium is a one-time payment that unlocks extra features forever.'],
            ['What can I do with ' . $brand . '?', 'Create a beautiful profile page, host images, link all your socials, use custom cursors, typewriter effects, Discord presence and much more.'],
            ['Why use ' . $brand . ' over other link-in-bio tools?', 'Deeper customization, better animations, built-in image host, Discord rich presence and a growing template community.'],
            ['Is ' . $brand . ' safe?', 'Yes. We take security seriously. Never share your password and enable 2FA when available.'],
            ['How long does setup take?', 'Under 2 minutes. Claim a username, connect Discord and start customizing.'],
          ];
          foreach ($faqs as $i => $faq): ?>
          <details class="group rounded-xl bg-[#0d0d11] border border-[#1a1a22] overflow-hidden reveal">
            <summary class="flex items-center justify-between px-5 py-4 cursor-pointer text-sm font-medium text-white list-none select-none">
              <?= htmlspecialchars($faq[0]) ?>
              <svg class="chev w-4 h-4 text-zinc-400 shrink-0 ml-3" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M19 9l-7 7-7-7"/></svg>
            </summary>
            <div class="px-5 pb-4 text-xs text-zinc-400 leading-relaxed"><?= htmlspecialchars($faq[1]) ?></div>
          </details>
          <?php endforeach; ?>
        </div>
      </div>
    </section>

    <!-- ===================== FINAL CTA + FOOTER ===================== -->
    <section class="pt-8 pb-6 px-4">
      <div class="max-w-5xl mx-auto">
        <div class="glass-card rounded-3xl p-8 sm:p-12 text-center relative overflow-hidden reveal">
          <div class="pointer-events-none absolute inset-0 opacity-[0.07]" style="background-image:url('data:image/svg+xml,%3Csvg xmlns=%27http://www.w3.org/2000/svg%27 width=%27120%27 height=%2790%27%3E%3Cpath fill=%27%23a855f7%27 d=%27M15 40h40l14 10v14H15V40zm12-14h22v14H27V26z%27/%3E%3C/svg%3E');background-size:140px;"></div>
          <div class="relative">
            <h2 data-i18n="ct" class="text-2xl sm:text-3xl font-bold text-white">Everything you want, right here.</h2>
            <p data-i18n="cs" class="mt-2 text-sm text-zinc-400 max-w-md mx-auto">
              Join over <?= vaynix_format((int)$stats['users']) ?>+ people using <?= htmlspecialchars($brand) ?> and become part of our large community.
            </p>
            <form action="signup.php" method="get" class="mt-6 max-w-md mx-auto" onsubmit="return claimValidate(event, 'claim-user-2')">
              <div class="claim-input flex flex-col sm:flex-row items-stretch sm:items-center gap-2 p-1.5 rounded-2xl bg-black/40 border border-[#333]">
                <div class="flex items-center flex-1 px-3 py-2 min-w-0">
                  <span class="text-zinc-500 font-mono text-sm shrink-0"><?= htmlspecialchars($brand) ?>/</span>
                  <input id="claim-user-2" name="u" type="text" maxlength="20" placeholder="username" autocomplete="username"
                    class="w-full bg-transparent text-white font-mono text-sm focus:outline-none placeholder:text-zinc-600 ml-1" />
                </div>
                <button type="submit" class="btn-primary px-6 py-2.5 rounded-xl text-sm font-bold text-white whitespace-nowrap">
                  <span data-i18n="cb">Claim Now</span>
                </button>
              </div>
            </form>
          </div>
        </div>

        <!-- Footer -->
        <?php
        $social = [
          'discord'  => 'https://discord.gg/vaynix',
          'tiktok'   => 'https://www.tiktok.com/@vaynix.gg',
          'x'        => 'https://x.com/vaynixgg',
          'telegram' => 'https://t.me/vaynixgg',
        ];
        $mail = ['support' => 'support@vaynix.gg', 'business' => 'business@vaynix.gg', 'legal' => 'legal@vaynix.gg'];
        $langs = [
          'en' => ['🇺🇸', 'English', 'US'],
          'cs' => ['🇨🇿', 'Čeština', 'CZ'],
          'sk' => ['🇸🇰', 'Slovenčina', 'SK'],
          'pl' => ['🇵🇱', 'Polski', 'PL'],
          'es' => ['🇪🇸', 'Español', 'ES'],
          'pt' => ['🇧🇷', 'Português', 'BR'],
          'fr' => ['🇫🇷', 'Français', 'FR'],
          'nl' => ['🇳🇱', 'Nederlands', 'NL'],
          'tr' => ['🇹🇷', 'Türkçe', 'TR'],
          'ru' => ['🇷🇺', 'Русский', 'RU'],
          'id' => ['🇮🇩', 'Bahasa Indonesia', 'ID'],
        ];
        ?>
        <footer class="mt-20">
          <div class="flex flex-col lg:flex-row lg:justify-between gap-12 px-1 sm:px-4">
            <div class="lg:max-w-[390px]">
              <div class="flex flex-wrap items-center gap-3 mb-4">
                <div class="flex items-center gap-2.5">
                  <img src="assets/logo.png" alt="vaynix" width="32" height="32" class="w-8 h-8 rounded-lg object-contain group-hover:scale-105 transition-transform">
                  <span class="text-[22px] font-semibold text-white tracking-tight"><?= htmlspecialchars($brand) ?></span>
                </div>
                <span class="inline-flex items-center gap-2 px-3.5 py-2 rounded-xl bg-[#0e0e12] border border-[#1c1c24] text-sm text-zinc-200">
                  <span class="w-3 h-3 rounded-full bg-green-500 shadow-[0_0_10px_rgba(34,197,94,0.6)] animate-pulse-soft"></span>
                  <span data-i18n="sst">System Status</span>
                </span>
              </div>
              <p data-i18n="fdsc" class="text-[15px] text-zinc-300 leading-snug max-w-[340px]">Create feature-rich, customizable and modern link-in-bio pages with <?= htmlspecialchars($brand) ?>.</p>

              <div class="relative mt-5 w-[260px] max-w-full" id="lang-menu">
                <button type="button" id="lang-btn" aria-haspopup="listbox" aria-expanded="false"
                  class="lang-btn w-full flex items-center gap-3 px-4 py-3 rounded-xl bg-[#0e0e12] border border-[#1c1c24] hover:border-[#2e2e3a] text-sm">
                  <span id="lang-flag" class="text-lg leading-none">🇺🇸</span>
                  <span class="truncate"><span id="lang-name" class="font-semibold text-white">English</span> <span id="lang-region" class="text-zinc-400">(US)</span></span>
                  <svg class="lang-chev ml-auto w-4 h-4 text-zinc-300 shrink-0" fill="none" stroke="currentColor" stroke-width="2.5" viewBox="0 0 24 24"><path d="M19 9l-7 7-7-7"/></svg>
                </button>
                <ul id="lang-panel" class="lang-panel" role="listbox">
                  <?php foreach ($langs as $code => $l): ?>
                  <li role="option">
                    <button type="button" class="lang-item" aria-selected="<?= $code === 'en' ? 'true' : 'false' ?>"
                      data-lang="<?= $code ?>" data-flag="<?= $l[0] ?>" data-name="<?= htmlspecialchars($l[1]) ?>" data-region="<?= $l[2] ?>">
                      <span class="text-lg leading-none"><?= $l[0] ?></span>
                      <span><span class="font-semibold"><?= htmlspecialchars($l[1]) ?></span> <span class="text-zinc-500">(<?= $l[2] ?>)</span></span>
                    </button>
                  </li>
                  <?php endforeach; ?>
                </ul>
              </div>
            </div>

            <div class="grid grid-cols-2 sm:grid-cols-4 gap-x-14 gap-y-10">
              <div>
                <div data-i18n="gG" class="text-[19px] font-medium text-white mb-4">General</div>
                <ul class="space-y-2.5 text-[15px] text-zinc-400">
                  <li><a href="login.php" data-i18n="ni" class="hover:text-white transition-colors">Login</a></li>
                  <li><a href="register.php" data-i18n="lsu" class="hover:text-white transition-colors">Sign Up</a></li>
                  <li><a href="#pricing" data-i18n="np" class="hover:text-white transition-colors">Pricing</a></li>
                  <li><button type="button" data-i18n="lrc" onclick="toast(tr('soon'))" class="hover:text-white transition-colors text-left">Recover Account</button></li>
                  <li><button type="button" data-i18n="nl" onclick="toast(tr('soon'))" class="hover:text-white transition-colors text-left">Leaderboard</button></li>
                  <li><button type="button" data-i18n="lst" onclick="toast(tr('soon'))" class="hover:text-white transition-colors text-left">Website Status</button></li>
                </ul>
              </div>
              <div>
                <div data-i18n="gR" class="text-[19px] font-medium text-white mb-4">Resources</div>
                <ul class="space-y-2.5 text-[15px] text-zinc-400">
                  <li><a href="#faq" data-i18n="nh" class="hover:text-white transition-colors">Help Center</a></li>
                  <li><button type="button" data-i18n="lcl" onclick="toast(tr('soon'))" class="hover:text-white transition-colors text-left">Changelog</button></li>
                  <li><button type="button" data-i18n="lcm" onclick="toast(tr('soon'))" class="hover:text-white transition-colors text-left">Comparisons</button></li>
                  <li><button type="button" data-i18n="lrd" onclick="toast(tr('soon'))" class="hover:text-white transition-colors text-left">Redeem Code</button></li>
                </ul>
              </div>
              <div>
                <div data-i18n="gC" class="text-[19px] font-medium text-white mb-4">Contact</div>
                <ul class="space-y-2.5 text-[15px] text-zinc-400">
                  <li><a href="<?= htmlspecialchars($social['discord']) ?>" target="_blank" rel="noopener" data-i18n="lds" class="hover:text-white transition-colors">Discord Server</a></li>
                  <li><a href="mailto:<?= $mail['support'] ?>" data-i18n="lse" class="hover:text-white transition-colors">Support Email</a></li>
                  <li><a href="mailto:<?= $mail['business'] ?>" data-i18n="lbe" class="hover:text-white transition-colors">Business Email</a></li>
                  <li><a href="mailto:<?= $mail['legal'] ?>" data-i18n="lle" class="hover:text-white transition-colors">Legal Email</a></li>
                </ul>
              </div>
              <div>
                <div data-i18n="gL" class="text-[19px] font-medium text-white mb-4">Legal</div>
                <ul class="space-y-2.5 text-[15px] text-zinc-400">
                  <li><button type="button" data-i18n="ltr" onclick="toast(tr('soon'))" class="hover:text-white transition-colors text-left">Terms of Service</button></li>
                  <li><button type="button" data-i18n="lpr" onclick="toast(tr('soon'))" class="hover:text-white transition-colors text-left">Privacy Policy</button></li>
                  <li><button type="button" data-i18n="lcr" onclick="toast(tr('soon'))" class="hover:text-white transition-colors text-left">Copyright Policy</button></li>
                </ul>
              </div>
            </div>
          </div>

          <div class="mt-14 mx-1 sm:mx-4 pt-8 pb-4 border-t border-[#1a1a22] flex flex-col sm:flex-row items-center justify-between gap-5">
            <div data-i18n="cpy" class="text-[15px] text-zinc-400">Copyright © <?= $year ?> <?= htmlspecialchars($brand) ?> — All Rights Reserved.</div>
            <div class="flex items-center gap-4 text-zinc-300">
              <a href="<?= htmlspecialchars($social['discord']) ?>" target="_blank" rel="noopener" aria-label="Discord" class="hover:text-white transition-colors">
                <svg class="w-6 h-6" fill="currentColor" viewBox="0 0 24 24"><path d="M20.317 4.3698a19.7913 19.7913 0 00-4.8851-1.5152.0741.0741 0 00-.0785.0371c-.211.3753-.4447.8648-.6083 1.2495-1.8447-.2762-3.68-.2762-5.4868 0-.1636-.3933-.4058-.8742-.6177-1.2495a.077.077 0 00-.0785-.037 19.7363 19.7363 0 00-4.8852 1.515.0699.0699 0 00-.0321.0277C.5334 9.0458-.319 13.5799.0992 18.0578a.0824.0824 0 00.0312.0561c2.0528 1.5076 4.0413 2.4228 5.9929 3.0294a.0777.0777 0 00.0842-.0276c.4616-.6304.8731-1.2952 1.226-1.9942a.076.076 0 00-.0416-.1057c-.6528-.2476-1.2743-.5495-1.8722-.8923a.077.077 0 01-.0076-.1277c.1258-.0943.2517-.1923.3718-.2914a.0743.0743 0 01.0776-.0105c3.9278 1.7933 8.18 1.7933 12.0614 0a.0739.0739 0 01.0785.0095c.1202.099.246.1981.3728.2924a.077.077 0 01-.0066.1276 12.2986 12.2986 0 01-1.873.8914.0766.0766 0 00-.0407.1067c.3604.698.7719 1.3628 1.225 1.9932a.076.076 0 00.0842.0286c1.961-.6067 3.9495-1.5219 6.0023-3.0294a.077.077 0 00.0313-.0552c.5004-5.177-.8382-9.6739-3.5485-13.6604a.061.061 0 00-.0312-.0286zM8.02 15.3312c-1.1825 0-2.1569-1.0857-2.1569-2.419 0-1.3332.9555-2.4189 2.157-2.4189 1.2108 0 2.1757 1.0952 2.1568 2.419 0 1.3332-.9555 2.4189-2.1569 2.4189zm7.9748 0c-1.1825 0-2.1569-1.0857-2.1569-2.419 0-1.3332.9554-2.4189 2.1569-2.4189 1.2108 0 2.1757 1.0952 2.1568 2.419 0 1.3332-.946 2.4189-2.1568 2.4189Z"/></svg>
              </a>
              <a href="<?= htmlspecialchars($social['tiktok']) ?>" target="_blank" rel="noopener" aria-label="TikTok" class="hover:text-white transition-colors">
                <svg class="w-6 h-6" fill="currentColor" viewBox="0 0 24 24"><path d="M12.525.02c1.31-.02 2.61-.01 3.91-.02.08 1.53.63 3.09 1.75 4.17 1.12 1.11 2.7 1.62 4.24 1.79v4.03c-1.44-.05-2.89-.35-4.2-.97-.57-.26-1.1-.59-1.62-.93-.01 2.92.01 5.84-.02 8.75-.08 1.4-.54 2.79-1.35 3.94-1.31 1.92-3.58 3.17-5.91 3.21-1.43.08-2.86-.31-4.08-1.03-2.02-1.19-3.44-3.37-3.65-5.71-.02-.5-.03-1-.01-1.49.18-1.9 1.12-3.72 2.58-4.96 1.66-1.44 3.98-2.13 6.15-1.72.02 1.48-.04 2.96-.04 4.44-.99-.32-2.15-.23-3.02.37-.63.41-1.11 1.04-1.36 1.75-.21.51-.15 1.07-.14 1.61.24 1.64 1.82 3.02 3.5 2.87 1.12-.01 2.19-.66 2.77-1.61.19-.33.4-.67.41-1.06.1-1.79.06-3.57.07-5.36.01-4.03-.01-8.05.02-12.07z"/></svg>
              </a>
              <a href="<?= htmlspecialchars($social['x']) ?>" target="_blank" rel="noopener" aria-label="X" class="hover:text-white transition-colors">
                <svg class="w-[22px] h-[22px]" fill="currentColor" viewBox="0 0 24 24"><path d="M18.901 1.153h3.68l-8.04 9.19L24 22.846h-7.406l-5.8-7.584-6.638 7.584H.474l8.6-9.83L0 1.154h7.594l5.243 6.932ZM17.61 20.644h2.039L6.486 3.24H4.298Z"/></svg>
              </a>
              <a href="<?= htmlspecialchars($social['telegram']) ?>" target="_blank" rel="noopener" aria-label="Telegram" class="hover:text-white transition-colors">
                <svg class="w-6 h-6" fill="currentColor" viewBox="0 0 24 24"><path d="M11.944 0A12 12 0 0 0 0 12a12 12 0 0 0 12 12 12 12 0 0 0 12-12A12 12 0 0 0 12 0a12 12 0 0 0-.056 0zm4.962 7.224c.1-.002.321.023.465.14a.506.506 0 0 1 .171.325c.016.093.036.306.02.472-.18 1.898-.962 6.502-1.36 8.627-.168.9-.499 1.201-.82 1.23-.696.065-1.225-.46-1.9-.902-1.056-.693-1.653-1.124-2.678-1.8-1.185-.78-.417-1.21.258-1.91.177-.184 3.247-2.977 3.307-3.23.007-.032.014-.15-.056-.212s-.174-.041-.249-.024c-.106.024-1.793 1.14-5.061 3.345-.48.33-.913.49-1.302.48-.428-.008-1.252-.241-1.865-.44-.752-.245-1.349-.374-1.297-.789.027-.216.325-.437.893-.663 3.498-1.524 5.83-2.529 6.998-3.014 3.332-1.386 4.025-1.627 4.476-1.635z"/></svg>
              </a>
            </div>
          </div>
        </footer>
      </div>
    </section>
  </main>

  <!-- Toast -->
  <div id="toast-wrap" class="fixed top-5 right-5 z-[100] flex flex-col gap-2 pointer-events-none"></div>

  <script>
    // Smooth reveal on scroll
    const io = new IntersectionObserver((entries) => {
      entries.forEach((e) => {
        if (e.isIntersecting) {
          e.target.classList.add('visible');
          io.unobserve(e.target);
        }
      });
    }, { threshold: 0.12, rootMargin: '0px 0px -40px 0px' });
    document.querySelectorAll('.reveal').forEach((el) => io.observe(el));

    function toast(msg) {
      const wrap = document.getElementById('toast-wrap');
      const el = document.createElement('div');
      el.className = 'pointer-events-auto px-4 py-2.5 rounded-xl bg-[#131018] border border-[#4a2759] text-xs font-semibold text-purple-100 shadow-2xl flex items-center gap-2 transition-all opacity-0 translate-y-1';
      el.innerHTML = '<span class="w-2 h-2 rounded-full bg-purple-400"></span><span></span>';
      el.querySelector('span:last-child').textContent = msg;
      wrap.appendChild(el);
      requestAnimationFrame(() => {
        el.style.opacity = '1';
        el.style.transform = 'translateY(0)';
      });
      setTimeout(() => {
        el.style.opacity = '0';
        setTimeout(() => el.remove(), 280);
      }, 2400);
    }

    function claimValidate(e, id) {
      const input = document.getElementById(id || 'claim-user');
      const err = document.getElementById('claim-err');
      const v = (input.value || '').trim().toLowerCase().replace(/[^a-z0-9._-]/g, '');
      if (v.length < 2) {
        e.preventDefault();
        if (err) {
          err.textContent = 'Username must be at least 2 characters (a-z, 0-9, . _ -)';
          err.classList.remove('hidden');
        } else {
          toast('Username must be at least 2 characters');
        }
        input.focus();
        return false;
      }
      if (err) err.classList.add('hidden');
      input.value = v;
      return true;
    }

    // User dropdown
    (function () {
      const menu = document.getElementById('user-menu');
      if (!menu) return;
      const btn = document.getElementById('user-menu-btn');
      const setOpen = (o) => {
        menu.classList.toggle('open', o);
        btn.setAttribute('aria-expanded', o ? 'true' : 'false');
      };
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        setOpen(!menu.classList.contains('open'));
      });
      document.addEventListener('click', (e) => { if (!menu.contains(e.target)) setOpen(false); });
      document.addEventListener('keydown', (e) => { if (e.key === 'Escape') setOpen(false); });
    })();
  </script>
  <script>
    const VX = <?= json_encode([
    'brand' => $brand,
    'users' => (string) vaynix_format((int) $stats['users']),
    'subs'  => (string) vaynix_format((int) $stats['subscribers']),
    'year'  => (string) $year,
    'lang'  => 'en',
  ], JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP) ?>;
const I18N = {
en:{nh:`Help Center`,nc:`Compare`,nl:`Leaderboard`,np:`Pricing`,ni:`Login`,ns:`Sign Up Free`,md:`Dashboard`,mp:`My Page`,msw:`Switch Accounts`,mo:`Logout`,
ht:`Everything you want,<br class="hidden sm:block"> right here.`,hs:`{brand} is your go-to for modern, feature-rich link-in-bio pages and fast, secure file hosting`,h1:`Sign Up for Free`,h2:`View Pricing`,
sh:`Over <span class="text-purple-400">{users}</span> people use {brand} — What are you waiting for?`,ss:`Create feature-rich, customizable and modern link-in-bio pages, along with fast and secure file hosting.`,
sv:`Profile Views`,su:`Users`,sf:`File Uploads`,sb:`Subscribers`,cp:`Claim your profile and create an account in minutes!`,cb:`Claim Now`,
ph:`Explore our exclusive plans and join <span class="text-purple-400">{subs}+</span> subscribers`,pf:`Free`,lt:`/Lifetime`,fd:`For beginners, link all your socials in one place.`,
f1:`Basic Customization`,f2:`Profile Analytics`,f3:`Basic Effects`,f4:`Add Your Socials`,gs:`Get Started`,pop:`Most Popular`,pr:`Premium`,po:`Pay once. Keep it forever.`,
pd:`The perfect plan to discover your creativity & unlock more features.`,p1:`Exclusive Badge`,p2:`Profile Layouts`,p3:`Custom Fonts`,p4:`Typewriter Animation`,p5:`Special Profile Effects`,p6:`Advanced Customization`,p7:`Metadata & SEO Customization`,lm:`Learn More`,
fq:`Frequently Asked Questions`,ct:`Everything you want, right here.`,cs:`Join over {users}+ people using {brand} and become part of our large community.`,
fdsc:`Create feature-rich, customizable and modern link-in-bio pages with {brand}.`,gG:`General`,gR:`Resources`,gC:`Contact`,gL:`Legal`,lsu:`Sign Up`,lrc:`Recover Account`,lst:`Website Status`,lcl:`Changelog`,lcm:`Comparisons`,lrd:`Redeem Code`,
lds:`Discord Server`,lse:`Support Email`,lbe:`Business Email`,lle:`Legal Email`,ltr:`Terms of Service`,lpr:`Privacy Policy`,lcr:`Copyright Policy`,sst:`System Status`,cpy:`Copyright © {year} {brand} — All Rights Reserved.`,soon:`Coming soon`},

cs:{nh:`Centrum nápovědy`,nc:`Porovnat`,nl:`Žebříček`,np:`Ceník`,ni:`Přihlásit se`,ns:`Registrace zdarma`,md:`Dashboard`,mp:`Moje stránka`,msw:`Přepnout účet`,mo:`Odhlásit se`,
ht:`Všechno, co chceš,<br class="hidden sm:block"> přímo tady.`,hs:`{brand} je tvoje první volba pro moderní link-in-bio stránky plné funkcí a rychlý, bezpečný hosting souborů`,h1:`Zaregistruj se zdarma`,h2:`Zobrazit ceník`,
sh:`Více než <span class="text-purple-400">{users}</span> lidí používá {brand} — Na co čekáš?`,ss:`Vytvářej moderní, přizpůsobitelné link-in-bio stránky plné funkcí a využij rychlý a bezpečný hosting souborů.`,
sv:`Zobrazení profilů`,su:`Uživatelé`,sf:`Nahrané soubory`,sb:`Předplatitelé`,cp:`Získej svůj profil a vytvoř si účet během pár minut!`,cb:`Získat`,
ph:`Prohlédni si naše exkluzivní plány a připoj se k <span class="text-purple-400">{subs}+</span> předplatitelům`,pf:`Zdarma`,lt:`/Doživotně`,fd:`Pro začátečníky – propoj všechny své sociální sítě na jednom místě.`,
f1:`Základní úpravy`,f2:`Analytika profilu`,f3:`Základní efekty`,f4:`Přidej své sociální sítě`,gs:`Začít`,pop:`Nejoblíbenější`,pr:`Premium`,po:`Zaplať jednou. Měj navždy.`,
pd:`Dokonalý plán pro objevení tvé kreativity a odemknutí dalších funkcí.`,p1:`Exkluzivní odznak`,p2:`Rozložení profilu`,p3:`Vlastní písma`,p4:`Animace psacího stroje`,p5:`Speciální efekty profilu`,p6:`Pokročilé přizpůsobení`,p7:`Úprava metadat a SEO`,lm:`Zjistit více`,
fq:`Často kladené otázky`,ct:`Všechno, co chceš, přímo tady.`,cs:`Přidej se k více než {users}+ lidem, kteří používají {brand}, a staň se součástí naší velké komunity.`,
fdsc:`Vytvářej moderní, přizpůsobitelné link-in-bio stránky plné funkcí s {brand}.`,gG:`Obecné`,gR:`Zdroje`,gC:`Kontakt`,gL:`Právní`,lsu:`Registrace`,lrc:`Obnovit účet`,lst:`Stav webu`,lcl:`Seznam změn`,lcm:`Srovnání`,lrd:`Uplatnit kód`,
lds:`Discord server`,lse:`E-mail podpory`,lbe:`Obchodní e-mail`,lle:`Právní e-mail`,ltr:`Podmínky služby`,lpr:`Zásady ochrany soukromí`,lcr:`Zásady autorských práv`,sst:`Stav systému`,cpy:`Copyright © {year} {brand} — Všechna práva vyhrazena.`,soon:`Již brzy`},

sk:{nh:`Centrum pomoci`,nc:`Porovnať`,nl:`Rebríček`,np:`Cenník`,ni:`Prihlásiť sa`,ns:`Registrácia zadarmo`,md:`Dashboard`,mp:`Moja stránka`,msw:`Prepnúť účet`,mo:`Odhlásiť sa`,
ht:`Všetko, čo chceš,<br class="hidden sm:block"> priamo tu.`,hs:`{brand} je tvoja prvá voľba pre moderné link-in-bio stránky plné funkcií a rýchly, bezpečný hosting súborov`,h1:`Zaregistruj sa zadarmo`,h2:`Zobraziť cenník`,
sh:`Viac ako <span class="text-purple-400">{users}</span> ľudí používa {brand} — Na čo čakáš?`,ss:`Vytváraj moderné, prispôsobiteľné link-in-bio stránky plné funkcií a využi rýchly a bezpečný hosting súborov.`,
sv:`Zobrazenia profilov`,su:`Používatelia`,sf:`Nahraté súbory`,sb:`Predplatitelia`,cp:`Získaj svoj profil a vytvor si účet za pár minút!`,cb:`Získať`,
ph:`Pozri si naše exkluzívne plány a pridaj sa k <span class="text-purple-400">{subs}+</span> predplatiteľom`,pf:`Zadarmo`,lt:`/Doživotne`,fd:`Pre začiatočníkov – prepoj všetky svoje sociálne siete na jednom mieste.`,
f1:`Základné úpravy`,f2:`Analytika profilu`,f3:`Základné efekty`,f4:`Pridaj svoje sociálne siete`,gs:`Začať`,pop:`Najpopulárnejšie`,pr:`Premium`,po:`Zaplať raz. Maj navždy.`,
pd:`Dokonalý plán na objavenie tvojej kreativity a odomknutie ďalších funkcií.`,p1:`Exkluzívny odznak`,p2:`Rozloženia profilu`,p3:`Vlastné písma`,p4:`Animácia písacieho stroja`,p5:`Špeciálne efekty profilu`,p6:`Pokročilé prispôsobenie`,p7:`Úprava metadát a SEO`,lm:`Zistiť viac`,
fq:`Často kladené otázky`,ct:`Všetko, čo chceš, priamo tu.`,cs:`Pridaj sa k viac ako {users}+ ľuďom, ktorí používajú {brand}, a staň sa súčasťou našej veľkej komunity.`,
fdsc:`Vytváraj moderné, prispôsobiteľné link-in-bio stránky plné funkcií s {brand}.`,gG:`Všeobecné`,gR:`Zdroje`,gC:`Kontakt`,gL:`Právne`,lsu:`Registrácia`,lrc:`Obnoviť účet`,lst:`Stav webu`,lcl:`Zoznam zmien`,lcm:`Porovnania`,lrd:`Uplatniť kód`,
lds:`Discord server`,lse:`E-mail podpory`,lbe:`Obchodný e-mail`,lle:`Právny e-mail`,ltr:`Podmienky služby`,lpr:`Zásady ochrany súkromia`,lcr:`Zásady autorských práv`,sst:`Stav systému`,cpy:`Copyright © {year} {brand} — Všetky práva vyhradené.`,soon:`Čoskoro`},

pl:{nh:`Centrum pomocy`,nc:`Porównaj`,nl:`Ranking`,np:`Cennik`,ni:`Zaloguj się`,ns:`Zarejestruj się za darmo`,md:`Panel`,mp:`Moja strona`,msw:`Zmień konto`,mo:`Wyloguj się`,
ht:`Wszystko, czego chcesz,<br class="hidden sm:block"> właśnie tutaj.`,hs:`{brand} to Twoje miejsce na nowoczesne, bogate w funkcje strony link-in-bio oraz szybki, bezpieczny hosting plików`,h1:`Zarejestruj się za darmo`,h2:`Zobacz cennik`,
sh:`Ponad <span class="text-purple-400">{users}</span> osób korzysta z {brand} — Na co czekasz?`,ss:`Twórz bogate w funkcje, konfigurowalne i nowoczesne strony link-in-bio oraz korzystaj z szybkiego i bezpiecznego hostingu plików.`,
sv:`Wyświetlenia profili`,su:`Użytkownicy`,sf:`Wgrane pliki`,sb:`Subskrybenci`,cp:`Zajmij swój profil i załóż konto w kilka minut!`,cb:`Zajmij teraz`,
ph:`Poznaj nasze wyjątkowe plany i dołącz do <span class="text-purple-400">{subs}+</span> subskrybentów`,pf:`Darmowy`,lt:`/Dożywotnio`,fd:`Dla początkujących – połącz wszystkie swoje social media w jednym miejscu.`,
f1:`Podstawowa personalizacja`,f2:`Analityka profilu`,f3:`Podstawowe efekty`,f4:`Dodaj swoje social media`,gs:`Zacznij`,pop:`Najpopularniejszy`,pr:`Premium`,po:`Zapłać raz. Korzystaj na zawsze.`,
pd:`Idealny plan, by odkryć swoją kreatywność i odblokować więcej funkcji.`,p1:`Ekskluzywna odznaka`,p2:`Układy profilu`,p3:`Własne czcionki`,p4:`Animacja maszyny do pisania`,p5:`Specjalne efekty profilu`,p6:`Zaawansowana personalizacja`,p7:`Personalizacja metadanych i SEO`,lm:`Dowiedz się więcej`,
fq:`Najczęściej zadawane pytania`,ct:`Wszystko, czego chcesz, właśnie tutaj.`,cs:`Dołącz do ponad {users}+ osób korzystających z {brand} i stań się częścią naszej dużej społeczności.`,
fdsc:`Twórz bogate w funkcje, konfigurowalne i nowoczesne strony link-in-bio z {brand}.`,gG:`Ogólne`,gR:`Zasoby`,gC:`Kontakt`,gL:`Prawne`,lsu:`Rejestracja`,lrc:`Odzyskaj konto`,lst:`Status strony`,lcl:`Lista zmian`,lcm:`Porównania`,lrd:`Zrealizuj kod`,
lds:`Serwer Discord`,lse:`E-mail wsparcia`,lbe:`E-mail biznesowy`,lle:`E-mail prawny`,ltr:`Regulamin`,lpr:`Polityka prywatności`,lcr:`Polityka praw autorskich`,sst:`Status systemu`,cpy:`Copyright © {year} {brand} — Wszelkie prawa zastrzeżone.`,soon:`Wkrótce`},

es:{nh:`Centro de ayuda`,nc:`Comparar`,nl:`Clasificación`,np:`Precios`,ni:`Iniciar sesión`,ns:`Regístrate gratis`,md:`Panel`,mp:`Mi página`,msw:`Cambiar de cuenta`,mo:`Cerrar sesión`,
ht:`Todo lo que quieres,<br class="hidden sm:block"> justo aquí.`,hs:`{brand} es tu opción para páginas link-in-bio modernas y llenas de funciones, y un alojamiento de archivos rápido y seguro`,h1:`Regístrate gratis`,h2:`Ver precios`,
sh:`Más de <span class="text-purple-400">{users}</span> personas usan {brand} — ¿A qué esperas?`,ss:`Crea páginas link-in-bio modernas, personalizables y llenas de funciones, con alojamiento de archivos rápido y seguro.`,
sv:`Visitas al perfil`,su:`Usuarios`,sf:`Archivos subidos`,sb:`Suscriptores`,cp:`¡Reclama tu perfil y crea una cuenta en minutos!`,cb:`Reclamar ahora`,
ph:`Explora nuestros planes exclusivos y únete a <span class="text-purple-400">{subs}+</span> suscriptores`,pf:`Gratis`,lt:`/De por vida`,fd:`Para principiantes: enlaza todas tus redes en un solo lugar.`,
f1:`Personalización básica`,f2:`Analíticas del perfil`,f3:`Efectos básicos`,f4:`Añade tus redes`,gs:`Empezar`,pop:`Más popular`,pr:`Premium`,po:`Paga una vez. Tuyo para siempre.`,
pd:`El plan perfecto para descubrir tu creatividad y desbloquear más funciones.`,p1:`Insignia exclusiva`,p2:`Diseños de perfil`,p3:`Fuentes personalizadas`,p4:`Animación de máquina de escribir`,p5:`Efectos de perfil especiales`,p6:`Personalización avanzada`,p7:`Personalización de metadatos y SEO`,lm:`Saber más`,
fq:`Preguntas frecuentes`,ct:`Todo lo que quieres, justo aquí.`,cs:`Únete a más de {users}+ personas que usan {brand} y forma parte de nuestra gran comunidad.`,
fdsc:`Crea páginas link-in-bio modernas, personalizables y llenas de funciones con {brand}.`,gG:`General`,gR:`Recursos`,gC:`Contacto`,gL:`Legal`,lsu:`Registrarse`,lrc:`Recuperar cuenta`,lst:`Estado del sitio`,lcl:`Registro de cambios`,lcm:`Comparaciones`,lrd:`Canjear código`,
lds:`Servidor de Discord`,lse:`Correo de soporte`,lbe:`Correo comercial`,lle:`Correo legal`,ltr:`Términos del servicio`,lpr:`Política de privacidad`,lcr:`Política de derechos de autor`,sst:`Estado del sistema`,cpy:`Copyright © {year} {brand} — Todos los derechos reservados.`,soon:`Próximamente`},

pt:{nh:`Central de ajuda`,nc:`Comparar`,nl:`Ranking`,np:`Preços`,ni:`Entrar`,ns:`Cadastre-se grátis`,md:`Painel`,mp:`Minha página`,msw:`Trocar de conta`,mo:`Sair`,
ht:`Tudo o que você quer,<br class="hidden sm:block"> bem aqui.`,hs:`O {brand} é a sua escolha para páginas link-in-bio modernas e cheias de recursos e hospedagem de arquivos rápida e segura`,h1:`Cadastre-se grátis`,h2:`Ver preços`,
sh:`Mais de <span class="text-purple-400">{users}</span> pessoas usam o {brand} — Está esperando o quê?`,ss:`Crie páginas link-in-bio modernas, personalizáveis e cheias de recursos, com hospedagem de arquivos rápida e segura.`,
sv:`Visualizações de perfil`,su:`Usuários`,sf:`Arquivos enviados`,sb:`Assinantes`,cp:`Reivindique seu perfil e crie uma conta em minutos!`,cb:`Reivindicar`,
ph:`Conheça nossos planos exclusivos e junte-se a <span class="text-purple-400">{subs}+</span> assinantes`,pf:`Grátis`,lt:`/Vitalício`,fd:`Para iniciantes: reúna todas as suas redes em um só lugar.`,
f1:`Personalização básica`,f2:`Análises do perfil`,f3:`Efeitos básicos`,f4:`Adicione suas redes`,gs:`Começar`,pop:`Mais popular`,pr:`Premium`,po:`Pague uma vez. Use para sempre.`,
pd:`O plano perfeito para descobrir sua criatividade e desbloquear mais recursos.`,p1:`Emblema exclusivo`,p2:`Layouts de perfil`,p3:`Fontes personalizadas`,p4:`Animação de máquina de escrever`,p5:`Efeitos especiais de perfil`,p6:`Personalização avançada`,p7:`Personalização de metadados e SEO`,lm:`Saiba mais`,
fq:`Perguntas frequentes`,ct:`Tudo o que você quer, bem aqui.`,cs:`Junte-se a mais de {users}+ pessoas que usam o {brand} e faça parte da nossa grande comunidade.`,
fdsc:`Crie páginas link-in-bio modernas, personalizáveis e cheias de recursos com o {brand}.`,gG:`Geral`,gR:`Recursos`,gC:`Contato`,gL:`Legal`,lsu:`Cadastrar-se`,lrc:`Recuperar conta`,lst:`Status do site`,lcl:`Changelog`,lcm:`Comparações`,lrd:`Resgatar código`,
lds:`Servidor do Discord`,lse:`E-mail de suporte`,lbe:`E-mail comercial`,lle:`E-mail jurídico`,ltr:`Termos de Serviço`,lpr:`Política de Privacidade`,lcr:`Política de Direitos Autorais`,sst:`Status do sistema`,cpy:`Copyright © {year} {brand} — Todos os direitos reservados.`,soon:`Em breve`},

fr:{nh:`Centre d'aide`,nc:`Comparer`,nl:`Classement`,np:`Tarifs`,ni:`Connexion`,ns:`S'inscrire gratuitement`,md:`Tableau de bord`,mp:`Ma page`,msw:`Changer de compte`,mo:`Déconnexion`,
ht:`Tout ce que vous voulez,<br class="hidden sm:block"> juste ici.`,hs:`{brand} est votre référence pour des pages link-in-bio modernes et riches en fonctionnalités, avec un hébergement de fichiers rapide et sécurisé`,h1:`S'inscrire gratuitement`,h2:`Voir les tarifs`,
sh:`Plus de <span class="text-purple-400">{users}</span> personnes utilisent {brand} — Qu'attendez-vous ?`,ss:`Créez des pages link-in-bio modernes, personnalisables et riches en fonctionnalités, avec un hébergement de fichiers rapide et sécurisé.`,
sv:`Vues du profil`,su:`Utilisateurs`,sf:`Fichiers envoyés`,sb:`Abonnés`,cp:`Réservez votre profil et créez un compte en quelques minutes !`,cb:`Réserver`,
ph:`Découvrez nos offres exclusives et rejoignez <span class="text-purple-400">{subs}+</span> abonnés`,pf:`Gratuit`,lt:`/À vie`,fd:`Pour les débutants : regroupez tous vos réseaux au même endroit.`,
f1:`Personnalisation de base`,f2:`Statistiques du profil`,f3:`Effets de base`,f4:`Ajoutez vos réseaux`,gs:`Commencer`,pop:`Le plus populaire`,pr:`Premium`,po:`Payez une fois. Gardez pour toujours.`,
pd:`Le plan idéal pour révéler votre créativité et débloquer plus de fonctionnalités.`,p1:`Badge exclusif`,p2:`Mises en page du profil`,p3:`Polices personnalisées`,p4:`Animation machine à écrire`,p5:`Effets de profil spéciaux`,p6:`Personnalisation avancée`,p7:`Personnalisation des métadonnées et du SEO`,lm:`En savoir plus`,
fq:`Questions fréquentes`,ct:`Tout ce que vous voulez, juste ici.`,cs:`Rejoignez plus de {users}+ personnes qui utilisent {brand} et faites partie de notre grande communauté.`,
fdsc:`Créez des pages link-in-bio modernes, personnalisables et riches en fonctionnalités avec {brand}.`,gG:`Général`,gR:`Ressources`,gC:`Contact`,gL:`Mentions légales`,lsu:`S'inscrire`,lrc:`Récupérer le compte`,lst:`État du site`,lcl:`Journal des modifications`,lcm:`Comparatifs`,lrd:`Utiliser un code`,
lds:`Serveur Discord`,lse:`E-mail du support`,lbe:`E-mail professionnel`,lle:`E-mail juridique`,ltr:`Conditions d'utilisation`,lpr:`Politique de confidentialité`,lcr:`Politique de droit d'auteur`,sst:`État du système`,cpy:`Copyright © {year} {brand} — Tous droits réservés.`,soon:`Bientôt disponible`},

nl:{nh:`Helpcentrum`,nc:`Vergelijk`,nl:`Ranglijst`,np:`Prijzen`,ni:`Inloggen`,ns:`Gratis registreren`,md:`Dashboard`,mp:`Mijn pagina`,msw:`Van account wisselen`,mo:`Uitloggen`,
ht:`Alles wat je wilt,<br class="hidden sm:block"> precies hier.`,hs:`{brand} is jouw keuze voor moderne, veelzijdige link-in-bio-pagina's en snelle, veilige bestandshosting`,h1:`Gratis registreren`,h2:`Prijzen bekijken`,
sh:`Meer dan <span class="text-purple-400">{users}</span> mensen gebruiken {brand} — Waar wacht je op?`,ss:`Maak veelzijdige, aanpasbare en moderne link-in-bio-pagina's, met snelle en veilige bestandshosting.`,
sv:`Profielweergaven`,su:`Gebruikers`,sf:`Geüploade bestanden`,sb:`Abonnees`,cp:`Claim je profiel en maak binnen enkele minuten een account aan!`,cb:`Nu claimen`,
ph:`Ontdek onze exclusieve abonnementen en sluit je aan bij <span class="text-purple-400">{subs}+</span> abonnees`,pf:`Gratis`,lt:`/Levenslang`,fd:`Voor beginners: koppel al je socials op één plek.`,
f1:`Basisaanpassing`,f2:`Profielstatistieken`,f3:`Basiseffecten`,f4:`Voeg je socials toe`,gs:`Aan de slag`,pop:`Meest populair`,pr:`Premium`,po:`Eenmalig betalen. Voor altijd van jou.`,
pd:`Het perfecte abonnement om je creativiteit te ontdekken en meer functies te ontgrendelen.`,p1:`Exclusieve badge`,p2:`Profielindelingen`,p3:`Eigen lettertypen`,p4:`Typemachine-animatie`,p5:`Speciale profieleffecten`,p6:`Geavanceerde aanpassing`,p7:`Metadata- en SEO-aanpassing`,lm:`Meer informatie`,
fq:`Veelgestelde vragen`,ct:`Alles wat je wilt, precies hier.`,cs:`Sluit je aan bij meer dan {users}+ mensen die {brand} gebruiken en word deel van onze grote community.`,
fdsc:`Maak veelzijdige, aanpasbare en moderne link-in-bio-pagina's met {brand}.`,gG:`Algemeen`,gR:`Bronnen`,gC:`Contact`,gL:`Juridisch`,lsu:`Registreren`,lrc:`Account herstellen`,lst:`Websitestatus`,lcl:`Wijzigingslogboek`,lcm:`Vergelijkingen`,lrd:`Code inwisselen`,
lds:`Discord-server`,lse:`Support-e-mail`,lbe:`Zakelijke e-mail`,lle:`Juridische e-mail`,ltr:`Servicevoorwaarden`,lpr:`Privacybeleid`,lcr:`Auteursrechtbeleid`,sst:`Systeemstatus`,cpy:`Copyright © {year} {brand} — Alle rechten voorbehouden.`,soon:`Binnenkort beschikbaar`},

tr:{nh:`Yardım Merkezi`,nc:`Karşılaştır`,nl:`Sıralama`,np:`Fiyatlandırma`,ni:`Giriş Yap`,ns:`Ücretsiz Kaydol`,md:`Panel`,mp:`Sayfam`,msw:`Hesap Değiştir`,mo:`Çıkış Yap`,
ht:`İstediğin her şey,<br class="hidden sm:block"> tam burada.`,hs:`{brand}; modern, özellik dolu link-in-bio sayfaları ve hızlı, güvenli dosya barındırma için tek adresin`,h1:`Ücretsiz Kaydol`,h2:`Fiyatları Gör`,
sh:`<span class="text-purple-400">{users}</span> kişiden fazlası {brand} kullanıyor — Sen neyi bekliyorsun?`,ss:`Özellik dolu, özelleştirilebilir ve modern link-in-bio sayfaları oluştur; hızlı ve güvenli dosya barındırmanın keyfini çıkar.`,
sv:`Profil Görüntüleme`,su:`Kullanıcı`,sf:`Dosya Yükleme`,sb:`Abone`,cp:`Profilini sahiplen ve dakikalar içinde hesap oluştur!`,cb:`Hemen Sahiplen`,
ph:`Özel planlarımızı keşfet ve <span class="text-purple-400">{subs}+</span> aboneye katıl`,pf:`Ücretsiz`,lt:`/Ömür boyu`,fd:`Yeni başlayanlar için: tüm sosyal medya hesaplarını tek yerde topla.`,
f1:`Temel Özelleştirme`,f2:`Profil Analitiği`,f3:`Temel Efektler`,f4:`Sosyal Hesaplarını Ekle`,gs:`Başla`,pop:`En Popüler`,pr:`Premium`,po:`Bir kez öde. Sonsuza dek kullan.`,
pd:`Yaratıcılığını keşfetmek ve daha fazla özelliğin kilidini açmak için mükemmel plan.`,p1:`Özel Rozet`,p2:`Profil Düzenleri`,p3:`Özel Yazı Tipleri`,p4:`Daktilo Animasyonu`,p5:`Özel Profil Efektleri`,p6:`Gelişmiş Özelleştirme`,p7:`Meta Veri ve SEO Özelleştirme`,lm:`Daha Fazla Bilgi`,
fq:`Sık Sorulan Sorular`,ct:`İstediğin her şey, tam burada.`,cs:`{users}+ kişiden fazlasının kullandığı {brand} topluluğuna katıl ve büyük topluluğumuzun bir parçası ol.`,
fdsc:`{brand} ile özellik dolu, özelleştirilebilir ve modern link-in-bio sayfaları oluştur.`,gG:`Genel`,gR:`Kaynaklar`,gC:`İletişim`,gL:`Yasal`,lsu:`Kaydol`,lrc:`Hesabı Kurtar`,lst:`Site Durumu`,lcl:`Değişiklik Günlüğü`,lcm:`Karşılaştırmalar`,lrd:`Kod Kullan`,
lds:`Discord Sunucusu`,lse:`Destek E-postası`,lbe:`İş E-postası`,lle:`Hukuk E-postası`,ltr:`Hizmet Şartları`,lpr:`Gizlilik Politikası`,lcr:`Telif Hakkı Politikası`,sst:`Sistem Durumu`,cpy:`Telif Hakkı © {year} {brand} — Tüm hakları saklıdır.`,soon:`Çok yakında`},

ru:{nh:`Центр помощи`,nc:`Сравнение`,nl:`Рейтинг`,np:`Тарифы`,ni:`Войти`,ns:`Регистрация бесплатно`,md:`Панель`,mp:`Моя страница`,msw:`Сменить аккаунт`,mo:`Выйти`,
ht:`Всё, что ты хочешь,<br class="hidden sm:block"> прямо здесь.`,hs:`{brand} — твой выбор для современных функциональных link-in-bio страниц и быстрого, безопасного хостинга файлов`,h1:`Зарегистрироваться бесплатно`,h2:`Посмотреть тарифы`,
sh:`Более <span class="text-purple-400">{users}</span> человек используют {brand} — Чего ты ждёшь?`,ss:`Создавай функциональные, настраиваемые и современные link-in-bio страницы с быстрым и безопасным хостингом файлов.`,
sv:`Просмотры профилей`,su:`Пользователи`,sf:`Загрузки файлов`,sb:`Подписчики`,cp:`Займи свой профиль и создай аккаунт за пару минут!`,cb:`Занять`,
ph:`Изучи наши эксклюзивные тарифы и присоединяйся к <span class="text-purple-400">{subs}+</span> подписчикам`,pf:`Бесплатно`,lt:`/Навсегда`,fd:`Для начинающих: собери все свои соцсети в одном месте.`,
f1:`Базовая кастомизация`,f2:`Аналитика профиля`,f3:`Базовые эффекты`,f4:`Добавь свои соцсети`,gs:`Начать`,pop:`Самый популярный`,pr:`Premium`,po:`Заплати один раз. Пользуйся всегда.`,
pd:`Идеальный тариф, чтобы раскрыть свою креативность и получить больше возможностей.`,p1:`Эксклюзивный значок`,p2:`Макеты профиля`,p3:`Свои шрифты`,p4:`Анимация печатной машинки`,p5:`Особые эффекты профиля`,p6:`Расширенная кастомизация`,p7:`Настройка метаданных и SEO`,lm:`Подробнее`,
fq:`Частые вопросы`,ct:`Всё, что ты хочешь, прямо здесь.`,cs:`Присоединяйся к более чем {users}+ людей, которые используют {brand}, и стань частью нашего большого сообщества.`,
fdsc:`Создавай функциональные, настраиваемые и современные link-in-bio страницы с {brand}.`,gG:`Общее`,gR:`Ресурсы`,gC:`Контакты`,gL:`Правовая информация`,lsu:`Регистрация`,lrc:`Восстановить аккаунт`,lst:`Статус сайта`,lcl:`Список изменений`,lcm:`Сравнения`,lrd:`Активировать код`,
lds:`Сервер Discord`,lse:`Почта поддержки`,lbe:`Деловая почта`,lle:`Юридическая почта`,ltr:`Условия использования`,lpr:`Политика конфиденциальности`,lcr:`Политика авторских прав`,sst:`Статус системы`,cpy:`Copyright © {year} {brand} — Все права защищены.`,soon:`Скоро`},

id:{nh:`Pusat Bantuan`,nc:`Bandingkan`,nl:`Papan Peringkat`,np:`Harga`,ni:`Masuk`,ns:`Daftar Gratis`,md:`Dasbor`,mp:`Halaman Saya`,msw:`Ganti Akun`,mo:`Keluar`,
ht:`Semua yang kamu mau,<br class="hidden sm:block"> ada di sini.`,hs:`{brand} adalah pilihan utamamu untuk halaman link-in-bio modern yang kaya fitur dan hosting file yang cepat dan aman`,h1:`Daftar Gratis`,h2:`Lihat Harga`,
sh:`Lebih dari <span class="text-purple-400">{users}</span> orang menggunakan {brand} — Tunggu apa lagi?`,ss:`Buat halaman link-in-bio yang kaya fitur, dapat disesuaikan, dan modern, dengan hosting file yang cepat dan aman.`,
sv:`Tayangan Profil`,su:`Pengguna`,sf:`Unggahan File`,sb:`Pelanggan`,cp:`Klaim profilmu dan buat akun dalam hitungan menit!`,cb:`Klaim Sekarang`,
ph:`Jelajahi paket eksklusif kami dan bergabung dengan <span class="text-purple-400">{subs}+</span> pelanggan`,pf:`Gratis`,lt:`/Seumur hidup`,fd:`Untuk pemula, tautkan semua media sosialmu di satu tempat.`,
f1:`Kustomisasi Dasar`,f2:`Analitik Profil`,f3:`Efek Dasar`,f4:`Tambahkan Media Sosialmu`,gs:`Mulai`,pop:`Paling Populer`,pr:`Premium`,po:`Bayar sekali. Pakai selamanya.`,
pd:`Paket sempurna untuk menemukan kreativitasmu dan membuka lebih banyak fitur.`,p1:`Lencana Eksklusif`,p2:`Tata Letak Profil`,p3:`Font Kustom`,p4:`Animasi Mesin Ketik`,p5:`Efek Profil Spesial`,p6:`Kustomisasi Lanjutan`,p7:`Kustomisasi Metadata & SEO`,lm:`Pelajari Selengkapnya`,
fq:`Pertanyaan yang Sering Diajukan`,ct:`Semua yang kamu mau, ada di sini.`,cs:`Bergabunglah dengan lebih dari {users}+ orang yang menggunakan {brand} dan jadilah bagian dari komunitas besar kami.`,
fdsc:`Buat halaman link-in-bio yang kaya fitur, dapat disesuaikan, dan modern dengan {brand}.`,gG:`Umum`,gR:`Sumber Daya`,gC:`Kontak`,gL:`Legal`,lsu:`Daftar`,lrc:`Pulihkan Akun`,lst:`Status Situs`,lcl:`Catatan Perubahan`,lcm:`Perbandingan`,lrd:`Tukar Kode`,
lds:`Server Discord`,lse:`Email Dukungan`,lbe:`Email Bisnis`,lle:`Email Hukum`,ltr:`Ketentuan Layanan`,lpr:`Kebijakan Privasi`,lcr:`Kebijakan Hak Cipta`,sst:`Status Sistem`,cpy:`Hak Cipta © {year} {brand} — Semua hak dilindungi.`,soon:`Segera hadir`}
};

function tr(k) {
  const d = I18N[VX.lang] || I18N.en;
  return d[k] != null ? d[k] : (I18N.en[k] != null ? I18N.en[k] : k);
}
function fmtT(t) {
  return t.replace(/\{(brand|users|subs|year)\}/g, (m, k) => VX[k]);
}
function applyLang(code) {
  if (!I18N[code]) code = 'en';
  VX.lang = code;
  document.documentElement.lang = code === 'pt' ? 'pt-BR' : code;
  document.querySelectorAll('[data-i18n]').forEach((el) => {
    const v = fmtT(tr(el.dataset.i18n));
    if (el.hasAttribute('data-html')) el.innerHTML = v; else el.textContent = v;
  });
  document.querySelectorAll('#lang-panel .lang-item').forEach((b) => {
    const on = b.dataset.lang === code;
    b.setAttribute('aria-selected', on ? 'true' : 'false');
    if (on) {
      document.getElementById('lang-flag').textContent = b.dataset.flag;
      document.getElementById('lang-name').textContent = b.dataset.name;
      document.getElementById('lang-region').textContent = '(' + b.dataset.region + ')';
    }
  });
}
(function () {
  const menu = document.getElementById('lang-menu');
  if (!menu) return;
  const btn = document.getElementById('lang-btn');
  const setOpen = (o) => { menu.classList.toggle('open', o); btn.setAttribute('aria-expanded', o ? 'true' : 'false'); };
  btn.addEventListener('click', (e) => { e.stopPropagation(); setOpen(!menu.classList.contains('open')); });
  document.addEventListener('click', (e) => { if (!menu.contains(e.target)) setOpen(false); });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') setOpen(false); });
  document.querySelectorAll('#lang-panel .lang-item').forEach((b) => {
    b.addEventListener('click', () => {
      applyLang(b.dataset.lang);
      try { localStorage.setItem('vx_lang', b.dataset.lang); } catch (e) {}
      setOpen(false);
    });
  });
  let saved = null;
  try { saved = localStorage.getItem('vx_lang'); } catch (e) {}
  if (saved && saved !== 'en' && I18N[saved]) applyLang(saved);
})();

  </script>
</body>
</html>
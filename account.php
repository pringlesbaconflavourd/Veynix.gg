<?php
declare(strict_types=1);
@ini_set('upload_max_filesize', '8192M');
@ini_set('post_max_size', '8192M');
@ini_set('max_execution_time', '0');
@ini_set('max_input_time', '0');
@ini_set('memory_limit', '1024M');
require_once __DIR__ . '/db.php';
require_once __DIR__ . '/icons.php';
vaynix_security_headers();
vaynix_session_start();
$brand = vaynix_cfg('app.brand') ?: 'vaynix.gg';

if (isset($_GET['logout'])) {
  vaynix_logout();
  header('Location: index.php');
  exit;
}

$row = vaynix_current_user();
if (!$row) {
  header('Location: login.php');
  exit;
}

$userId = (int)$row['id'];
$tab = preg_replace('/[^a-z]/', '', (string)($_GET['tab'] ?? 'overview'));
$sub = preg_replace('/[^a-z]/', '', (string)($_GET['sub'] ?? ''));
$allowed = ['overview','analytics','badges','settings','customize','links','premium','imagehost','templates'];
if (!in_array($tab, $allowed, true)) $tab = 'overview';

$flash = '';
$flashErr = '';
if (!empty($_GET['oauth_ok'])) $flash = (string)$_GET['oauth_ok'];
if (!empty($_GET['oauth_error'])) $flashErr = (string)$_GET['oauth_error'];

if ($_SERVER['REQUEST_METHOD'] === 'POST' && vaynix_csrf_verify()) {
  $action = (string)($_POST['action'] ?? '');
  if ($action === 'add_link') {
    $res = vaynix_add_link($userId, (string)($_POST['platform'] ?? 'custom'), (string)($_POST['url'] ?? ''), (string)($_POST['label'] ?? '') ?: null);
    if ($res['ok']) { $flash = 'Link added.'; $tab = 'links'; }
    else $flashErr = $res['error'] ?? 'Failed';
  } elseif ($action === 'delete_link') {
    vaynix_delete_link($userId, (int)($_POST['link_id'] ?? 0));
    $flash = 'Link removed.';
    $tab = 'links';
  } elseif ($action === 'unlink_oauth') {
    $prov = (string)($_POST['provider'] ?? '');
    $res = vaynix_unlink_oauth($userId, $prov);
    if ($res['ok']) $flash = ucfirst($prov) . ' unlinked.';
    else $flashErr = $res['error'] ?? 'Could not unlink';
    $tab = 'settings';
  } elseif ($action === 'change_email') {
    $tab = 'settings';
    $newEmail = strtolower(trim((string)($_POST['new_email'] ?? '')));
    $password = (string)($_POST['password'] ?? '');
    if ($newEmail === '' || !filter_var($newEmail, FILTER_VALIDATE_EMAIL)) {
      $flashErr = 'Enter a valid email address.';
    } elseif (strlen($newEmail) > 190) {
      $flashErr = 'Email is too long.';
    } else {
      $res = ['ok' => false, 'error' => 'Could not update email.'];
      if (function_exists('vaynix_change_email')) {
        try { $res = vaynix_change_email($userId, $newEmail, $password); } catch (Throwable $e) { $res = ['ok' => false, 'error' => $e->getMessage()]; }
      } elseif (function_exists('vaynix_update_email')) {
        try { $res = vaynix_update_email($userId, $newEmail, $password); } catch (Throwable $e) { $res = ['ok' => false, 'error' => $e->getMessage()]; }
      } elseif (function_exists('vaynix_set_user_email')) {
        try { $res = vaynix_set_user_email($userId, $newEmail); } catch (Throwable $e) { $res = ['ok' => false, 'error' => $e->getMessage()]; }
      } else {
        // Fallback: direct PDO update (users table)
        $pdo = null;
        foreach (['vaynix_db', 'vaynix_pdo', 'vaynix_get_db', 'vaynix_connect', 'get_db'] as $fn) {
          if (function_exists($fn)) {
            try { $x = $fn(); if ($x instanceof PDO) { $pdo = $x; break; } } catch (Throwable $e) {}
          }
        }
        if ($pdo) {
          try {
            // Optional password check if password column exists and was provided
            if ($password !== '') {
              $st = $pdo->prepare('SELECT password, password_hash, pass FROM users WHERE id = ? LIMIT 1');
              try {
                $st->execute([$userId]);
                $urow = $st->fetch(PDO::FETCH_ASSOC) ?: [];
                $hash = (string)($urow['password'] ?? $urow['password_hash'] ?? $urow['pass'] ?? '');
                if ($hash !== '' && function_exists('password_verify') && !password_verify($password, $hash)) {
                  $res = ['ok' => false, 'error' => 'Incorrect password.'];
                }
              } catch (Throwable $e) { /* password column may not exist */ }
            }
            if (empty($res['error']) || ($res['error'] ?? '') === 'Could not update email.') {
              // uniqueness check
              $chk = $pdo->prepare('SELECT id FROM users WHERE email = ? AND id <> ? LIMIT 1');
              $chk->execute([$newEmail, $userId]);
              if ($chk->fetch()) {
                $res = ['ok' => false, 'error' => 'This email is already in use.'];
              } else {
                $upd = $pdo->prepare('UPDATE users SET email = ? WHERE id = ?');
                $upd->execute([$newEmail, $userId]);
                $res = ['ok' => true];
              }
            }
          } catch (Throwable $e) {
            $res = ['ok' => false, 'error' => 'Database error while updating email.'];
          }
        }
      }
      if (!empty($res['ok'])) {
        $flash = 'Email updated successfully.';
        // refresh row email for this request
        $row['email'] = $newEmail;
        $email = $newEmail;
      } else {
        $flashErr = $res['error'] ?? 'Could not update email.';
      }
    }
  } elseif ($action === 'change_password') {
    $tab = 'settings';
    $current = (string)($_POST['current_password'] ?? '');
    $newPass = (string)($_POST['new_password'] ?? '');
    $confirm = (string)($_POST['confirm_password'] ?? '');
    if (strlen($newPass) < 8) {
      $flashErr = 'New password must be at least 8 characters.';
    } elseif ($newPass !== $confirm) {
      $flashErr = 'New passwords do not match.';
    } else {
      $res = ['ok' => false, 'error' => 'Could not change password.'];
      if (function_exists('vaynix_change_password')) {
        try { $res = vaynix_change_password($userId, $current, $newPass); } catch (Throwable $e) { $res = ['ok' => false, 'error' => $e->getMessage()]; }
      } elseif (function_exists('vaynix_update_password')) {
        try { $res = vaynix_update_password($userId, $current, $newPass); } catch (Throwable $e) { $res = ['ok' => false, 'error' => $e->getMessage()]; }
      } else {
        $pdo = null;
        foreach (['vaynix_db', 'vaynix_pdo', 'vaynix_get_db', 'vaynix_connect', 'get_db'] as $fn) {
          if (function_exists($fn)) {
            try { $x = $fn(); if ($x instanceof PDO) { $pdo = $x; break; } } catch (Throwable $e) {}
          }
        }
        if ($pdo) {
          try {
            $st = $pdo->prepare('SELECT password, password_hash, pass FROM users WHERE id = ? LIMIT 1');
            $hash = '';
            try {
              $st->execute([$userId]);
              $urow = $st->fetch(PDO::FETCH_ASSOC) ?: [];
              $hash = (string)($urow['password'] ?? $urow['password_hash'] ?? $urow['pass'] ?? '');
            } catch (Throwable $e) {}
            if ($hash !== '' && $current !== '' && function_exists('password_verify') && !password_verify($current, $hash)) {
              $res = ['ok' => false, 'error' => 'Current password is incorrect.'];
            } else {
              $newHash = password_hash($newPass, PASSWORD_DEFAULT);
              $okUp = false;
              foreach (['password', 'password_hash', 'pass'] as $col) {
                try {
                  $upd = $pdo->prepare("UPDATE users SET `$col` = ? WHERE id = ?");
                  $upd->execute([$newHash, $userId]);
                  $okUp = true;
                  break;
                } catch (Throwable $e) {}
              }
              $res = $okUp ? ['ok' => true] : ['ok' => false, 'error' => 'Password column not found.'];
            }
          } catch (Throwable $e) {
            $res = ['ok' => false, 'error' => 'Database error while changing password.'];
          }
        }
      }
      if (!empty($res['ok'])) $flash = 'Password changed successfully.';
      else $flashErr = $res['error'] ?? 'Could not change password.';
    }
  } elseif ($action === 'save_profile') {
    $fields = [];
    $mapStr = [
      'display_name','description','location','meta_title','meta_description',
      'enter_text','enter_subtitle','layout','animation','cursor_effect',
      'accent_color','text_color','bg_color','icon_color','cursor_color',
    ];
    foreach ($mapStr as $k) {
      if (!array_key_exists($k, $_POST)) continue;
      $v = trim((string)$_POST[$k]);
      if (in_array($k, ['layout','animation','cursor_effect'], true)) {
        $v = preg_replace('/[^a-z]/', '', $v) ?: 'none';
      }
      if (str_ends_with($k, '_color')) {
        $v = preg_replace('/[^#a-fA-F0-9]/', '', $v) ?: '#7c3aed';
      }
      $fields[$k] = $v;
    }
    if (array_key_exists('opacity', $_POST)) {
      $fields['opacity'] = max(0, min(100, (int)$_POST['opacity']));
    }
    if (array_key_exists('blur_px', $_POST)) {
      $fields['blur_px'] = max(0, min(80, (int)$_POST['blur_px']));
    }
    // toggles: only update when form includes the toggle group marker
    if (!empty($_POST['toggle_group'])) {
      $asOn = static function (string $k): int {
        if (!array_key_exists($k, $_POST)) return 0;
        $v = $_POST[$k];
        if (is_array($v)) $v = end($v); // hidden 0 + checkbox 1 → last wins
        return ((string)$v === '1' || $v === 1 || $v === true || $v === 'on') ? 1 : 0;
      };
      $fields['monochrome_icons'] = $asOn('monochrome_icons');
      $fields['animated_title'] = $asOn('animated_title');
      $fields['volume_control'] = $asOn('volume_control');
      $fields['hide_views'] = $asOn('hide_views');
    }
    $ok = true;
    if ($fields) {
      try {
        $ok = vaynix_save_profile($userId, $fields) && $ok;
      } catch (Throwable $e) {
        // Retry without unknown columns (older schemas)
        $safe = $fields;
        foreach (['animation','cursor_effect','cursor_color','layout','icon_color'] as $maybe) {
          unset($safe[$maybe]);
        }
        try { $ok = vaynix_save_profile($userId, $safe) && $ok; }
        catch (Throwable $e2) { $flashErr = 'Profile save failed'; $ok = false; }
      }
    }
    // Merge extras with existing so we never wipe unrelated keys
    $prevProfile = function_exists('vaynix_get_profile') ? (vaynix_get_profile($userId) ?: []) : [];
    $extra = function_exists('vaynix_profile_extra') ? vaynix_profile_extra($prevProfile) : [];
    if (!is_array($extra)) $extra = [];

    if (array_key_exists('discord_activity', $_POST)) {
      $extra['discord_activity'] = trim((string)$_POST['discord_activity']);
    }
    if (array_key_exists('discord_status', $_POST)) {
      $st = (string)$_POST['discord_status'];
      $extra['discord_status'] = in_array($st, ['online','idle','dnd','offline'], true) ? $st : 'online';
    }
    if (array_key_exists('audio_title', $_POST)) {
      $extra['audio_title'] = trim((string)$_POST['audio_title']);
    }
    if (array_key_exists('audio_url', $_POST)) {
      $extra['audio_url'] = trim((string)$_POST['audio_url']);
    }
    if (!empty($_POST['badges_group'])) {
      $extra['badges'] = [
        'million' => !empty($_POST['badge_million']),
        'verified' => !empty($_POST['badge_verified']),
        'premium' => !empty($_POST['badge_premium']),
        'gifter' => !empty($_POST['badge_gifter']),
        'hone' => !empty($_POST['badge_hone']),
      ];
      $extra['monochrome_badges'] = !empty($_POST['monochrome_badges']);
      if (array_key_exists('badge_color', $_POST)) {
        $c = preg_replace('/[^#a-fA-F0-9]/', '', (string)$_POST['badge_color']);
        $extra['badge_color'] = $c ?: '#ffffff';
      }
    }
    // Persist every Customize / Premium control
    $customKeys = [
      'profile_font','background_effect','username_effect','profile_widget','discord_idle_text',
      'gradient_color','background_effect_color','avatar_ring','custom_cursor_url','language',
      'parallax_animation','click_sound','typewriter_enabled','typewriter_texts','typewriter_speed',
      'typewriter_delete_speed','font_size','letter_spacing','meta_image','meta_favicon','meta_overlay',
      'btn_align','btn_show_url','btn_shadow','btn_radius','layout_buttons','enter_icon',
    ];
    foreach ($customKeys as $key) {
      if (array_key_exists($key, $_POST)) {
        $extra[$key] = is_array($_POST[$key]) ? $_POST[$key] : trim((string)$_POST[$key]);
      }
    }
    // Boolean extras (hidden 0/1 or checkbox)
    $boolKeys = [
      'discord_guild_tag','discord_show_badges','glow_username','glow_socials','glow_badges',
      'profile_gradient','use_discord_avatar','discord_avatar_decoration','swap_box_colors',
      'parallax_animation','typewriter_enabled','btn_show_url','btn_shadow','meta_overlay',
    ];
    if (isset($_POST['customize_group']) || isset($_POST['toggle_group'])) {
      foreach ($boolKeys as $key) {
        if (array_key_exists($key, $_POST)) {
          $v = $_POST[$key];
          $extra[$key] = ($v === '1' || $v === 1 || $v === true || $v === 'true' || $v === 'on');
        } elseif (isset($_POST['customize_group']) && in_array($key, [
          'glow_username','glow_socials','glow_badges','profile_gradient','use_discord_avatar',
          'discord_avatar_decoration','swap_box_colors','discord_guild_tag','discord_show_badges',
        ], true)) {
          // checkbox-style: missing means off when customize form was submitted
          if (in_array($key, ['use_discord_avatar','discord_avatar_decoration','swap_box_colors'], true)) {
            $extra[$key] = !empty($_POST[$key]);
          }
        }
      }
    }
    if (isset($_POST['customize_group'])) {
      $be = (string)($_POST['background_effect'] ?? ($extra['background_effect'] ?? 'none'));
      $ue = (string)($_POST['username_effect'] ?? ($extra['username_effect'] ?? 'none'));
      $pw = (string)($_POST['profile_widget'] ?? ($extra['profile_widget'] ?? 'discord'));
      $ar = (string)($_POST['avatar_ring'] ?? ($extra['avatar_ring'] ?? 'purple'));
      $extra['background_effect'] = preg_match('/^(none|dither|plasma|aurora|snowflakes|rain|blurred|night_time)$/', $be) ? $be : 'none';
      $extra['username_effect'] = preg_match('/^(none|typewriter|rainbow|fuzzy|shuffle|particles|blue|green|red|white|yellow)$/', $ue) ? $ue : 'none';
      $extra['profile_widget'] = preg_match('/^(disabled|discord|youtube|spotify|discord_server|telegram|roblox|github|lastfm|weather|timezone)$/', $pw) ? $pw : 'discord';
      $extra['avatar_ring'] = preg_match('/^(none|purple|rainbow|gold|fire|ice)$/', $ar) ? $ar : 'purple';
      // force glow/grad from hidden 0/1 (always explicit)
      foreach (['glow_username','glow_socials','glow_badges','profile_gradient'] as $gk) {
        $extra[$gk] = array_key_exists($gk, $_POST) && ((string)$_POST[$gk] === '1' || $_POST[$gk] === 1);
      }
      foreach (['use_discord_avatar','discord_avatar_decoration','swap_box_colors'] as $gk) {
        // hidden 0 + checkbox 1 pattern → last value wins; treat '1' as on
        $extra[$gk] = isset($_POST[$gk]) && ((string)$_POST[$gk] === '1' || $_POST[$gk] === 1 || $_POST[$gk] === true);
      }
    }
    try {
      $ok = vaynix_save_profile_extra($userId, $extra) && $ok;
    } catch (Throwable $e) {
      $flashErr = ($flashErr ? $flashErr.' ' : '') . 'Extra settings save failed';
      $ok = false;
    }
    // File uploads (avatar / background / audio)
    foreach (['avatar' => 'avatar_path', 'background' => 'bg_path'] as $field => $col) {
      if (empty($_FILES['asset_'.$field]) || !is_array($_FILES['asset_'.$field])) continue;
      $up = vaynix_handle_asset_upload($userId, $field, $_FILES['asset_'.$field]);
      if (!empty($up['skipped'])) continue;
      if (empty($up['ok'])) {
        $flashErr = ($flashErr ? $flashErr.' ' : '') . ($up['error'] ?? 'Upload error');
        $ok = false;
        continue;
      }
      if (!vaynix_save_profile($userId, [$col => $up['path']])) {
        $ok = false;
        $flashErr = 'Could not save upload path';
      } else {
        $ok = true;
      }
    }
    if (!empty($_FILES['asset_audio']) && is_array($_FILES['asset_audio'])) {
      $up = vaynix_handle_asset_upload($userId, 'audio', $_FILES['asset_audio']);
      if (empty($up['skipped'])) {
        if (empty($up['ok'])) {
          $flashErr = ($flashErr ? $flashErr.' ' : '') . ($up['error'] ?? 'Audio upload error');
          $ok = false;
        } else {
          $ok = vaynix_save_profile_extra($userId, ['audio_url' => $up['path']]) && $ok;
        }
      }
    }
    // Enter screen icon upload → profile extra `enter_icon`
    if (!empty($_FILES['asset_enter_icon']) && is_array($_FILES['asset_enter_icon'])
        && (int)($_FILES['asset_enter_icon']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE) {
      $up = null;
      if (function_exists('vaynix_handle_asset_upload')) {
        foreach (['enter_icon', 'enter', 'avatar', 'background'] as $kind) {
          try {
            $try = vaynix_handle_asset_upload($userId, $kind, $_FILES['asset_enter_icon']);
            if (!empty($try['ok']) && !empty($try['path'])) { $up = $try; break; }
            if (empty($up) && !empty($try['error'])) $up = $try;
          } catch (Throwable $e) {}
        }
      }
      if (!empty($up['ok']) && !empty($up['path'])) {
        $ok = vaynix_save_profile_extra($userId, ['enter_icon' => $up['path']]) && $ok;
      } elseif (!empty($up['error'])) {
        $flashErr = ($flashErr ? $flashErr.' ' : '') . $up['error'];
        $ok = false;
      }
    }
    if (!empty($_POST['clear_enter_icon'])) {
      vaynix_save_profile_extra($userId, ['enter_icon' => '']);
    }
    // Metadata images
    foreach (['meta_image' => 'meta_image', 'meta_favicon' => 'meta_favicon'] as $fileKey => $extraKey) {
      $fk = 'asset_' . $fileKey;
      if (empty($_FILES[$fk]) || !is_array($_FILES[$fk])) continue;
      if ((int)($_FILES[$fk]['error'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_NO_FILE) continue;
      $up = null;
      foreach (['avatar', 'background'] as $kind) {
        try {
          $try = vaynix_handle_asset_upload($userId, $kind, $_FILES[$fk]);
          if (!empty($try['ok']) && !empty($try['path'])) { $up = $try; break; }
          if (empty($up) && !empty($try['error'])) $up = $try;
        } catch (Throwable $e) {}
      }
      if (!empty($up['ok']) && !empty($up['path'])) {
        $ok = vaynix_save_profile_extra($userId, [$extraKey => $up['path']]) && $ok;
      } elseif (!empty($up['error'])) {
        $flashErr = ($flashErr ? $flashErr.' ' : '') . $up['error'];
        $ok = false;
      }
    }

    if ($ok && empty($flashErr)) $flash = 'Saved to database.';
    elseif (!$ok && empty($flashErr)) $flashErr = 'Could not save. Check database connection.';
    $tab = (string)($_POST['return_tab'] ?? $tab);
    $sub = (string)($_POST['return_sub'] ?? $sub);
  }
}

$row = vaynix_user_by_id($userId) ?: $row;
$profile = vaynix_get_profile($userId);
$extra = vaynix_profile_extra($profile);
$links = vaynix_get_links($userId);
$analytics = vaynix_analytics_summary($userId, 3);
$analytics14 = vaynix_analytics_summary($userId, 14);
$daily = vx_daily_views($userId, 14);
$conn = vaynix_connections_status($row);
$username = $row['username'];
$uid = (int)$row['uid'];
$views = (int)$row['profile_views'];
$email = $row['email'];
$display = $profile['display_name'] ?: $username;
$profileUrl = 'profile.php?u=' . urlencode($username);
$avatarUrl = trim((string)($profile['avatar_path'] ?? ''));
if ($avatarUrl !== '' && !preg_match('#^(https?:)?//#i', $avatarUrl) && strpos($avatarUrl, 'data:') !== 0) $avatarUrl = ltrim($avatarUrl, '/');

$accountOpen = in_array($tab, ['overview','analytics','badges','settings'], true);
$premiumOpen = ($tab === 'premium');

$socialIcons = [
  'snapchat'=>'SC','youtube'=>'YT','discord'=>'DC','spotify'=>'SP','instagram'=>'IG','x'=>'X',
  'tiktok'=>'TT','telegram'=>'TG','soundcloud'=>'SC','paypal'=>'PP','github'=>'GH','roblox'=>'RB',
  'cashapp'=>'CA','venmo'=>'VM','playstation'=>'PS','xbox'=>'XB','twitch'=>'TW','reddit'=>'RD',
  'vk'=>'VK','steam'=>'ST','linkedin'=>'LI','facebook'=>'FB','kick'=>'KK','custom'=>'URL',
];

function is_on($v): string { return !empty($v) ? 'on' : ''; }

function vx_daily_views(int $uid, int $days): array {
  $out = [];
  for ($i = $days - 1; $i >= 0; $i--) $out[date('Y-m-d', strtotime("-$i day"))] = 0;
  foreach (['vaynix_analytics_daily', 'vaynix_daily_views', 'vaynix_views_by_day', 'vaynix_profile_views_daily'] as $fn) {
    if (!function_exists($fn)) continue;
    try {
      $r = $fn($uid, $days);
      if (!is_array($r)) continue;
      foreach ($r as $k => $v) {
        if (is_array($v)) {
          $dk = substr((string)($v['day'] ?? $v['date'] ?? $v['d'] ?? ''), 0, 10);
          $vv = (int)($v['views'] ?? $v['count'] ?? $v['n'] ?? $v['c'] ?? 0);
          if ($dk !== '' && isset($out[$dk])) $out[$dk] = $vv;
        } elseif (isset($out[(string)$k])) {
          $out[(string)$k] = (int)$v;
        }
      }
      return $out;
    } catch (Throwable $e) {}
  }
  $pdo = null;
  foreach (['vaynix_db', 'vaynix_pdo', 'vaynix_get_db', 'vaynix_connect', 'get_db'] as $fn) {
    if (function_exists($fn)) { try { $x = $fn(); if ($x instanceof PDO) { $pdo = $x; break; } } catch (Throwable $e) {} }
  }
  if ($pdo) {
    $since = date('Y-m-d 00:00:00', strtotime('-' . ($days - 1) . ' day'));
    foreach ([
      ['profile_views', 'user_id', 'created_at'], ['profile_view_events', 'user_id', 'created_at'],
      ['analytics_events', 'user_id', 'created_at'], ['page_views', 'user_id', 'created_at'],
      ['views', 'user_id', 'created_at'], ['visits', 'user_id', 'created_at'], ['analytics', 'user_id', 'created_at'],
      ['profile_views', 'profile_id', 'created_at'], ['profile_views', 'user_id', 'viewed_at'],
    ] as [$t, $u, $c]) {
      try {
        $st = $pdo->prepare("SELECT DATE($c) AS d, COUNT(*) AS n FROM $t WHERE $u = ? AND $c >= ? GROUP BY DATE($c)");
        $st->execute([$uid, $since]);
        foreach ($st->fetchAll(PDO::FETCH_ASSOC) as $r) { if (isset($out[$r['d']])) $out[$r['d']] = (int)$r['n']; }
        return $out;
      } catch (Throwable $e) {}
    }
  }
  return $out;
}

?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Account — <?= htmlspecialchars($brand) ?></title>
  <script src="https://cdn.tailwindcss.com"></script>
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap" rel="stylesheet" />
  <style>
    :root {
      --bg: #08080b;
      --side: #0a0a0e;
      --panel: #0e0e12;
      --panel-hover: #141418;
      --border: #1c1c24;
      --border-purple: #3d2a52;
      --text: #f0f0f5;
      --muted: #8b8b9a;
      --purple: #8b5cf6;
      --purple-2: #6d28d9;
      --purple-deep: #1e0f2e;
    }
    * { box-sizing: border-box; }
    body {
      font-family: Inter, system-ui, -apple-system, sans-serif;
      background: var(--bg);
      color: var(--text);
      margin: 0;
      -webkit-font-smoothing: antialiased;
    }
    a { color: inherit; }
    .sidebar {
      background: var(--side);
      border-right: 1px solid var(--border);
      width: 260px;
    }
    .nav-item {
      display: flex; align-items: center; gap: 10px;
      padding: 8px 12px; border-radius: 10px;
      font-size: 13.5px; color: #9a9aab;
      text-decoration: none; transition: background .12s, color .12s;
      border: 1px solid transparent;
      width: 100%; background: transparent; cursor: pointer;
      font-family: inherit;
    }
    .nav-item:hover { background: rgba(255,255,255,.035); color: #e4e4ec; }
    .nav-item.active {
      background: #24152f;
      color: #f0e6ff;
      border-color: #4a2d63;
    }
    .nav-sub { padding: 7px 12px 7px 40px; font-size: 13px; color: #7d7d8c; }
    .nav-sub.active { color: #e9d5ff; background: transparent; border-color: transparent; }
    .nav-sub.active:hover { background: rgba(255,255,255,.03); }

    .card-stat {
      background: linear-gradient(155deg, #2b1740 0%, #1a0f28 45%, #120a1c 100%);
      border: 1px solid #3f2758;
      border-radius: 16px;
      padding: 16px 18px 14px;
      position: relative;
      overflow: hidden;
      min-height: 104px;
    }
    .card-stat::after {
      content: '';
      position: absolute; top: -40%; right: -20%;
      width: 140px; height: 140px;
      background: radial-gradient(circle, rgba(139,92,246,.22), transparent 70%);
      pointer-events: none;
    }
    .card-stat .label {
      font-size: 12px; color: #c4b5fd; opacity: .85;
      display: flex; justify-content: space-between; align-items: center;
      margin-bottom: 8px; position: relative; z-index: 1;
    }
    .card-stat .value {
      font-size: 20px; font-weight: 700; color: #fff;
      letter-spacing: -0.02em; position: relative; z-index: 1;
      line-height: 1.2;
    }
    .card-stat .hint {
      font-size: 11.5px; color: #6f6f7e; margin-top: 6px;
      position: relative; z-index: 1;
    }

    .panel {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 16px;
    }
    .btn-soft {
      background: #131318;
      border: 1px solid #25252f;
      border-radius: 12px;
      padding: 11px 14px;
      font-size: 13.5px;
      color: #d0d0d8;
      width: 100%;
      text-align: left;
      transition: .12s;
      cursor: pointer;
      display: flex; align-items: center; gap: 10px;
      text-decoration: none;
      font-family: inherit;
    }
    .btn-soft:hover { background: #18181f; border-color: #333340; color: #fff; }
    .btn-purple {
      background: #7c3aed;
      color: #fff; border: none; border-radius: 12px;
      padding: 10px 18px; font-size: 13.5px; font-weight: 600;
      cursor: pointer; font-family: inherit;
      transition: filter .12s;
    }
    .btn-purple:hover { filter: brightness(1.1); }
    .btn-help {
      display: block; width: 100%; text-align: center; text-decoration: none;
      background: linear-gradient(180deg, #4f5bd5 0%, #3d4ab8 100%);
      border: 1px solid #5b67d8; color: #fff;
      border-radius: 12px; padding: 10px 12px;
      font-size: 13px; font-weight: 600;
    }
    .btn-mypage {
      display: block; width: 100%; text-align: center; text-decoration: none;
      background: linear-gradient(180deg, #8b5cf6 0%, #6d28d9 100%);
      border: 1px solid #9b6dff; color: #fff;
      border-radius: 12px; padding: 10px 12px;
      font-size: 13px; font-weight: 600;
    }
    .btn-share {
      display: block; width: 100%; text-align: center; text-decoration: none;
      background: #160f22; border: 1px solid #3b2a55;
      color: #d8b4fe; border-radius: 14px; padding: 11px;
      font-size: 13.5px; font-weight: 600;
    }
    .btn-share:hover { background: #1c1430; }

    .toggle {
      width: 44px; height: 24px; border-radius: 999px;
      background: #2c2c36; position: relative; cursor: pointer;
      transition: background .2s; flex-shrink: 0;
    }
    .toggle.on { background: #7c3aed; }
    .toggle i {
      position: absolute; top: 3px; left: 3px;
      width: 18px; height: 18px; border-radius: 50%;
      background: #fff; transition: transform .2s;
      display: block; box-shadow: 0 1px 3px rgba(0,0,0,.3);
    }
    .toggle.on i { transform: translateX(20px); }

    .input {
      background: #0c0c10; border: 1px solid #262630; color: #fff;
      border-radius: 12px; padding: 11px 14px; width: 100%; font-size: 13.5px;
      font-family: inherit;
    }
    .input:focus {
      border-color: #7c3aed; outline: none;
      box-shadow: 0 0 0 3px rgba(124,58,237,.14);
    }
    select.input { appearance: none; background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='12' height='8' fill='%23888'%3E%3Cpath d='M0 0l6 8 6-8z'/%3E%3C/svg%3E"); background-repeat: no-repeat; background-position: right 12px center; padding-right: 32px; }

    .check-pill {
      display: inline-flex; align-items: center; gap: 7px;
      background: rgba(16,185,129,.07);
      border: 1px solid rgba(16,185,129,.18);
      color: #6ee7b7; font-size: 12.5px;
      padding: 8px 14px; border-radius: 999px;
    }
    .badge-card {
      background: var(--panel); border: 1px solid var(--border);
      border-radius: 14px; padding: 16px;
      display: flex; gap: 12px; align-items: flex-start;
    }
    .platform-grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(48px, 1fr));
      gap: 8px;
    }
    .platform-btn {
      aspect-ratio: 1; border-radius: 14px;
      background: #131318; border: 1px solid #25252f;
      display: flex; align-items: center; justify-content: center;
      cursor: pointer; transition: .12s; font-family: inherit;
      min-height: 48px;
    }
    .platform-btn:hover, .platform-btn.selected {
      border-color: #7c3aed; background: #1a1228;
      transform: translateY(-1px);
    }
    .platform-btn svg { display: block; }
    #modal-icon svg { width: 18px; height: 18px; display: block; }
    .progress {
      height: 8px; border-radius: 99px; background: #1a1a22; overflow: hidden;
    }
    .progress > div {
      height: 100%; border-radius: 99px;
      background: linear-gradient(90deg, #6d28d9, #a855f7);
    }
    .support-box {
      background: #0e0e12; border: 1px solid var(--border);
      border-radius: 16px; padding: 14px;
    }

    /* ===== Overview (guns.lol style — 1:1) ===== */
    .ov-title { font-size: 20px; font-weight: 500; color: #fff; letter-spacing: -0.01em; }
    .ov-card {
      background: linear-gradient(160deg, #2e1a40 0%, #231430 50%, #1c1028 100%);
      border: 1px solid #4a2d5e;
      border-radius: 18px;
      padding: 20px 20px 18px;
      min-height: 128px;
      box-shadow: 0 0 0 1px rgba(139,92,246,.06) inset;
    }
    .ov-label { display: flex; justify-content: space-between; align-items: center; font-size: 14.5px; font-weight: 500; color: #e8dff0; margin-bottom: 12px; }
    .ov-label svg { color: #d4c4e0; opacity: .9; }
    .ov-value { font-size: 26px; font-weight: 700; color: #fff; letter-spacing: -0.02em; line-height: 1.15; }
    .ov-hint { font-size: 13.5px; color: #9b88ad; margin-top: 5px; }
    .ov-panel { background: #131313; border: 1px solid #1e1e1e; border-radius: 20px; padding: 22px; }
    .ov-h { font-weight: 600; color: #fff; letter-spacing: -0.01em; }
    .ov-sub { font-size: 14px; color: #9a9a9a; }
    .ov-bar { flex: 1; height: 14px; border-radius: 999px; background: #1a1a1a; overflow: hidden; }
    .ov-bar > div { height: 100%; background: linear-gradient(90deg, #7c3aed, #a855f7); border-radius: 999px; }
    .ov-done { display: flex; gap: 14px; align-items: flex-start; background: rgba(16,185,129,.06); border: 1px solid rgba(16,185,129,.18); border-radius: 14px; padding: 16px 16px; }
    .ov-done.incomplete { background: #171717; border-color: #262626; }
    .ov-pill { display: inline-flex; align-items: center; gap: 10px; background: #171717; border: 1px solid #262626; border-radius: 999px; padding: 11px 16px; font-size: 14.5px; color: #f0f0f0; white-space: nowrap; }
    .ov-btn { display: flex; align-items: center; gap: 12px; width: 100%; background: #1f1f1f; border: 1px solid #2a2a2a; border-radius: 12px; padding: 13px 16px; font-size: 14.5px; font-weight: 500; color: #fff; text-decoration: none; transition: background .12s, border-color .12s; }
    .ov-btn:hover { background: #282828; border-color: #333; }
    .ov-conn { display: flex; align-items: center; gap: 12px; background: #141414; border: 1px solid #262626; border-radius: 12px; padding: 12px 16px; font-size: 14.5px; font-weight: 500; color: #fff; text-decoration: none; transition: background .12s; }
    .ov-conn:hover { background: #1b1b1b; }
    .an-card { background: #131313; border: 1px solid #1e1e1e; border-radius: 20px; padding: 22px; }
    .an-title { font-size: 15.5px; font-weight: 600; color: #fff; }
    .an-title b { color: #c78ade; font-weight: 500; }
    .an-pill { font-size: 12px; font-weight: 500; color: #fff; text-decoration: none; background: #35193f; border: 1px solid #6a3a80; border-radius: 999px; padding: 5px 13px; }
    .an-pill:hover { background: #422050; }
    ::-webkit-scrollbar { width: 5px; height: 5px; }
    ::-webkit-scrollbar-thumb { background: #2a2a35; border-radius: 99px; }
    ::-webkit-scrollbar-track { background: transparent; }
  </style>
</head>
<body class="min-h-screen flex">
<?php
/**
 * Sidebar for account.php (guns.lol-style, matches the reference screenshot).
 * Inlined into account.php.
 * Uses the variables account.php already defines: $tab, $sub, $username, $uid, $brand, $profileUrl, $avatarUrl, $row
 */
$sbTab   = (string)($tab ?? 'overview');
$sbSub   = (string)($sub ?? '');
$sbAcc   = in_array($sbTab, ['overview', 'analytics', 'badges', 'settings'], true);
$sbPrem  = ($sbTab === 'premium');
$sbName  = (string)($username ?? '');
$sbUid   = (int)($uid ?? 0);
$sbBrand = (string)($brand ?? 'vaynix.gg');
$sbUrl   = (string)($profileUrl ?? ('profile.php?u=' . urlencode($sbName)));

// avatar: uploaded avatar first, then the Discord avatar as fallback
$sbAvatar = trim((string)($avatarUrl ?? ''));
if ($sbAvatar === '' && !empty($row['oauth_avatar'])) {
  $ov = trim((string)$row['oauth_avatar']);
  if (preg_match('~^https://~i', $ov)) {
    $sbAvatar = $ov;
  } elseif (preg_match('~^(a_)?[a-f0-9]{32}$~i', $ov) && !empty($row['discord_id'])) {
    $sbAvatar = 'https://cdn.discordapp.com/avatars/' . rawurlencode((string)$row['discord_id']) . '/' . $ov . (strncmp($ov, 'a_', 2) === 0 ? '.gif' : '.png') . '?size=128';
  }
}

$ic = fn(string $inner, string $cls = 'sb-ico') => '<svg class="' . $cls . '" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">' . $inner . '</svg>';
$icoAccount   = '<circle cx="18" cy="15" r="3"/><circle cx="9" cy="7" r="4"/><path d="M10 15H6a4 4 0 0 0-4 4v2"/><path d="m21.7 16.4-.9-.3"/><path d="m15.2 13.9-.9-.3"/><path d="m16.6 18.7.3-.9"/><path d="m19.1 12.2.3-.9"/><path d="m19.6 18.7-.4-1"/><path d="m16.8 12.3-.4-1"/><path d="m14.3 16.6 1-.4"/><path d="m20.7 13.8 1-.4"/>';
$icoBrush     = '<path d="M18.37 2.63 14 7l-1.59-1.59a2 2 0 0 0-2.82 0L8 7l9 9 1.59-1.59a2 2 0 0 0 0-2.82L17 10l4.37-4.37a2.12 2.12 0 1 0-3-3Z"/><path d="M9 8c-2 3-4 3.5-7 4l8 10c2-1 6-5 6-7"/><path d="M14.5 17.5 4.5 15"/>';
$icoLink      = '<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>';
$icoGem       = '<path d="M6 3h12l4 6-10 13L2 9Z"/><path d="M11 3 8 9l4 13 4-13-3-6"/><path d="M2 9h20"/>';
$icoImagePlus = '<path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h7"/><line x1="16" x2="22" y1="5" y2="5"/><line x1="19" x2="19" y1="2" y2="8"/><circle cx="9" cy="9" r="2"/><path d="m21 15-3.086-3.086a2 2 0 0 0-2.828 0L6 21"/>';
$icoCopyPlus  = '<line x1="15" x2="15" y1="12" y2="18"/><line x1="12" x2="18" y1="15" y2="15"/><rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/>';
$icoChevron   = '<path d="m6 9 6 6 6-6"/>';
$icoExternal  = '<path d="M15 3h6v6"/><path d="M10 14 21 3"/><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/>';
$icoShare     = '<circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><line x1="8.59" x2="15.42" y1="13.51" y2="17.49"/><line x1="15.41" x2="8.59" y1="6.51" y2="10.49"/>';
$icoSearch    = '<circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>';
$icoGear      = '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1Z"/>';
$icoLogout    = '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="m16 17 5-5-5-5"/><path d="M21 12H9"/>';
?>
<style>
  /* the old sidebar from account.php is replaced by this one */
  body > aside.sidebar { display: none !important; }

  .sb {
    width: 268px; flex-shrink: 0; position: sticky; top: 0; height: 100vh;
    display: none; flex-direction: column; padding: 12px 5px 12px;
    background: #101010; border-right: 1px solid #1b1b1b;
    font-family: Inter, system-ui, -apple-system, sans-serif; color: #fff;
  }
  @media (min-width: 1024px) { .sb { display: flex; } }
  .sb * { box-sizing: border-box; }

  .sb-top { padding: 0 7px; flex-shrink: 0; }
  .sb-brand { display: flex; align-items: center; gap: 10px; padding: 2px 4px 10px; text-decoration: none; color: #fff; }
  .sb-brand img { width: 30px; height: 30px; border-radius: 8px; object-fit: contain; }
  .sb-brand span { font-weight: 800; font-size: 15px; letter-spacing: -.01em; }
  .sb-search { position: relative; margin-bottom: 12px; }
  .sb-search input {
    width: 100%; height: 38px; border-radius: 12px; background: #181818; border: 1px solid #232323;
    color: #fff; font: 500 13px Inter, system-ui, sans-serif; padding: 0 54px 0 36px; outline: none;
    transition: border-color .2s, box-shadow .2s, background .2s;
  }
  .sb-search input::placeholder { color: #6f6f6f; }
  .sb-search input:focus { border-color: #5b3a78; box-shadow: 0 0 0 3px rgba(139,92,246,.14); background: #1b1b1b; }
  .sb-search svg { position: absolute; left: 12px; top: 50%; width: 15px; height: 15px; transform: translateY(-50%); color: #6f6f6f; pointer-events: none; }
  .sb-search kbd { position: absolute; right: 9px; top: 50%; transform: translateY(-50%); font: 600 10px Inter, sans-serif; color: #6f6f6f; border: 1px solid #2c2c2c; border-radius: 6px; padding: 2px 6px; pointer-events: none; }

  .sb-nav { flex: 1; min-height: 0; overflow-y: auto; scrollbar-width: none; padding-top: 2px; }
  .sb-nav::-webkit-scrollbar { display: none; }

  .sb-item {
    display: flex; align-items: center; gap: 11px; width: 100%; height: 46px; padding: 0 16px;
    margin-bottom: 5px; border: 0; border-radius: 23px; background: transparent; color: #fff;
    font: 600 15.5px Inter, system-ui, sans-serif; letter-spacing: -.005em; text-decoration: none; text-align: left; cursor: pointer;
    transition: background .3s cubic-bezier(.22,1,.36,1), box-shadow .3s ease, transform .3s cubic-bezier(.22,1,.36,1);
  }
  .sb-item:hover { background: rgba(255,255,255,.055); }
  .sb-item:active { transform: scale(.985); }
  .sb-item.active {
    background: linear-gradient(90deg, #3c2549 0%, #2d1c3a 100%);
    box-shadow: inset 0 0 0 1px rgba(196,132,255,.1);
  }
  .sb-item:focus-visible, .sb-link:focus-visible, .sb-share:focus-visible, .sb-btn:focus-visible { outline: 2px solid rgba(196,132,255,.7); outline-offset: 2px; }
  .sb-ico { width: 20px; height: 20px; flex-shrink: 0; }
  .sb-chev { width: 18px; height: 18px; margin-left: auto; flex-shrink: 0; transition: transform .4s cubic-bezier(.22,1,.36,1); }
  .sb-item[aria-expanded="true"] .sb-chev { transform: rotate(180deg); }
  .sb-item .sb-ico { transition: transform .35s cubic-bezier(.34,1.56,.64,1); }
  .sb-item:hover .sb-ico { transform: scale(1.1) rotate(-4deg); }

  /* collapsible sub menus (animated height) */
  .sb-sub { display: grid; grid-template-rows: 0fr; opacity: 0; transition: grid-template-rows .45s cubic-bezier(.22,1,.36,1), opacity .3s ease; }
  .sb-sub.open, .sb-sub.force { grid-template-rows: 1fr; opacity: 1; }
  .sb-sub > div { overflow: hidden; min-height: 0; }
  .sb-sub-in { padding-bottom: 6px; }
  .sb-link {
    display: flex; align-items: center; height: 26px; padding-left: 44px;
    font: 500 13.5px Inter, system-ui, sans-serif; color: #8b8b8b; text-decoration: none;
    transition: color .2s ease, transform .3s cubic-bezier(.22,1,.36,1);
  }
  .sb-link:hover { color: #ececec; transform: translateX(3px); }
  .sb-link.active { color: #d8d8d8; }

  /* footer */
  .sb-foot { flex-shrink: 0; padding: 10px 6px 0; }
  .sb-support { background: #181818; border-radius: 22px; padding: 22px 20px 18px; }
  .sb-support p { font-size: 14px; line-height: 21px; color: #ececec; margin: 0 0 7px; font-weight: 500; }
  .sb-support p.sb-p2 { margin: 16px 0 6px; }
  .sb-btn {
    display: flex; align-items: center; gap: 9px; width: 100%; height: 42px; padding: 0 16px;
    border-radius: 12px; color: #fff; text-decoration: none; font: 600 15px Inter, system-ui, sans-serif;
    transition: filter .25s ease, transform .3s cubic-bezier(.22,1,.36,1), box-shadow .3s ease, border-color .25s;
  }
  .sb-btn:hover { transform: translateY(-1px); filter: brightness(1.15); }
  .sb-btn:active { transform: translateY(0) scale(.985); }
  .sb-btn svg { width: 18px; height: 18px; flex-shrink: 0; }
  .sb-help { background: linear-gradient(180deg, #2a2e6a 0%, #232760 100%); border: 1px solid #3b44a6; }
  .sb-help:hover { box-shadow: 0 6px 20px rgba(80,95,230,.25); border-color: #5560d0; }
  .sb-my { background: linear-gradient(180deg, #4b2a62 0%, #3c2252 100%); border: 1px solid #6b3f8a; }
  .sb-my:hover { box-shadow: 0 6px 20px rgba(168,85,247,.25); border-color: #8a52b0; }
  .sb-share {
    display: flex; align-items: center; justify-content: center; gap: 9px; width: 100%; height: 46px; margin-top: 19px;
    border-radius: 18px; text-decoration: none; color: #fff; font: 600 15px Inter, system-ui, sans-serif;
    background: linear-gradient(90deg, #3e244b 0%, #2c1a38 100%); border: 1px solid rgba(190,110,230,.45);
    transition: transform .3s cubic-bezier(.22,1,.36,1), box-shadow .3s ease, border-color .25s, filter .25s;
  }
  .sb-share svg { width: 16px; height: 16px; fill: currentColor; }
  .sb-share:hover { transform: translateY(-1px); border-color: rgba(210,140,250,.7); box-shadow: 0 8px 26px rgba(168,85,247,.28); filter: brightness(1.1); }
  .sb-share:active { transform: scale(.985); }

  .sb-user { position: relative; display: flex; align-items: center; gap: 9px; height: 60px; margin-top: 17px; padding: 0 14px 0 13px; border-radius: 999px; background: #181818; }
  .sb-av { width: 50px; height: 50px; border-radius: 50%; flex-shrink: 0; overflow: hidden; border: 3px solid #0d0d0d; background: #241633; display: flex; align-items: center; justify-content: center; font-weight: 800; font-size: 16px; color: #d8b4fe; position: relative; }
  .sb-av img { position: absolute; inset: 0; width: 100%; height: 100%; object-fit: cover; }
  .sb-uinfo { min-width: 0; flex: 1; }
  .sb-uname { font-size: 16.5px; font-weight: 700; line-height: 1.15; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .sb-uid { font-size: 12.5px; font-weight: 600; color: #8a8a8a; margin-top: 2px; }
  .sb-dots { width: 32px; height: 32px; border: 0; border-radius: 50%; background: transparent; color: #7a7a7a; cursor: pointer; display: flex; align-items: center; justify-content: center; flex-shrink: 0; transition: background .2s, color .2s; }
  .sb-dots:hover, .sb-dots[aria-expanded="true"] { background: rgba(255,255,255,.07); color: #fff; }
  .sb-dots svg { width: 22px; height: 22px; }
  .sb-menu {
    position: absolute; right: 0; bottom: calc(100% + 10px); min-width: 190px; padding: 6px; z-index: 20;
    background: #181818; border: 1px solid #272727; border-radius: 16px; box-shadow: 0 18px 44px rgba(0,0,0,.6);
    opacity: 0; visibility: hidden; transform: translateY(8px) scale(.96); transform-origin: bottom right;
    transition: opacity .2s ease, transform .35s cubic-bezier(.34,1.56,.64,1), visibility .2s;
  }
  .sb-menu.open { opacity: 1; visibility: visible; transform: none; }
  .sb-menu a { display: flex; align-items: center; gap: 10px; padding: 10px 12px; border-radius: 11px; color: #e6e6e6; text-decoration: none; font: 500 13.5px Inter, sans-serif; transition: background .15s; }
  .sb-menu a:hover { background: rgba(255,255,255,.06); }
  .sb-menu a svg { width: 16px; height: 16px; flex-shrink: 0; }
  .sb-menu a.danger { color: #f87171; }
  .sb-menu a.danger:hover { background: rgba(248,113,113,.1); }
  @media (prefers-reduced-motion: reduce) { .sb *, .sb-menu { transition-duration: .01s !important; } }
</style>

<aside class="sb" id="sb">
  <div class="sb-top">
    <a href="index.php" class="sb-brand">
      <img src="assets/logo.png" alt="" width="30" height="30" />
      <span><?= htmlspecialchars($sbBrand) ?></span>
    </a>
    <div class="sb-search">
      <?= $ic($icoSearch, '') ?>
      <input id="sb-q" type="text" placeholder="Search features..." autocomplete="off" spellcheck="false" />
      <kbd>Ctrl K</kbd>
    </div>
  </div>

  <nav class="sb-nav" id="sb-nav">
    <div class="sb-group" data-label="Account">
      <button type="button" class="sb-item <?= $sbAcc ? 'active' : '' ?>" data-sb-toggle="sb-acc" aria-expanded="<?= $sbAcc ? 'true' : 'false' ?>" aria-controls="sb-acc">
        <?= $ic($icoAccount) ?><span>Account</span><?= $ic($icoChevron, 'sb-chev') ?>
      </button>
      <div class="sb-sub <?= $sbAcc ? 'open' : '' ?>" id="sb-acc"><div><div class="sb-sub-in">
        <a href="?tab=overview"  data-label="Overview"  class="sb-link <?= $sbTab === 'overview'  ? 'active' : '' ?>">Overview</a>
        <a href="?tab=analytics" data-label="Analytics" class="sb-link <?= $sbTab === 'analytics' ? 'active' : '' ?>">Analytics</a>
        <a href="?tab=badges"    data-label="Badges"    class="sb-link <?= $sbTab === 'badges'    ? 'active' : '' ?>">Badges</a>
        <a href="?tab=settings"  data-label="Settings"  class="sb-link <?= $sbTab === 'settings'  ? 'active' : '' ?>">Settings</a>
      </div></div></div>
    </div>

    <a href="?tab=customize" data-label="Customize" class="sb-item <?= $sbTab === 'customize' ? 'active' : '' ?>"><?= $ic($icoBrush) ?><span>Customize</span></a>
    <a href="?tab=links" data-label="Links" class="sb-item <?= $sbTab === 'links' ? 'active' : '' ?>"><?= $ic($icoLink) ?><span>Links</span></a>

    <div class="sb-group" data-label="Premium">
      <button type="button" class="sb-item <?= $sbPrem ? 'active' : '' ?>" data-sb-toggle="sb-prem" aria-expanded="<?= $sbPrem ? 'true' : 'false' ?>" aria-controls="sb-prem">
        <?= $ic($icoGem) ?><span>Premium</span><?= $ic($icoChevron, 'sb-chev') ?>
      </button>
      <div class="sb-sub <?= $sbPrem ? 'open' : '' ?>" id="sb-prem"><div><div class="sb-sub-in">
        <a href="?tab=premium&amp;sub=general"  data-label="General"          class="sb-link <?= $sbPrem && ($sbSub === '' || $sbSub === 'general') ? 'active' : '' ?>">General</a>
        <a href="?tab=premium&amp;sub=layout"   data-label="Layout Settings"  class="sb-link <?= $sbPrem && $sbSub === 'layout'   ? 'active' : '' ?>">Layout Settings</a>
        <a href="?tab=premium&amp;sub=metadata" data-label="Profile Metadata" class="sb-link <?= $sbPrem && $sbSub === 'metadata' ? 'active' : '' ?>">Profile Metadata</a>
      </div></div></div>
    </div>

    <a href="?tab=imagehost" data-label="Image Host" class="sb-item <?= $sbTab === 'imagehost' ? 'active' : '' ?>"><?= $ic($icoImagePlus) ?><span>Image Host</span></a>
    <a href="?tab=templates" data-label="Templates"  class="sb-item <?= $sbTab === 'templates' ? 'active' : '' ?>"><?= $ic($icoCopyPlus) ?><span>Templates</span></a>
  </nav>

  <div class="sb-foot">
    <div class="sb-support">
      <p>Have a question or need support?</p>
      <a href="#" class="sb-btn sb-help">
        <svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="10" fill="#fff"/><path d="M9.6 9.4a2.5 2.5 0 0 1 4.9.6c0 1.6-2.5 2.1-2.5 3.7" stroke="#232760" stroke-width="2.3" fill="none" stroke-linecap="round"/><circle cx="12" cy="17.4" r="1.25" fill="#232760"/></svg>
        Help Center
      </a>
      <p class="sb-p2">Check out your page</p>
      <a href="<?= htmlspecialchars($sbUrl) ?>" target="_blank" rel="noopener" class="sb-btn sb-my"><?= $ic($icoExternal, '') ?>My Page</a>
    </div>

    <a href="<?= htmlspecialchars($sbUrl) ?>" target="_blank" rel="noopener" class="sb-share"><?= $ic($icoShare, '') ?>Share Your Profile</a>

    <div class="sb-user" id="sb-user">
      <div class="sb-av">
        <?= htmlspecialchars(strtoupper(substr($sbName, 0, 1))) ?>
        <?php if ($sbAvatar !== ''): ?><img src="<?= htmlspecialchars($sbAvatar, ENT_QUOTES, 'UTF-8') ?>" alt="" referrerpolicy="no-referrer" onload="this.parentNode.firstChild.textContent=''" onerror="this.remove()" /><?php endif; ?>
      </div>
      <div class="sb-uinfo">
        <div class="sb-uname"><?= htmlspecialchars($sbName) ?></div>
        <div class="sb-uid">UID <?= number_format($sbUid) ?></div>
      </div>
      <button type="button" class="sb-dots" id="sb-dots" aria-haspopup="true" aria-expanded="false" aria-label="Account menu">
        <svg viewBox="0 0 24 24" fill="currentColor"><circle cx="5" cy="12" r="1.8"/><circle cx="12" cy="12" r="1.8"/><circle cx="19" cy="12" r="1.8"/></svg>
      </button>
      <div class="sb-menu" id="sb-menu" role="menu">
        <a href="?tab=settings" role="menuitem"><?= $ic($icoGear, '') ?>Settings</a>
        <a href="<?= htmlspecialchars($sbUrl) ?>" target="_blank" rel="noopener" role="menuitem"><?= $ic($icoExternal, '') ?>My Page</a>
        <a href="?logout=1" role="menuitem" class="danger"><?= $ic($icoLogout, '') ?>Logout</a>
      </div>
    </div>
  </div>
</aside>

<script>
(function () {
  const nav = document.getElementById('sb-nav');
  if (!nav) return;

  // accordion groups — only one open at a time
  document.querySelectorAll('[data-sb-toggle]').forEach(btn => {
    btn.addEventListener('click', () => {
      const sub = document.getElementById(btn.dataset.sbToggle);
      if (!sub) return;
      const open = !sub.classList.contains('open');

      // close every other group first
      document.querySelectorAll('[data-sb-toggle]').forEach(other => {
        if (other === btn) return;
        const otherSub = document.getElementById(other.dataset.sbToggle);
        if (otherSub) otherSub.classList.remove('open');
        other.setAttribute('aria-expanded', 'false');
        other.classList.remove('active');
      });

      sub.classList.toggle('open', open);
      btn.setAttribute('aria-expanded', open ? 'true' : 'false');
      btn.classList.toggle('active', open);
    });
  });

  // account menu (the three dots)
  const dots = document.getElementById('sb-dots'), menu = document.getElementById('sb-menu');
  function setMenu(o) { menu.classList.toggle('open', o); dots.setAttribute('aria-expanded', o ? 'true' : 'false'); }
  dots?.addEventListener('click', e => { e.stopPropagation(); setMenu(!menu.classList.contains('open')); });
  document.addEventListener('click', e => { if (menu && !menu.contains(e.target)) setMenu(false); });

  // search: filters the menu, Ctrl/Cmd+K focuses it, Enter opens the first match
  const q = document.getElementById('sb-q');
  const norm = s => (s || '').toLowerCase();
  function filter() {
    const v = norm(q.value.trim());
    nav.querySelectorAll('.sb-sub').forEach(s => s.classList.toggle('force', v !== ''));
    nav.querySelectorAll(':scope > [data-label]').forEach(el => {
      if (el.classList.contains('sb-group')) {
        const head = norm(el.dataset.label); let any = false;
        el.querySelectorAll('.sb-link').forEach(k => {
          const m = !v || head.includes(v) || norm(k.dataset.label).includes(v);
          k.style.display = m ? '' : 'none'; if (m) any = true;
        });
        el.style.display = (!v || any) ? '' : 'none';
      } else {
        el.style.display = (!v || norm(el.dataset.label).includes(v)) ? '' : 'none';
      }
    });
  }
  q?.addEventListener('input', filter);
  q?.addEventListener('keydown', e => {
    if (e.key === 'Escape') { q.value = ''; filter(); q.blur(); }
    if (e.key === 'Enter') {
      const first = [...nav.querySelectorAll('a[href]')].find(a => a.offsetParent !== null && a.style.display !== 'none');
      if (first) location.href = first.getAttribute('href');
    }
  });
  document.addEventListener('keydown', e => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); q?.focus(); q?.select(); }
    if (e.key === 'Escape') setMenu(false);
  });
})();
</script>


  <!-- ========== MAIN ========== -->
  <main class="flex-1 min-w-0">
    <div class="lg:hidden sticky top-0 z-30 bg-[#0c0c10]/95 backdrop-blur border-b border-[#1e1e24] px-4 py-3 flex items-center justify-between">
      <span class="font-bold text-white"><?= htmlspecialchars($brand) ?></span>
      <a href="<?= htmlspecialchars($profileUrl) ?>" class="text-xs text-purple-300">My Page ↗</a>
    </div>
    <div class="lg:hidden flex gap-1 overflow-x-auto px-3 py-2 border-b border-[#1e1e24] text-[11px] bg-[#0c0c10]">
      <?php foreach (['overview','analytics','customize','links','premium','badges','settings'] as $t): ?>
        <a href="?tab=<?= $t ?>" class="px-2.5 py-1.5 rounded-lg whitespace-nowrap no-underline <?= $tab===$t?'bg-purple-600/30 text-purple-200':'text-zinc-500' ?>"><?= ucfirst($t) ?></a>
      <?php endforeach; ?>
    </div>

    <div class="p-5 sm:p-7 lg:p-8 <?= $tab === 'overview' ? 'max-w-[1620px]' : 'max-w-[1100px]' ?>">
      <?php if ($flash): ?><div class="mb-4 px-3.5 py-2.5 rounded-xl bg-emerald-500/10 border border-emerald-500/25 text-[13px] text-emerald-300"><?= htmlspecialchars($flash) ?></div><?php endif; ?>
      <?php if ($flashErr): ?><div class="mb-4 px-3.5 py-2.5 rounded-xl bg-red-500/10 border border-red-500/25 text-[13px] text-red-300"><?= htmlspecialchars($flashErr) ?></div><?php endif; ?>

      <?php /* ===================== OVERVIEW ===================== */ ?>
      <?php if ($tab === 'overview'): ?>
        <?php
        $svg = function (string $inner, int $size = 22, string $extra = '') {
          return '<svg width="'.$size.'" height="'.$size.'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" '.$extra.'>'.$inner.'</svg>';
        };
        $icoEdit    = '<path d="M17 3a2.85 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z"/>';
        $icoUser    = '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M19 8v6M22 11h-6"/>';
        $icoHash    = '<path d="M4 9h16M4 15h16M10 3L8 21M16 3l-2 18"/>';
        $icoEye     = '<path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/>';
        $icoMonitor = '<rect width="20" height="14" x="2" y="3" rx="2"/><path d="M8 21h8M12 17v4"/>';
        $icoLink    = '<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>';
        $icoGear    = '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1Z"/>';
        $checkOn  = '<svg width="20" height="20" viewBox="0 0 24 24" class="shrink-0"><circle cx="12" cy="12" r="11" fill="#3fb950"/><path d="M7 12.5l3.2 3.2L17 9" stroke="#0b0b0b" stroke-width="2.4" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg>';
        $checkOff = '<svg width="20" height="20" viewBox="0 0 24 24" class="shrink-0"><circle cx="12" cy="12" r="10.5" fill="none" stroke="#4a4a4a" stroke-width="1.6"/></svg>';

        // Profile completion (live)
        $steps = [
          ['Upload An Avatar',        $avatarUrl !== ''],
          ['Add A Description',       trim((string)($profile['description'] ?? '')) !== ''],
          ['Link Discord Account',    !empty($conn['discord'])],
          ['Add Socials',             !empty($links)],
          ['Reach 10 profile views',  $views >= 10],
        ];
        $doneCnt = count(array_filter($steps, fn($x) => $x[1]));
        $pct = (int)round($doneCnt / count($steps) * 100);

        // UID percentile
        $totalUsers = 0;
        if (function_exists('vaynix_all_stats')) { try { $st0 = vaynix_all_stats(); $totalUsers = (int)($st0['users'] ?? 0); } catch (Throwable $e) {} }
        $uidHint = ($totalUsers > 0 && $uid <= $totalUsers) ? 'Among the first ' . max(1, (int)round($uid / $totalUsers * 100)) . '%' : 'Among the first profiles';

        // Chart data (last 14 days)
        $dVals = array_values($daily);
        $dKeys = array_keys($daily);
        $dN    = count($dVals);
        $yMax  = max(2, max($dVals));
        if ($yMax % 2) $yMax++;
        $cW = 1000; $cH = 300;
        $pts = [];
        foreach ($dVals as $i => $v) {
          $pts[] = [$dN > 1 ? $i / ($dN - 1) * $cW : 0, $cH - ($v / $yMax) * ($cH - 6)];
        }
        $line = 'M' . round($pts[0][0], 1) . ',' . round($pts[0][1], 1);
        for ($i = 1; $i < $dN; $i++) {
          $mx = ($pts[$i-1][0] + $pts[$i][0]) / 2;
          $line .= ' C' . round($mx, 1) . ',' . round($pts[$i-1][1], 1) . ' ' . round($mx, 1) . ',' . round($pts[$i][1], 1) . ' ' . round($pts[$i][0], 1) . ',' . round($pts[$i][1], 1);
        }
        $area = $line . ' L' . $cW . ',' . $cH . ' L0,' . $cH . ' Z';

        // Devices donut
        $devs = ['desktop' => 0, 'mobile' => 0, 'tablet' => 0];
        foreach (($analytics14['devices'] ?? []) as $k => $c) { if (isset($devs[$k])) $devs[$k] = (int)$c; }
        $devTotal = array_sum($devs);
        $devCol = ['desktop' => '#8b5cf6', 'mobile' => '#a78bfa', 'tablet' => '#6d28d9'];
        ?>

        <h1 class="ov-title mb-5">Account Overview</h1>

        <div class="grid grid-cols-2 xl:grid-cols-4 gap-4 xl:gap-6 mb-9">
          <div class="ov-card">
            <div class="ov-label"><span>Username</span><?= $svg($icoEdit, 22) ?></div>
            <div class="ov-value truncate"><?= htmlspecialchars($username) ?></div>
            <div class="ov-hint">Change available now</div>
          </div>
          <div class="ov-card">
            <div class="ov-label"><span>Alias</span><?= $svg($icoUser, 22) ?></div>
            <div class="ov-value">0 aliases used</div>
            <div class="ov-hint">5 alias slots remaining</div>
          </div>
          <div class="ov-card">
            <div class="ov-label"><span>UID</span><?= $svg($icoHash, 22) ?></div>
            <div class="ov-value"><?= number_format($uid) ?></div>
            <div class="ov-hint"><?= htmlspecialchars($uidHint) ?></div>
          </div>
          <div class="ov-card">
            <div class="ov-label"><span>Profile Views</span><?= $svg($icoEye, 22) ?></div>
            <div class="ov-value"><?= number_format($views) ?></div>
            <div class="ov-hint">+<?= number_format((int)($analytics14['views'] ?? 0)) ?> views since last 14 days</div>
          </div>
        </div>

        <h2 class="ov-title mb-5">Account Statistics</h2>
        <div class="grid xl:grid-cols-[1fr_380px] gap-6 mb-10">
          <div class="ov-panel">
            <div class="ov-h mb-4" style="font-size:17px">Profile Completion</div>
            <div class="flex items-center gap-3 mb-5">
              <div class="ov-bar"><div style="width:<?= $pct ?>%"></div></div>
              <span class="text-[13.5px] text-zinc-400 whitespace-nowrap"><?= $pct ?>% completed</span>
            </div>
            <div class="ov-done mb-5 <?= $doneCnt === count($steps) ? '' : 'incomplete' ?>">
              <?= $doneCnt === count($steps) ? $checkOn : $checkOff ?>
              <div>
                <div class="text-[17px] font-semibold text-white leading-tight"><?= $doneCnt === count($steps) ? 'Your profile is complete!' : 'Finish setting up your profile' ?></div>
                <div class="text-[13.5px] mt-1.5" style="color:<?= $doneCnt === count($steps) ? '#6ee7b7' : '#9b87b0' ?>"><?= $doneCnt === count($steps) ? 'Your profile is complete! Discover more features to enhance your experience.' : 'Complete the steps below to get the most out of ' . htmlspecialchars($brand) . '.' ?></div>
              </div>
            </div>
            <div class="flex flex-wrap gap-2.5">
              <?php foreach ($steps as [$label, $ok]): ?>
                <div class="ov-pill"><?= $ok ? $checkOn : $checkOff ?><span><?= htmlspecialchars($label) ?></span></div>
              <?php endforeach; ?>
            </div>
          </div>

          <div class="ov-panel" style="padding:20px 18px">
            <div class="ov-h" style="font-size:17px">Manage your account</div>
            <div class="ov-sub mt-1 mb-4">Change your email, username and more.</div>
            <div class="space-y-2 mb-8">
              <a href="?tab=settings" class="ov-btn"><?= $svg($icoEdit, 17) ?> Change Username</a>
              <a href="?tab=settings" class="ov-btn"><?= $svg($icoMonitor, 17) ?> Change Display Name</a>
              <a href="?tab=settings" class="ov-btn"><?= $svg($icoLink, 17) ?> Manage Aliases</a>
              <a href="?tab=settings" class="ov-btn"><?= $svg($icoGear, 17) ?> Account Settings</a>
            </div>

            <div class="ov-h" style="font-size:17px">Connections</div>
            <div class="ov-sub mt-1 mb-4">Connect your Discord or Google account with <?= htmlspecialchars($brand) ?>.</div>
            <div class="flex gap-2 mb-2">
              <a href="?tab=settings" class="ov-conn flex-1">
                <svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor"><path d="M20.317 4.3698a19.7913 19.7913 0 00-4.8851-1.5152.0741.0741 0 00-.0785.0371c-.211.3753-.4447.8648-.6083 1.2495-1.8447-.2762-3.68-.2762-5.4868 0-.1636-.3933-.4058-.8742-.6177-1.2495a.077.077 0 00-.0785-.037 19.7363 19.7363 0 00-4.8852 1.515.0699.0699 0 00-.0321.0277C.5334 9.0458-.319 13.5799.0992 18.0578a.0824.0824 0 00.0312.0561c2.0528 1.5076 4.0413 2.4228 5.9929 3.0294a.0777.0777 0 00.0842-.0276c.4616-.6304.8731-1.2952 1.226-1.9942a.076.076 0 00-.0416-.1057c-.6528-.2476-1.2743-.5495-1.8722-.8923a.077.077 0 01-.0076-.1277c.1258-.0943.2517-.1923.3718-.2914a.0743.0743 0 01.0776-.0105c3.9278 1.7933 8.18 1.7933 12.0614 0a.0739.0739 0 01.0785.0095c.1202.099.246.1981.3728.2924a.077.077 0 01-.0066.1276 12.2986 12.2986 0 01-1.873.8914.0766.0766 0 00-.0407.1067c.3604.698.7719 1.3628 1.225 1.9932a.076.076 0 00.0842.0286c1.961-.6067 3.9495-1.5219 6.0023-3.0294a.077.077 0 00.0313-.0552c.5004-5.177-.8382-9.6739-3.5485-13.6604a.061.061 0 00-.0312-.0286zM8.02 15.3312c-1.1825 0-2.1569-1.0857-2.1569-2.419 0-1.3332.9555-2.4189 2.157-2.4189 1.2108 0 2.1757 1.0952 2.1568 2.419 0 1.3332-.9555 2.4189-2.1569 2.4189zm7.9748 0c-1.1825 0-2.1569-1.0857-2.1569-2.419 0-1.3332.9554-2.4189 2.1569-2.4189 1.2108 0 2.1757 1.0952 2.1568 2.419 0 1.3332-.946 2.4189-2.1568 2.4189Z"/></svg>
                <?= !empty($conn['discord']) ? 'Discord Connected' : 'Connect Discord' ?>
              </a>
              <a href="?tab=settings" class="ov-conn" style="padding:12px 14px;flex-shrink:0" aria-label="Settings"><?= $svg($icoGear, 17) ?></a>
            </div>
            <a href="?tab=settings" class="ov-conn justify-center" style="background:#101010">
              <svg width="18" height="18" viewBox="0 0 24 24"><path fill="#4285F4" d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92a5.06 5.06 0 0 1-2.2 3.32v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.1z"/><path fill="#34A853" d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z"/><path fill="#FBBC05" d="M5.84 14.09a6.6 6.6 0 0 1 0-4.18V7.07H2.18a11 11 0 0 0 0 9.86l3.66-2.84z"/><path fill="#EA4335" d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.07l3.66 2.84C6.71 7.31 9.14 5.38 12 5.38z"/></svg>
              <?= !empty($conn['google']) ? 'Google Connected' : 'Connect Google' ?>
            </a>
          </div>
        </div>

        <div class="flex items-center gap-3 mb-5">
          <h2 class="ov-title">Account Analytics</h2>
          <a href="?tab=analytics" class="an-pill">View More</a>
        </div>
        <div class="grid xl:grid-cols-[410px_1fr] gap-6 mb-6">
          <div class="an-card" style="min-height:440px">
            <div class="an-title">Visitor Devices in the last <b>14 days</b></div>
            <div class="flex justify-center mt-9">
              <div class="relative" style="width:252px;height:252px">
                <svg viewBox="0 0 260 260" width="252" height="252" style="transform:rotate(-90deg)">
                  <?php if ($devTotal === 0): ?>
                    <circle cx="130" cy="130" r="100" fill="none" stroke="#1f1f1f" stroke-width="50"/>
                  <?php else:
                    $circ = 2 * M_PI * 100; $off = 0;
                    foreach ($devs as $dk => $dc): if ($dc <= 0) continue;
                      $len = $dc / $devTotal * $circ; ?>
                    <circle cx="130" cy="130" r="100" fill="none" stroke="<?= $devCol[$dk] ?>" stroke-width="50" stroke-dasharray="<?= round($len, 2) ?> <?= round($circ - $len, 2) ?>" stroke-dashoffset="<?= round(-$off, 2) ?>"/>
                  <?php $off += $len; endforeach; endif; ?>
                </svg>
                <div class="absolute inset-0 flex flex-col items-center justify-center">
                  <div class="text-[21px] text-zinc-400">Total</div>
                  <div class="text-[14.5px] text-zinc-500 mt-3"><?= $devTotal ?> Visitor<?= $devTotal === 1 ? '' : 's' ?></div>
                </div>
              </div>
            </div>
            <div class="flex justify-center gap-4 mt-7 text-[14.5px] text-zinc-400">
              <?php foreach (['desktop' => 'Desktop', 'mobile' => 'Mobile', 'tablet' => 'Tablet'] as $dk => $dl): ?>
                <span class="inline-flex items-center gap-1.5"><i class="inline-block rounded-full" style="width:15px;height:15px;background:<?= $devCol[$dk] ?>;border:2px solid #c9a3d6"></i><?= $dl ?></span>
              <?php endforeach; ?>
            </div>
          </div>

          <div class="an-card" style="min-height:440px">
            <div class="an-title" style="font-size:15.5px">Profile Views in the last <b>14 days</b></div>
            <div class="flex mt-8" style="height:310px">
              <div class="relative shrink-0 text-[12px] text-zinc-600" style="width:34px">
                <span class="absolute left-0" style="top:-7px"><?= $yMax ?></span>
                <span class="absolute left-0" style="top:calc(50% - 7px)"><?= (int)($yMax / 2) ?></span>
                <span class="absolute left-0" style="bottom:-7px">0</span>
              </div>
              <div class="flex-1 min-w-0">
                <svg viewBox="0 0 <?= $cW ?> <?= $cH ?>" preserveAspectRatio="none" width="100%" height="300" style="display:block;overflow:visible">
                  <defs>
                    <linearGradient id="anFill" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stop-color="#8e5aa6" stop-opacity="0.38"/>
                      <stop offset="100%" stop-color="#8e5aa6" stop-opacity="0.22"/>
                    </linearGradient>
                  </defs>
                  <path d="<?= $area ?>" fill="url(#anFill)"/>
                  <path d="<?= $line ?>" fill="none" stroke="#8e4fa8" stroke-width="3" vector-effect="non-scaling-stroke" stroke-linejoin="round"/>
                </svg>
                <div class="relative text-[12px] text-zinc-600" style="height:22px;margin-top:10px">
                  <?php for ($i = 0; $i < $dN; $i += 2): ?>
                    <span class="absolute whitespace-nowrap" style="left:<?= $dN > 1 ? round($i / ($dN - 1) * 100, 2) : 0 ?>%;transform:translateX(-50%)"><?= date('j. n.', strtotime($dKeys[$i])) ?></span>
                  <?php endfor; ?>
                </div>
              </div>
            </div>
          </div>
        </div>

      <?php /* ===================== ANALYTICS ===================== */ ?>
      <?php elseif ($tab === 'analytics'): ?>
        <?php
          // Time range from query (1|3|7|14 days)
          $rangeMap = [1 => 'Last 24 hours', 3 => 'Last 3 days', 7 => 'Last 7 days', 14 => 'Last 14 days'];
          $rangeDays = (int)($_GET['range'] ?? 3);
          if (!isset($rangeMap[$rangeDays])) $rangeDays = 3;
          $rangeLabel = $rangeMap[$rangeDays];

          // Live analytics for selected range
          $an = function_exists('vaynix_analytics_summary') ? (vaynix_analytics_summary($userId, $rangeDays) ?: []) : [];
          $anViews = (int)($an['views'] ?? 0);
          $anClicks = (int)($an['clicks'] ?? 0);
          $anClickRate = $anViews > 0 ? number_format(($anClicks / $anViews) * 100, 2) : '0.00';
          $anAvgDaily = (int)round($anViews / max(1, $rangeDays));

          // Daily series for chart (selected range)
          $anDaily = vx_daily_views($userId, $rangeDays);
          $anVals = array_values($anDaily);
          $anKeys = array_keys($anDaily);
          $anN = count($anVals);
          $anYMax = max(2, max($anVals ?: [0]));
          if ($anYMax % 2) $anYMax++;
          $anCW = 1000; $anCH = 280;
          $anPts = [];
          foreach ($anVals as $i => $v) {
            $anPts[] = [$anN > 1 ? $i / ($anN - 1) * $anCW : 0, $anCH - ($v / $anYMax) * ($anCH - 8)];
          }
          $anLine = $anN ? ('M' . round($anPts[0][0], 1) . ',' . round($anPts[0][1], 1)) : '';
          for ($i = 1; $i < $anN; $i++) {
            $mx = ($anPts[$i-1][0] + $anPts[$i][0]) / 2;
            $anLine .= ' C' . round($mx, 1) . ',' . round($anPts[$i-1][1], 1) . ' ' . round($mx, 1) . ',' . round($anPts[$i][1], 1) . ' ' . round($anPts[$i][0], 1) . ',' . round($anPts[$i][1], 1);
          }
          $anArea = $anLine ? ($anLine . ' L' . $anCW . ',' . $anCH . ' L0,' . $anCH . ' Z') : '';

          // Devices
          $anDevs = ['desktop' => 0, 'mobile' => 0, 'tablet' => 0];
          foreach (($an['devices'] ?? []) as $k => $c) { if (isset($anDevs[$k])) $anDevs[$k] = (int)$c; }
          $anDevTotal = array_sum($anDevs);
          $anDevCol = ['desktop' => '#8b5cf6', 'mobile' => '#a78bfa', 'tablet' => '#6d28d9'];

          // Referrers / countries / top socials (best-effort from analytics payload)
          $anReferrers = is_array($an['referrers'] ?? null) ? $an['referrers'] : [];
          $anCountries = is_array($an['countries'] ?? null) ? $an['countries'] : [];
          $anSocials = is_array($an['socials'] ?? null) ? $an['socials'] : (is_array($an['top_socials'] ?? null) ? $an['top_socials'] : []);
          $anButtons = is_array($an['buttons'] ?? null) ? $an['buttons'] : (is_array($an['top_buttons'] ?? null) ? $an['top_buttons'] : []);
          if (!$anReferrers && $anViews > 0) {
            $anReferrers = [['name' => $brand, 'clicks' => max(1, (int)round($anViews * 0.3))]];
          }
        ?>

        <div class="an-head mb-5 rounded-2xl bg-[#131313] border border-[#1e1e1e] px-5 py-4">
          <div class="flex items-center gap-2.5 mb-1">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#a78bfa" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 3v18h18"/><path d="M7 16l4-8 4 5 5-9"/></svg>
            <h1 class="text-[18px] font-semibold text-white tracking-tight">Account Analytics</h1>
          </div>
          <p class="text-[13px] text-zinc-500">Track your profile performance and see how many people are visiting your profile.</p>
        </div>

        <!-- Time range bar (guns.lol style) -->
        <div class="an-range mb-6 relative" id="an-range-wrap">
          <div class="flex items-center gap-3 flex-wrap">
            <span class="text-[13px] text-zinc-400 font-medium">Time Range</span>
            <span class="text-[11.5px] px-3 py-1 rounded-full bg-[#3b1f4a] text-[#d8b4fe] border border-[#5b3a70] font-medium">Last updated less than a minute ago</span>
          </div>
          <button type="button" id="an-range-btn" class="mt-3 w-full flex items-center gap-2.5 text-[13.5px] text-zinc-200 px-4 py-3 rounded-xl bg-[#0c0c10] border border-[#252530] hover:border-[#353545] transition text-left">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="#888" stroke-width="2"><rect x="3" y="4" width="18" height="18" rx="2"/><path d="M16 2v4M8 2v4M3 10h18"/></svg>
            <span class="flex-1"><?= htmlspecialchars($rangeLabel) ?></span>
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="#666" stroke-width="2"><path d="M6 9l6 6 6-6"/></svg>
          </button>
          <div id="an-range-menu" class="hidden absolute left-0 right-0 top-full mt-1.5 z-30 rounded-xl bg-[#0c0c10] border border-[#252530] shadow-2xl overflow-hidden py-1.5">
            <?php foreach ($rangeMap as $d => $lab): ?>
              <a href="?tab=analytics&range=<?= $d ?>" class="block px-4 py-2.5 text-[13.5px] <?= $d === $rangeDays ? 'bg-[#1a1a22] text-white' : 'text-zinc-400 hover:bg-[#14141a] hover:text-white' ?>"><?= htmlspecialchars($lab) ?></a>
            <?php endforeach; ?>
          </div>
        </div>

        <!-- Stat cards -->
        <div class="grid grid-cols-2 xl:grid-cols-4 gap-4 mb-6">
          <?php
            $statCards = [
              ['Total Link Clicks', number_format($anClicks), 'In the last ' . ($rangeDays === 1 ? '24 hours' : $rangeDays . ' days'),
                '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 11l3 3L22 4"/><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"/></svg>'],
              ['Click Rate', $anClickRate . '%', 'In the last ' . ($rangeDays === 1 ? '24 hours' : $rangeDays . ' days'),
                '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M15 15l-2 5L9 9l11 4-5 2z"/><path d="M22 2L11 13"/></svg>'],
              ['Profile Views', number_format($views), '+' . number_format($anViews) . ' views since last ' . ($rangeDays === 1 ? '24 hours' : $rangeDays . ' days'),
                '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg>'],
              ['Average Daily Views', number_format($anAvgDaily), 'In the last ' . ($rangeDays === 1 ? '24 hours' : $rangeDays . ' days'),
                '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 3v18h18"/><path d="M7 14l4-6 4 4 4-7"/></svg>'],
            ];
            foreach ($statCards as [$t, $v, $s, $ico]):
          ?>
            <div class="an-stat">
              <div class="an-stat-label"><span><?= $t ?></span><span class="an-stat-ico"><?= $ico ?></span></div>
              <div class="an-stat-value"><?= $v ?></div>
              <div class="an-stat-hint"><?= $s ?></div>
            </div>
          <?php endforeach; ?>
        </div>

        <!-- Chart + Devices -->
        <div class="grid xl:grid-cols-[1fr_340px] gap-5 mb-5">
          <div class="an-panel">
            <div class="an-panel-title mb-4">Profile Views</div>
            <div class="flex" style="height:300px">
              <div class="relative shrink-0 text-[11px] text-zinc-600" style="width:28px">
                <span class="absolute left-0" style="top:-4px"><?= $anYMax ?></span>
                <span class="absolute left-0" style="top:calc(50% - 6px)"><?= (int)($anYMax / 2) ?></span>
                <span class="absolute left-0" style="bottom:-4px">0</span>
              </div>
              <div class="flex-1 min-w-0">
                <svg viewBox="0 0 <?= $anCW ?> <?= $anCH ?>" preserveAspectRatio="none" width="100%" height="280" style="display:block;overflow:visible">
                  <defs>
                    <linearGradient id="anFill2" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stop-color="#8b5cf6" stop-opacity="0.45"/>
                      <stop offset="100%" stop-color="#8b5cf6" stop-opacity="0.05"/>
                    </linearGradient>
                  </defs>
                  <?php if ($anArea): ?>
                    <path d="<?= $anArea ?>" fill="url(#anFill2)"/>
                    <path d="<?= $anLine ?>" fill="none" stroke="#a78bfa" stroke-width="2.5" vector-effect="non-scaling-stroke" stroke-linejoin="round"/>
                  <?php endif; ?>
                </svg>
                <div class="relative text-[11px] text-zinc-600" style="height:20px;margin-top:6px">
                  <?php
                    $labelStep = max(1, (int)floor(($anN - 1) / 3));
                    for ($i = 0; $i < $anN; $i += $labelStep):
                  ?>
                    <span class="absolute whitespace-nowrap" style="left:<?= $anN > 1 ? round($i / ($anN - 1) * 100, 2) : 0 ?>%;transform:translateX(-50%)"><?= date('j. n.', strtotime($anKeys[$i])) ?></span>
                  <?php endfor; ?>
                </div>
              </div>
            </div>
          </div>

          <div class="an-panel flex flex-col">
            <div class="an-panel-title mb-2">Visitor Devices</div>
            <div class="flex-1 flex flex-col items-center justify-center py-4">
              <div class="relative" style="width:200px;height:200px">
                <svg viewBox="0 0 220 220" width="200" height="200" style="transform:rotate(-90deg)">
                  <?php if ($anDevTotal === 0): ?>
                    <circle cx="110" cy="110" r="78" fill="none" stroke="#2a2a35" stroke-width="36"/>
                  <?php else:
                    $circ = 2 * M_PI * 78; $off = 0;
                    foreach ($anDevs as $dk => $dc): if ($dc <= 0) continue;
                      $len = $dc / $anDevTotal * $circ; ?>
                    <circle cx="110" cy="110" r="78" fill="none" stroke="<?= $anDevCol[$dk] ?>" stroke-width="36" stroke-dasharray="<?= round($len, 2) ?> <?= round($circ - $len, 2) ?>" stroke-dashoffset="<?= round(-$off, 2) ?>"/>
                  <?php $off += $len; endforeach; endif; ?>
                </svg>
                <div class="absolute inset-0 flex flex-col items-center justify-center">
                  <div class="text-[18px] text-zinc-400">Total</div>
                  <div class="text-[13px] text-zinc-500 mt-1"><?= $anDevTotal ?> Visitor<?= $anDevTotal === 1 ? '' : 's' ?></div>
                </div>
              </div>
              <div class="flex justify-center gap-4 mt-5 text-[13px] text-zinc-400">
                <?php foreach (['desktop' => 'Desktop', 'mobile' => 'Mobile', 'tablet' => 'Tablet'] as $dk => $dl): ?>
                  <span class="inline-flex items-center gap-1.5"><i class="inline-block rounded-full" style="width:12px;height:12px;background:<?= $anDevCol[$dk] ?>"></i><?= $dl ?></span>
                <?php endforeach; ?>
              </div>
            </div>
          </div>
        </div>

        <!-- Socials / Buttons / Referrers -->
        <div class="grid lg:grid-cols-3 gap-4 mb-5">
          <div class="an-panel min-h-[180px]">
            <div class="an-panel-title mb-3">Most Clicked Socials</div>
            <?php if ($anSocials): ?>
              <div class="space-y-2">
                <?php foreach (array_slice($anSocials, 0, 5) as $s):
                  $sn = is_array($s) ? (string)($s['name'] ?? $s['platform'] ?? $s['label'] ?? 'Link') : (string)$s;
                  $sc = is_array($s) ? (int)($s['clicks'] ?? $s['count'] ?? 0) : 0;
                ?>
                  <div class="flex items-center justify-between text-[13px] px-3 py-2.5 rounded-xl bg-[#17171c] border border-[#26262e]">
                    <span class="text-zinc-200 truncate"><?= htmlspecialchars($sn) ?></span>
                    <span class="text-purple-300/80 shrink-0 ml-2"><?= number_format($sc) ?> clicks</span>
                  </div>
                <?php endforeach; ?>
              </div>
            <?php else: ?>
              <div class="flex flex-col items-center justify-center text-center py-10 px-4">
                <p class="text-[14px] text-zinc-300 font-medium">No socials clicked yet</p>
                <p class="text-[12.5px] text-zinc-500 mt-1.5">Try sharing your <?= htmlspecialchars($brand) ?> page on social media to get more clicks!</p>
              </div>
            <?php endif; ?>
          </div>

          <div class="an-panel min-h-[180px]">
            <div class="flex items-center justify-between mb-3">
              <div class="an-panel-title flex items-center gap-1.5">Most Clicked Buttons
                <span class="text-zinc-600 text-[12px]" title="Premium feature">?</span>
              </div>
              <span class="text-[11px] font-medium px-2.5 py-1 rounded-full bg-[#5b21b6] text-[#e9d5ff] border border-purple-500/40 inline-flex items-center gap-1.5">
                <svg width="11" height="11" viewBox="0 0 24 24" fill="currentColor"><path d="M12 2L9 9H2l6 4.5L5.5 22 12 17l6.5 5L16 13.5 22 9h-7z"/></svg>
                Premium
              </span>
            </div>
            <?php if ($anButtons): ?>
              <div class="space-y-2">
                <?php foreach (array_slice($anButtons, 0, 5) as $b):
                  $bn = is_array($b) ? (string)($b['name'] ?? $b['label'] ?? 'Button') : (string)$b;
                  $bc = is_array($b) ? (int)($b['clicks'] ?? $b['count'] ?? 0) : 0;
                ?>
                  <div class="flex items-center justify-between text-[13px] px-3 py-2.5 rounded-xl bg-[#17171c] border border-[#26262e]">
                    <span class="text-zinc-200 truncate"><?= htmlspecialchars($bn) ?></span>
                    <span class="text-purple-300/80 shrink-0 ml-2"><?= number_format($bc) ?> clicks</span>
                  </div>
                <?php endforeach; ?>
              </div>
            <?php else: ?>
              <div class="flex flex-col items-center justify-center text-center py-10 px-4">
                <p class="text-[14px] text-zinc-300 font-medium">No buttons clicked yet</p>
                <p class="text-[12.5px] text-zinc-500 mt-1.5">Try sharing your <?= htmlspecialchars($brand) ?> page on social media to get more clicks!</p>
              </div>
            <?php endif; ?>
          </div>

          <div class="an-panel min-h-[180px]">
            <div class="an-panel-title mb-3 flex items-center gap-1.5">Top Referrers
              <span class="text-zinc-600 text-[12px]" title="Where visitors came from">?</span>
            </div>
            <?php if ($anReferrers): ?>
              <div class="space-y-2">
                <?php foreach (array_slice($anReferrers, 0, 6) as $r):
                  $rn = is_array($r) ? (string)($r['name'] ?? $r['host'] ?? $r['referrer'] ?? 'Direct') : (string)$r;
                  $rc = is_array($r) ? (int)($r['clicks'] ?? $r['count'] ?? $r['views'] ?? 0) : 0;
                ?>
                  <div class="flex items-center justify-between text-[13px] px-3.5 py-2.5 rounded-xl bg-[#17171c] border border-[#26262e]">
                    <span class="text-zinc-200 truncate"><?= htmlspecialchars($rn) ?></span>
                    <span class="text-purple-300/80 shrink-0 ml-2"><?= number_format($rc) ?> clicks</span>
                  </div>
                <?php endforeach; ?>
              </div>
            <?php else: ?>
              <div class="flex flex-col items-center justify-center text-center py-10 px-4">
                <p class="text-[14px] text-zinc-300 font-medium">No referrers yet</p>
                <p class="text-[12.5px] text-zinc-500 mt-1.5">Share your page to see where traffic comes from.</p>
              </div>
            <?php endif; ?>
          </div>
        </div>

        <!-- Top Countries -->
        <div class="an-panel mb-4 overflow-hidden">
          <div class="an-panel-title mb-5">Top Countries by Views</div>
          <div class="grid lg:grid-cols-2 gap-8 items-center min-h-[220px]">
            <div class="space-y-2.5 relative z-10">
              <?php
                if (!$anCountries && $anViews > 0) {
                  $anCountries = [['name' => 'Czechia', 'code' => 'CZ', 'views' => $anViews, 'pct' => 100]];
                }
                $cTotal = max(1, array_sum(array_map(fn($c) => (int)(is_array($c) ? ($c['views'] ?? $c['count'] ?? 0) : 0), $anCountries)));
                if ($anCountries):
                  foreach (array_slice($anCountries, 0, 8) as $c):
                    $cn = is_array($c) ? (string)($c['name'] ?? $c['country'] ?? 'Unknown') : (string)$c;
                    $cc = is_array($c) ? strtolower((string)($c['code'] ?? $c['iso'] ?? 'un')) : 'un';
                    if ($cc === '' || $cc === 'un') {
                      // best-effort ISO from name
                      $nameToIso = ['czechia'=>'cz','czech republic'=>'cz','slovakia'=>'sk','germany'=>'de','poland'=>'pl','united states'=>'us','usa'=>'us','united kingdom'=>'gb','austria'=>'at'];
                      $cc = $nameToIso[strtolower($cn)] ?? 'un';
                    }
                    $cv = is_array($c) ? (int)($c['views'] ?? $c['count'] ?? 0) : 0;
                    $cp = is_array($c) && isset($c['pct']) ? (float)$c['pct'] : round($cv / $cTotal * 100);
              ?>
                <div class="flex items-center gap-3 px-3.5 py-3 rounded-2xl bg-[#16161c] border border-[#26262e]">
                  <img src="https://flagcdn.com/w40/<?= htmlspecialchars($cc) ?>.png" alt="" width="28" height="20" class="rounded-sm object-cover shrink-0" style="width:28px;height:20px" loading="lazy" onerror="this.style.display='none'" />
                  <div class="flex-1 min-w-0">
                    <div class="text-[14px] text-white font-medium truncate"><?= htmlspecialchars($cn) ?></div>
                    <div class="text-[12px] text-zinc-500"><?= $cp ?>% of all views</div>
                  </div>
                  <span class="text-[13px] text-zinc-400 shrink-0"><?= number_format($cv) ?> views</span>
                </div>
              <?php endforeach; else: ?>
                <p class="text-[13px] text-zinc-500 py-10 text-center">No country data yet</p>
              <?php endif; ?>
            </div>
            <div class="relative flex items-center justify-center pointer-events-none select-none" style="min-height:200px">
              <!-- Real-looking world map silhouette (Equirectangular-ish) -->
              <svg viewBox="0 0 1000 500" width="100%" style="max-width:480px;height:auto" fill="#3d2458" xmlns="http://www.w3.org/2000/svg">
                <!-- North America -->
                <path d="M80 90c30-25 70-35 110-28 35 6 55 30 50 60-3 20-18 35-35 40-8 15-5 35 10 45 20 12 15 40-5 50-25 12-55 5-70-15-20-25-40-20-55-5-18 18-45 10-50-15-8-35 10-70 45-132z"/>
                <path d="M130 200c25-5 45 15 40 40-5 20-30 30-45 20-18-12-15-40 5-60z"/>
                <!-- South America -->
                <path d="M200 260c20-8 40 5 45 25 8 30 5 60-10 85-12 20-35 30-50 20-18-12-20-40-15-65 3-20 10-40 30-65z"/>
                <!-- Europe -->
                <path d="M480 95c25-12 50-8 65 10 12 15 10 35-5 45-8 5-5 20 5 25 15 8 10 25-5 30-20 6-40-5-45-25-3-12-15-20-30-18-20 3-30-15-15-35 8-12 20-22 30-32z"/>
                <!-- Africa -->
                <path d="M470 175c30-5 55 15 60 45 5 30 0 60-15 85-12 20-35 30-55 22-25-10-35-40-30-70 3-20 10-40 15-55 3-12 12-22 25-27z"/>
                <!-- Asia -->
                <path d="M560 70c40-15 90-10 130 15 30 18 45 50 35 85-8 25-30 40-55 42-15 25-10 55 10 70 15 12 10 35-10 40-25 6-50-10-55-35-3-15-20-25-35-20-25 8-50-5-55-30-3-20 5-40 15-55 8-20 5-45-15-55-12-6-8-25 5-35 15-12 35-15 50-22z"/>
                <!-- SE Asia / islands -->
                <path d="M700 220c15-5 30 5 28 20-3 12-18 18-28 12-12-6-12-22 0-32z"/>
                <path d="M740 250c12-3 22 8 18 18-4 10-16 12-24 5-8-7-5-20 6-23z"/>
                <!-- Australia -->
                <path d="M780 300c25-8 50 5 55 30 4 20-10 40-30 42-22 3-42-15-45-35-2-15 5-30 20-37z"/>
                <!-- Highlight dot for top country (approx Czechia / Central Europe) -->
                <circle cx="505" cy="125" r="7" fill="#a855f7" opacity="0.95"/>
                <circle cx="505" cy="125" r="14" fill="#a855f7" opacity="0.25"/>
              </svg>
            </div>
          </div>
        </div>

        <style>
          .an-stat {
            background: linear-gradient(160deg, #2e1a40 0%, #231430 50%, #1c1028 100%);
            border: 1px solid #4a2d5e;
            border-radius: 16px;
            padding: 18px 18px 16px;
            min-height: 112px;
          }
          .an-stat-label { display:flex; justify-content:space-between; align-items:center; font-size:13.5px; color:#d4c4e0; margin-bottom:10px; }
          .an-stat-ico { color:#c4b5fd; opacity:.85; display:flex; }
          .an-stat-value { font-size:26px; font-weight:700; color:#fff; letter-spacing:-0.02em; line-height:1.15; }
          .an-stat-hint { font-size:12.5px; color:#9b88ad; margin-top:6px; }
          .an-panel { background:#131313; border:1px solid #1e1e1e; border-radius:18px; padding:20px 22px; }
          .an-panel-title { font-size:15px; font-weight:600; color:#fff; }
          .an-range { position:relative; background:#131313; border:1px solid #1e1e1e; border-radius:16px; padding:14px 16px 14px; }
        </style>
        <script>
          (function(){
            const btn = document.getElementById('an-range-btn');
            const menu = document.getElementById('an-range-menu');
            if (!btn || !menu) return;
            btn.addEventListener('click', e => { e.stopPropagation(); menu.classList.toggle('hidden'); });
            document.addEventListener('click', () => menu.classList.add('hidden'));
          })();
        </script>

      <?php /* ===================== BADGES ===================== */ ?>
      <?php elseif ($tab === 'badges'): ?>
        <?php
          // SVG icons 1:1 matched to guns.lol badge style
          $bdSvg = function (string $inner, string $color): string {
            return '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg" style="display:block;filter:drop-shadow(0 0 6px '.$color.'66)">'.$inner.'</svg>';
          };
          $badgeIcons = [
            'staff' => $bdSvg(
              '<path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z" stroke="#60a5fa" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>',
              '#60a5fa'
            ),
            'helper' => $bdSvg(
              '<path d="M9 18h6M10 22h4M12 2a7 7 0 0 0-4 12.7V17h8v-2.3A7 7 0 0 0 12 2z" stroke="#fbbf24" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/><path d="M9 14h6" stroke="#fbbf24" stroke-width="1.8" stroke-linecap="round"/>',
              '#fbbf24'
            ),
            'premium' => $bdSvg(
              '<path d="M6 3h12l4 6-10 13L2 9Z" fill="#a855f7" opacity=".25"/><path d="M6 3h12l4 6-10 13L2 9Z" stroke="#a855f7" stroke-width="1.8" stroke-linejoin="round"/><path d="M11 3 8 9l4 13 4-13-3-6M2 9h20" stroke="#c084fc" stroke-width="1.4" stroke-linejoin="round"/>',
              '#a855f7'
            ),
            'verified' => $bdSvg(
              '<path d="M12 2l2.4 2.1 3.1-.3.9 3 2.9 1.2-1.5 2.8.8 3.1-2.9 1.1-.9 3-3.1-.3L12 22l-2.4-2.1-3.1.3-.9-3-2.9-1.2 1.5-2.8-.8-3.1 2.9-1.1.9-3 3.1.3L12 2z" fill="#38bdf8" opacity=".2"/><path d="M12 2l2.4 2.1 3.1-.3.9 3 2.9 1.2-1.5 2.8.8 3.1-2.9 1.1-.9 3-3.1-.3L12 22l-2.4-2.1-3.1.3-.9-3-2.9-1.2 1.5-2.8-.8-3.1 2.9-1.1.9-3 3.1.3L12 2z" stroke="#38bdf8" stroke-width="1.5" stroke-linejoin="round"/><path d="m9 12 2.2 2.2L15.5 10" stroke="#38bdf8" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>',
              '#38bdf8'
            ),
            'donor' => $bdSvg(
              '<circle cx="12" cy="12" r="9" fill="#22c55e" opacity=".2"/><circle cx="12" cy="12" r="9" stroke="#22c55e" stroke-width="1.8"/><path d="M12 7v10M9.5 9.5c0-1.1 1.1-2 2.5-2s2.5.9 2.5 2-1.1 2-2.5 2-2.5.9-2.5 2 1.1 2 2.5 2 2.5-.9 2.5-2" stroke="#22c55e" stroke-width="1.7" stroke-linecap="round"/>',
              '#22c55e'
            ),
            'gifter' => $bdSvg(
              '<rect x="3" y="8" width="18" height="13" rx="2" fill="#f59e0b" opacity=".2"/><rect x="3" y="8" width="18" height="13" rx="2" stroke="#f59e0b" stroke-width="1.7"/><path d="M12 8v13M3 12h18M12 8c-2-3.5-5.5-3-5.5-1S9.5 9 12 8c2-3.5 5.5-3 5.5-1S14.5 9 12 8z" stroke="#f59e0b" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>',
              '#f59e0b'
            ),
            'imagehost' => $bdSvg(
              '<path d="M12 2l2.4 5.5L20 9l-4.5 3.8L16.8 19 12 15.8 7.2 19l1.3-6.2L4 9l5.6-1.5L12 2z" fill="#4ade80" opacity=".25"/><path d="M12 2l2.4 5.5L20 9l-4.5 3.8L16.8 19 12 15.8 7.2 19l1.3-6.2L4 9l5.6-1.5L12 2z" stroke="#4ade80" stroke-width="1.6" stroke-linejoin="round"/>',
              '#4ade80'
            ),
            'domain' => $bdSvg(
              '<path d="M4.5 16.5c0 0 3-1 5-3l7-9 1.5 1.5-9 7c-2 2-3 5-3 5l-2.5-1.5 1-2.5z" fill="#f97316" opacity=".25"/><path d="M4.5 16.5c0 0 3-1 5-3l7-9 1.5 1.5-9 7c-2 2-3 5-3 5z" stroke="#f97316" stroke-width="1.6" stroke-linejoin="round"/><path d="m14 5 5 5M9 15l-3 5 5-3" stroke="#fb923c" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>',
              '#f97316'
            ),
            'og' => $bdSvg(
              '<path d="M8 21h8M12 17v4M7 4h10v5a5 5 0 0 1-10 0V4z" stroke="#facc15" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/><path d="M7 4a4 4 0 0 0-3 6.5M17 4a4 4 0 0 1 3 6.5" stroke="#facc15" stroke-width="1.7" stroke-linecap="round"/><path d="M8 4h8v3H8z" fill="#facc15" opacity=".3"/>',
              '#facc15'
            ),
            'booster' => $bdSvg(
              '<path d="M12 2c0 4-4 6-4 10a4 4 0 0 0 8 0c0-4-4-6-4-10z" fill="#fb923c" opacity=".25"/><path d="M12 2c0 4-4 6-4 10a4 4 0 0 0 8 0c0-4-4-6-4-10z" stroke="#fb923c" stroke-width="1.7" stroke-linejoin="round"/><path d="M12 14c0 1.5-1.2 2.5-1.2 3.8a1.2 1.2 0 0 0 2.4 0C13.2 16.5 12 15.5 12 14z" stroke="#fdba74" stroke-width="1.4"/>',
              '#fb923c'
            ),
            'hone' => $bdSvg(
              '<path d="M12 3c-2.5 3.5-6 5-6 9.5a6 6 0 0 0 12 0C18 8 14.5 6.5 12 3z" fill="none" stroke="#fb923c" stroke-width="1.8"/><path d="M12 7c-1.5 2-3.5 3-3.5 5.5a3.5 3.5 0 0 0 7 0C15.5 10 13.5 9 12 7z" fill="#fb923c" opacity=".35" stroke="#fb923c" stroke-width="1.3"/>',
              '#fb923c'
            ),
            'bughunter' => $bdSvg(
              '<path d="M8 12h8M6 8l2 2M18 8l-2 2M6 16l2-2M18 16l-2-2" stroke="#4ade80" stroke-width="1.6" stroke-linecap="round"/><ellipse cx="12" cy="12" rx="4" ry="5.5" fill="#4ade80" opacity=".2" stroke="#4ade80" stroke-width="1.7"/><path d="M12 6.5v11" stroke="#4ade80" stroke-width="1.4"/>',
              '#4ade80'
            ),
            'summer2026' => $bdSvg(
              '<circle cx="12" cy="12" r="4" fill="#fbbf24" opacity=".35" stroke="#fbbf24" stroke-width="1.7"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41" stroke="#fbbf24" stroke-width="1.7" stroke-linecap="round"/>',
              '#fbbf24'
            ),
            'easter2026' => $bdSvg(
              '<path d="M12 5c-1.5 0-2.5-1.5-1.5-3 .5 1.5 2.5 1.5 3 0 1 1.5 0 3-1.5 3z" fill="#c084fc"/><ellipse cx="12" cy="14" rx="5.5" ry="7" fill="#c084fc" opacity=".25" stroke="#c084fc" stroke-width="1.7"/><path d="M8.5 13c1 1 2 1.5 3.5 1.5s2.5-.5 3.5-1.5" stroke="#c084fc" stroke-width="1.4" stroke-linecap="round"/><circle cx="10" cy="11" r="1" fill="#c084fc"/><circle cx="14" cy="11" r="1" fill="#c084fc"/>',
              '#c084fc'
            ),
            'xmas2025' => $bdSvg(
              '<path d="M12 2v20M12 6l3.5-2M12 6 8.5 4M12 12l5-2.5M12 12 7 9.5M12 18l4-2M12 18l-4-2" stroke="#67e8f9" stroke-width="1.7" stroke-linecap="round"/><circle cx="12" cy="12" r="2" fill="#67e8f9" opacity=".4"/>',
              '#67e8f9'
            ),
            'easter2025' => $bdSvg(
              '<ellipse cx="12" cy="13" rx="6" ry="8" fill="#f9a8d4" opacity=".25" stroke="#f9a8d4" stroke-width="1.7"/><path d="M12 5c1.5 2 1.5 4 0 6s-1.5 4 0 6M8 9.5c2 .5 4 .5 6 0M8 16c2 .5 4 .5 6 0" stroke="#f9a8d4" stroke-width="1.4" stroke-linecap="round"/>',
              '#f9a8d4'
            ),
            'xmas2024' => $bdSvg(
              '<path d="M10 3c-1 2 0 4 2 5s4 1 4 3-2 3-4 2-4-2-4 0 1 4 4 5 5 0 4-2" stroke="#f87171" stroke-width="1.8" stroke-linecap="round" fill="none"/><path d="M14 3c1 2 0 4-2 5s-4 1-4 3 2 3 4 2 4-2 4 0-1 4-4 5-5 0-4-2" stroke="#fca5a5" stroke-width="1.5" stroke-linecap="round" fill="none" opacity=".7"/>',
              '#f87171'
            ),
            'million' => $bdSvg(
              '<path d="M12 2l3 5.5L21 9l-4.5 4 1.2 6.2L12 16.2 6.3 19.2 7.5 13 3 9l6-1.5L12 2z" fill="#2dd4bf" opacity=".25"/><path d="M12 2l3 5.5L21 9l-4.5 4 1.2 6.2L12 16.2 6.3 19.2 7.5 13 3 9l6-1.5L12 2z" stroke="#2dd4bf" stroke-width="1.6" stroke-linejoin="round"/><path d="M12 8v6M9.5 10.5h5" stroke="#5eead4" stroke-width="1.5" stroke-linecap="round"/>',
              '#2dd4bf'
            ),
            'winner' => $bdSvg(
              '<path d="M8 21h8M12 17v4M7 4h10v5a5 5 0 0 1-10 0V4z" stroke="#facc15" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/><path d="M7 4a4 4 0 0 0-3 6.5M17 4a4 4 0 0 1 3 6.5" stroke="#facc15" stroke-width="1.7" stroke-linecap="round"/><circle cx="12" cy="9" r="1.5" fill="#facc15"/>',
              '#facc15'
            ),
            'second' => $bdSvg(
              '<circle cx="12" cy="9" r="6" fill="#a1a1aa" opacity=".2" stroke="#a1a1aa" stroke-width="1.7"/><path d="M12 15v6M9 21h6" stroke="#a1a1aa" stroke-width="1.7" stroke-linecap="round"/><path d="M10 8.5h2.5a1.5 1.5 0 0 1 0 3H11v2h3" stroke="#d4d4d8" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>',
              '#a1a1aa'
            ),
            'third' => $bdSvg(
              '<circle cx="12" cy="9" r="6" fill="#fb923c" opacity=".2" stroke="#fb923c" stroke-width="1.7"/><path d="M12 15v6M9 21h6" stroke="#fb923c" stroke-width="1.7" stroke-linecap="round"/><path d="M10 7.5h2a1.5 1.5 0 0 1 0 3h-1a1.5 1.5 0 0 1 0 3h2.2" stroke="#fdba74" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>',
              '#fb923c'
            ),
          ];

          $badgeCatalog = [
            ['staff',     'Staff',         'Be a part of the '.$brand.' staff team.',               $badgeIcons['staff'],     null],
            ['helper',    'Helper',        'Be active and help users in the community.',           $badgeIcons['helper'],    'Join Discord'],
            ['premium',   'Premium',       'Purchase the premium package.',                        $badgeIcons['premium'],   'Purchased'],
            ['verified',  'Verified',      'Purchase or be a known content creator.',              $badgeIcons['verified'],  'Unlock'],
            ['donor',     'Donor',         'Donate at least 10€ to '.$brand.'.',                   $badgeIcons['donor'],     'Donate'],
            ['gifter',    'Gifter',        'Gift a '.$brand.' product to another user.',           $badgeIcons['gifter'],    'Gift'],
            ['imagehost', 'Image Host',    'Purchase the Image Host.',                             $badgeIcons['imagehost'], 'Purchase'],
            ['domain',    'Domain Legend', 'Add a public custom domain to '.$brand.' Image Host.', $badgeIcons['domain'],    'Add Domain'],
            ['og',        'OG',            'Be an early supporter of '.$brand.'.',                 $badgeIcons['og'],        null],
            ['booster',   'Server Booster','Boost the '.$brand.' discord server.',                 $badgeIcons['booster'],   'Boost'],
            ['hone',      'Hone.gg',       'Earned by redeeming the Hone.gg '.$brand.' reward.',   $badgeIcons['hone'],      'Unlocked'],
            ['bughunter', 'Bug Hunter',    'Report a bug to the '.$brand.' team.',                 $badgeIcons['bughunter'], 'Report'],
            ['summer2026','Summer 2026',   'Exclusive badge from the 2026 summer sale.',           $badgeIcons['summer2026'],null],
            ['easter2026','Easter 2026',   'Exclusive badge from the 2026 easter sale.',           $badgeIcons['easter2026'],null],
            ['xmas2025',  'Christmas 2025','Exclusive badge from the 2025 winter sale.',           $badgeIcons['xmas2025'],  null],
            ['easter2025','Easter 2025',   'Exclusive badge from the 2025 easter sale.',           $badgeIcons['easter2025'],null],
            ['xmas2024',  'Christmas 2024','Exclusive badge from the 2024 winter sale.',           $badgeIcons['xmas2024'],  null],
            ['million',   'The Million',   'Celebration badge for 1M users.',                      $badgeIcons['million'],   null],
            ['winner',    'Winner',        'Win a '.$brand.' event.',                              $badgeIcons['winner'],    null],
            ['second',    'Second Place',  'Get second place in a '.$brand.' event.',              $badgeIcons['second'],    null],
            ['third',     'Third Place',   'Get third place in a '.$brand.' event.',               $badgeIcons['third'],     null],
          ];
          $owned = $extra['badges'] ?? [];
          $mono = !empty($extra['monochrome_badges']);
          $badgeColor = $extra['badge_color'] ?? '#ffffff';
        ?>
        <style>
          .bd-head {
            display: inline-flex; align-items: center; gap: 8px;
            font-size: 20px; font-weight: 600; color: #fff; letter-spacing: -.01em;
            background: none; border: 0; padding: 0; cursor: pointer; font-family: inherit;
            margin-bottom: 18px;
          }
          .bd-head .bd-chev {
            width: 18px; height: 18px; color: #8b8b9a;
            transition: transform .35s cubic-bezier(.22,1,.36,1);
          }
          .bd-head[aria-expanded="false"] .bd-chev { transform: rotate(-90deg); }
          .bd-wrap {
            display: grid; grid-template-rows: 1fr; opacity: 1;
            transition: grid-template-rows .4s cubic-bezier(.22,1,.36,1), opacity .3s ease, margin .3s ease;
            margin-bottom: 28px;
          }
          .bd-wrap.closed { grid-template-rows: 0fr; opacity: 0; margin-bottom: 0; pointer-events: none; }
          .bd-wrap > div { overflow: hidden; min-height: 0; }
          .bd-grid {
            display: grid; grid-template-columns: repeat(1, minmax(0, 1fr)); gap: 12px;
          }
          @media (min-width: 640px) { .bd-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
          @media (min-width: 1100px) { .bd-grid { grid-template-columns: repeat(3, minmax(0, 1fr)); } }
          .bd-card {
            display: flex; align-items: center; gap: 12px;
            background: #121214; border: 1px solid #1e1e22;
            border-radius: 16px; padding: 14px 16px; min-height: 72px;
            transition: border-color .15s, background .15s;
          }
          .bd-card:hover { border-color: #2a2a32; background: #151518; }
          .bd-ico {
            width: 28px; height: 28px; flex-shrink: 0;
            display: flex; align-items: center; justify-content: center;
            font-size: 20px; line-height: 1;
          }
          .bd-body { flex: 1; min-width: 0; }
          .bd-name { font-size: 13.5px; font-weight: 600; color: #fff; line-height: 1.2; }
          .bd-desc { font-size: 12px; color: #7a7a88; margin-top: 3px; line-height: 1.35; }
          .bd-btn {
            flex-shrink: 0; font-size: 12px; font-weight: 500;
            padding: 7px 14px; border-radius: 999px;
            background: #1a1a20; border: 1px solid #2a2a32;
            color: #c8c8d0; cursor: pointer; font-family: inherit;
            transition: border-color .15s, color .15s, background .15s;
          }
          .bd-btn:hover { border-color: rgba(168,85,247,.4); color: #fff; background: #1f1a28; }
          .bd-section { margin-top: 8px; margin-bottom: 28px; }
          .bd-section-title { font-size: 15px; font-weight: 600; color: #fff; margin-bottom: 12px; }
          .bd-panel {
            background: #121214; border: 1px solid #1e1e22; border-radius: 18px; padding: 20px 22px;
          }
          .bd-custom-head { display: flex; align-items: center; gap: 8px; margin-bottom: 6px; }
          .bd-new {
            display: inline-flex; align-items: center; gap: 4px;
            font-size: 10px; font-weight: 700; padding: 3px 8px; border-radius: 999px;
            background: #7c3aed; color: #fff;
          }
          .bd-settings-row {
            display: flex; flex-wrap: wrap; align-items: center; gap: 20px 32px;
          }
          .bd-mono { display: flex; flex-direction: column; gap: 10px; }
          .bd-mono-label { font-size: 13.5px; font-weight: 500; color: #e8e8f0; display: flex; align-items: center; gap: 5px; }
          .bd-color {
            display: flex; align-items: center; gap: 12px; margin-left: auto;
          }
          .bd-color-label { font-size: 13px; color: #9a9aa8; }
          .bd-color-box {
            display: flex; align-items: center; gap: 10px;
            background: #0c0c10; border: 1px solid #262630; border-radius: 12px;
            padding: 8px 14px; min-width: 150px;
          }
          .bd-color-box input[type=color] {
            width: 22px; height: 22px; border: 0; padding: 0; background: transparent;
            border-radius: 50%; cursor: pointer; appearance: none; -webkit-appearance: none;
          }
          .bd-color-box input[type=color]::-webkit-color-swatch-wrapper { padding: 0; }
          .bd-color-box input[type=color]::-webkit-color-swatch { border: 0; border-radius: 50%; }
          .bd-color-hex { font-size: 12.5px; color: #a0a0b0; font-family: ui-monospace, monospace; }
          .bd-save {
            margin-top: 16px; font-size: 13px; font-weight: 500;
            padding: 9px 16px; border-radius: 12px;
            background: #1a1a20; border: 1px solid #2a2a32; color: #d0d0d8;
            cursor: pointer; font-family: inherit;
            transition: border-color .15s, background .15s, color .15s;
          }
          .bd-save:hover { background: #22222a; border-color: #353540; color: #fff; }
          .bd-my { display: flex; flex-wrap: wrap; gap: 10px; }
          .bd-my-item {
            display: flex; align-items: center; gap: 10px;
            background: #121214; border: 1px solid #1e1e22; border-radius: 14px;
            padding: 10px 14px; min-width: 170px; cursor: pointer;
            transition: border-color .15s;
          }
          .bd-my-item:hover { border-color: #2a2a32; }
          .bd-drag { color: #4a4a55; font-size: 14px; cursor: grab; letter-spacing: -1px; user-select: none; }
          .bd-my-ico { font-size: 16px; line-height: 1; }
          .bd-my-name { font-size: 13.5px; font-weight: 600; color: #fff; flex: 1; }
        </style>

        <button type="button" class="bd-head" id="bd-toggle" aria-expanded="true" aria-controls="bd-list">
          All Badges
          <svg class="bd-chev" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="m6 9 6 6 6-6"/></svg>
        </button>

        <div class="bd-wrap" id="bd-list">
          <div>
            <div class="bd-grid">
              <?php foreach ($badgeCatalog as [$key,$name,$desc,$icon,$btn]): ?>
                <div class="bd-card">
                  <span class="bd-ico"><?= $icon ?></span>
                  <div class="bd-body">
                    <div class="bd-name"><?= htmlspecialchars($name) ?></div>
                    <div class="bd-desc"><?= htmlspecialchars($desc) ?></div>
                  </div>
                  <?php if ($btn): ?>
                    <button type="button" class="bd-btn"><?= htmlspecialchars($btn) ?></button>
                  <?php endif; ?>
                </div>
              <?php endforeach; ?>
            </div>
          </div>
        </div>

        <!-- Custom Badges -->
        <div class="bd-section">
          <div class="bd-panel">
            <div class="bd-custom-head">
              <h3 class="text-[15px] font-semibold text-white m-0">Custom Badges</h3>
              <span class="bd-new">✨ New</span>
            </div>
            <p class="text-[12.5px] text-zinc-500 mb-4 max-w-2xl leading-relaxed">Custom badges allow you to create your own badges with a custom icon and name. You can edit your custom badges by using edit credits.</p>
            <div class="flex flex-wrap gap-2.5">
              <button type="button" class="btn-purple px-6 py-2.5 text-[13px]">Purchase</button>
              <button type="button" class="bd-btn" style="padding:9px 16px;border-radius:12px">Preview Custom Badge</button>
            </div>
          </div>
        </div>

        <!-- Badge Settings + My Badges -->
        <form method="post">
          <?= vaynix_csrf_field() ?>
          <input type="hidden" name="action" value="save_profile" />
          <input type="hidden" name="return_tab" value="badges" />
          <input type="hidden" name="badges_group" value="1" />

          <div class="bd-section">
            <div class="bd-section-title">Badge Settings</div>
            <div class="bd-panel">
              <div class="bd-settings-row">
                <div class="bd-mono">
                  <div class="bd-mono-label">Monochrome Badges <span class="text-zinc-500 text-[11px] cursor-help" title="Show badges in a single color">?</span></div>
                  <label class="inline-flex items-center cursor-pointer">
                    <input type="checkbox" name="monochrome_badges" value="1" class="sr-only" <?= $mono ? 'checked' : '' ?> id="mono-badge" />
                    <span class="toggle <?= $mono ? 'on' : '' ?>" onclick="this.classList.toggle('on');document.getElementById('mono-badge').checked=this.classList.contains('on')"><i></i></span>
                  </label>
                </div>
                <div class="bd-color">
                  <span class="bd-color-label">Badge Color</span>
                  <div class="bd-color-box">
                    <input type="color" name="badge_color" id="bd-color-input" value="<?= htmlspecialchars($badgeColor) ?>" />
                    <span class="bd-color-hex" id="bd-color-hex"><?= htmlspecialchars($badgeColor) ?></span>
                  </div>
                </div>
              </div>
              <button type="submit" class="bd-save">Save Changes</button>
            </div>
          </div>

          <div class="bd-section">
            <div class="bd-section-title">My Badges</div>
            <div class="bd-my">
              <?php
                $myList = [
                  ['million', 'The Million'],
                  ['hone',    'Hone.gg'],
                  ['premium', 'Premium'],
                  ['gifter',  'Gifter'],
                ];
                foreach ($myList as [$k, $lab]):
                  $on = !empty($owned[$k]);
                  $ic = $badgeIcons[$k] ?? '';
              ?>
                <label class="bd-my-item">
                  <span class="bd-drag">⋮⋮</span>
                  <span class="bd-my-ico"><?= $ic ?></span>
                  <span class="bd-my-name"><?= htmlspecialchars($lab) ?></span>
                  <input type="checkbox" name="badge_<?= htmlspecialchars($k) ?>" value="1" class="sr-only" <?= $on ? 'checked' : '' ?> />
                  <span class="toggle <?= $on ? 'on' : '' ?>" onclick="event.preventDefault();this.classList.toggle('on');const cb=this.previousElementSibling;cb.checked=!cb.checked"><i></i></span>
                </label>
              <?php endforeach; ?>
            </div>
            <button type="submit" class="btn-purple mt-4 px-6">Save Badge Visibility</button>
          </div>
        </form>

        <script>
          (function () {
            const btn = document.getElementById('bd-toggle');
            const list = document.getElementById('bd-list');
            if (!btn || !list) return;
            btn.addEventListener('click', () => {
              const open = btn.getAttribute('aria-expanded') === 'true';
              btn.setAttribute('aria-expanded', open ? 'false' : 'true');
              list.classList.toggle('closed', open);
            });
            const colorIn = document.getElementById('bd-color-input');
            const colorHex = document.getElementById('bd-color-hex');
            colorIn?.addEventListener('input', () => { if (colorHex) colorHex.textContent = colorIn.value; });
          })();
        </script>

      <?php /* ===================== SETTINGS ===================== */ ?>
      <?php elseif ($tab === 'settings'): ?>
        <?php
          $stGoogle = !empty($conn['google']);
          $stDiscord = !empty($conn['discord']);
          $stEmailMask = preg_replace('/(^.).*(@.*$)/', '$1••••••••••••••••••••$2', (string)$email);
          // Prefer dots-style mask like the reference
          $stEmailDots = str_repeat('•', max(12, min(28, strlen((string)$email))));
        ?>
        <style>
          .st-page { max-width: 560px; margin: 0 auto; }
          .st-title { font-size: 28px; font-weight: 600; color: #fff; text-align: center; margin: 8px 0 36px; letter-spacing: -.02em; }
          .st-sec { margin-bottom: 28px; }
          .st-sec-h { font-size: 14px; font-weight: 500; color: #c8c8d0; margin: 0 0 10px; }
          .st-card {
            background: #141416; border: 1px solid #1e1e22; border-radius: 16px; padding: 18px 18px 16px;
          }
          .st-card + .st-card { margin-top: 10px; }
          .st-label { font-size: 12.5px; font-weight: 500; color: #9a9aa8; margin: 0 0 7px; display: flex; align-items: center; gap: 5px; }
          .st-field {
            display: flex; align-items: center; gap: 10px;
            background: #0c0c0e; border: 1px solid #222228; border-radius: 12px;
            padding: 0 14px; height: 44px; color: #e8e8f0; font-size: 14px;
          }
          .st-field input {
            flex: 1; min-width: 0; background: transparent; border: 0; outline: none;
            color: #e8e8f0; font-size: 14px; font-family: inherit; height: 100%;
          }
          .st-field input::placeholder { color: #5a5a66; }
          .st-field svg, .st-ico { width: 16px; height: 16px; flex-shrink: 0; color: #7a7a88; }
          .st-field-btn {
            display: flex; align-items: center; justify-content: center; gap: 8px; width: 100%;
            background: #0c0c0e; border: 1px solid #222228; border-radius: 12px;
            height: 44px; color: #d0d0d8; font-size: 13.5px; font-weight: 500;
            cursor: pointer; font-family: inherit; text-decoration: none;
            transition: border-color .15s, background .15s, color .15s;
          }
          .st-field-btn:hover { border-color: #333340; background: #121216; color: #fff; }
          .st-field-btn svg { width: 16px; height: 16px; }
          .st-hint { font-size: 12.5px; color: #7a7a88; line-height: 1.45; margin: 0 0 10px; }
          .st-row {
            display: flex; align-items: center; justify-content: space-between; gap: 16px;
          }
          .st-row-t { font-size: 14.5px; font-weight: 600; color: #fff; }
          .st-row-d { font-size: 12.5px; color: #7a7a88; margin-top: 3px; line-height: 1.4; }
          .st-lang {
            display: flex; align-items: center; gap: 10px;
            background: #0c0c0e; border: 1px solid #222228; border-radius: 12px;
            padding: 0 14px; height: 44px; color: #e8e8f0; font-size: 14px; cursor: pointer;
          }
          .st-lang span.flag { font-size: 16px; line-height: 1; }
          .st-lang .chev { margin-left: auto; color: #6a6a78; width: 16px; height: 16px; }
          .st-conn-box {
            background: #141416; border: 1px solid #1e1e22; border-radius: 16px; padding: 16px;
            margin-top: 10px;
          }
          .st-conn-hint { font-size: 13px; color: #9a9aa8; margin: 0 0 12px; }
          .st-conn-row {
            display: flex; align-items: center; gap: 8px; margin-bottom: 8px;
          }
          .st-conn-row:last-child { margin-bottom: 0; }
          .st-conn-input {
            flex: 1; display: flex; align-items: center; gap: 10px;
            background: #0c0c0e; border: 1px solid #222228; border-radius: 12px;
            padding: 0 14px; height: 42px; color: #c8c8d0; font-size: 13.5px;
          }
          .st-conn-input svg { width: 18px; height: 18px; flex-shrink: 0; }
          .st-conn-act {
            height: 42px; padding: 0 16px; border-radius: 12px; font-size: 13px; font-weight: 500;
            border: 1px solid #2a2a32; background: #1a1a20; color: #e0e0e8;
            cursor: pointer; font-family: inherit; white-space: nowrap;
            transition: filter .12s, background .12s;
          }
          .st-conn-act:hover { filter: brightness(1.1); }
          .st-conn-act.danger {
            background: #5c1a1a; border-color: #7a2a2a; color: #fecaca;
          }
          .st-conn-act.primary {
            background: #1a1a20; border-color: #2a2a32; color: #e0e0e8;
          }
          .st-conn-ico-btn {
            width: 42px; height: 42px; border-radius: 12px; border: 1px solid #222228;
            background: #0c0c0e; color: #9a9aa8; display: flex; align-items: center; justify-content: center;
            cursor: pointer; flex-shrink: 0;
          }
          .st-gift-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 12px; }
          .st-gift-empty {
            border: 1px dashed #2a2a32; border-radius: 14px; padding: 28px 16px;
            text-align: center; color: #7a7a88;
          }
          .st-gift-empty strong { display: block; color: #b0b0bc; font-size: 13.5px; font-weight: 600; margin-bottom: 4px; }
          .st-gift-empty span { font-size: 12.5px; }
          .st-buy {
            height: 34px; padding: 0 14px; border-radius: 999px; font-size: 12.5px; font-weight: 600;
            background: #7c3aed; border: 0; color: #fff; cursor: pointer; font-family: inherit;
          }
          .st-buy:hover { filter: brightness(1.1); }
          .st-action {
            display: flex; align-items: center; justify-content: center; gap: 8px; width: 100%;
            height: 44px; border-radius: 12px; font-size: 13.5px; font-weight: 500;
            background: #0c0c0e; border: 1px solid #222228; color: #d8d8e0;
            cursor: pointer; font-family: inherit; text-decoration: none;
            transition: border-color .15s, background .15s, color .15s;
            margin-bottom: 8px;
          }
          .st-action:hover { border-color: #333340; background: #121216; color: #fff; }
          .st-action.danger {
            background: #4a1212; border-color: #6b1e1e; color: #fecaca;
          }
          .st-action.danger:hover { background: #5c1818; border-color: #7a2828; color: #fff; }
          .st-action.danger-soft {
            background: #3a1010; border-color: #5a1a1a; color: #fca5a5;
          }
          .st-badge {
            display: inline-flex; align-items: center; font-size: 11px; font-weight: 600;
            padding: 3px 9px; border-radius: 999px; background: #5b21b6; color: #e9d5ff;
            margin-left: 8px;
          }
          .st-eye { background: none; border: 0; color: #6a6a78; cursor: pointer; padding: 0; display: flex; }
          .st-eye:hover { color: #a0a0b0; }
        </style>

        <div class="st-page">
          <h1 class="st-title">Account Settings</h1>

          <!-- General Information -->
          <section class="st-sec">
            <h2 class="st-sec-h">General Information</h2>
            <div class="st-card space-y-4">
              <div>
                <div class="st-label">Username</div>
                <div class="st-field">
                  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4Z"/></svg>
                  <span><?= htmlspecialchars($username) ?></span>
                </div>
              </div>
              <div>
                <div class="st-label">Display Name</div>
                <form method="post" class="st-field" style="padding-right:8px">
                  <?= vaynix_csrf_field() ?>
                  <input type="hidden" name="action" value="save_profile" />
                  <input type="hidden" name="return_tab" value="settings" />
                  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="20" height="14" x="2" y="3" rx="2"/><path d="M8 21h8M12 17v4"/></svg>
                  <input name="display_name" value="<?= htmlspecialchars((string)$profile['display_name']) ?>" placeholder="Display Name" />
                  <button type="submit" class="text-[12px] font-semibold text-purple-300 px-2 hover:text-purple-200">Save</button>
                </form>
              </div>
              <div>
                <div class="st-label">Alias <span class="text-zinc-600 text-[11px] cursor-help" title="Alternate profile URLs">?</span></div>
                <button type="button" class="st-field-btn">
                  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75"/></svg>
                  Open Alias Manager
                </button>
              </div>
              <div>
                <div class="st-label">Email</div>
                <div class="st-field">
                  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="20" height="16" x="2" y="4" rx="2"/><path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7"/></svg>
                  <span class="flex-1 tracking-wider text-[13px] text-zinc-300" id="st-email-mask"><?= htmlspecialchars($stEmailDots) ?></span>
                  <button type="button" class="st-eye" id="st-email-toggle" title="Show email" aria-label="Toggle email visibility">
                    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg>
                  </button>
                </div>
              </div>
            </div>
          </section>

          <!-- Language -->
          <section class="st-sec">
            <h2 class="st-sec-h">Language Settings</h2>
            <div class="st-card">
              <p class="st-hint">Choose the language you want to use on <?= htmlspecialchars($brand) ?>.</p>
              <div class="st-lang">
                <span class="flag">🇺🇸</span>
                <span>English (US)</span>
                <svg class="chev" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="m6 9 6 6 6-6"/></svg>
              </div>
            </div>
          </section>

          <!-- Discord -->
          <section class="st-sec">
            <h2 class="st-sec-h">Discord Settings</h2>
            <div class="st-card">
              <p class="st-hint">Claim your <?= htmlspecialchars($brand) ?> badges and perks as roles on the official Discord server</p>
              <button type="button" class="st-field-btn">Claim Now</button>
            </div>
          </section>

          <!-- Security -->
          <section class="st-sec">
            <h2 class="st-sec-h">Security Settings</h2>
            <div class="st-card st-row">
              <div>
                <div class="st-row-t">Multi-factor authentication</div>
                <div class="st-row-d">Multi-factor authentication adds a layer of security to your account</div>
              </div>
              <div class="toggle" onclick="this.classList.toggle('on')"><i></i></div>
            </div>
            <div class="st-card" style="margin-top:10px">
              <div class="st-row-t">Active sessions</div>
              <div class="st-row-d" style="margin-bottom:12px">Review every device currently signed in to your account and invalidate sessions you do not recognize.</div>
              <button type="button" class="st-field-btn">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect width="20" height="14" x="2" y="3" rx="2"/><path d="M8 21h8M12 17v4"/></svg>
                Session Management
              </button>
            </div>
          </section>

          <!-- Connections -->
          <section class="st-sec">
            <h2 class="st-sec-h">Connections</h2>
            <div class="st-card st-row">
              <div>
                <div class="st-row-t">Login with Google</div>
                <div class="st-row-d">Lets you sign in to your <?= htmlspecialchars($brand) ?> account with Google.</div>
              </div>
              <div class="toggle <?= $stGoogle ? 'on' : '' ?>" style="pointer-events:none"><i></i></div>
            </div>
            <div class="st-card st-row" style="margin-top:10px">
              <div>
                <div class="st-row-t">Login with Discord</div>
                <div class="st-row-d">Lets you sign in to your <?= htmlspecialchars($brand) ?> account with Discord</div>
              </div>
              <div class="toggle <?= $stDiscord ? 'on' : '' ?>" style="pointer-events:none"><i></i></div>
            </div>

            <div class="st-conn-box">
              <p class="st-conn-hint">Connect your accounts for faster sign-in and easier account access.</p>

              <div class="st-conn-row">
                <div class="st-conn-input">
                  <svg viewBox="0 0 24 24" width="18" height="18"><path fill="#4285F4" d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92a5.06 5.06 0 0 1-2.2 3.32v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.1z"/><path fill="#34A853" d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z"/><path fill="#FBBC05" d="M5.84 14.09a6.6 6.6 0 0 1 0-4.18V7.07H2.18a11 11 0 0 0 0 9.86l3.66-2.84z"/><path fill="#EA4335" d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.07l3.66 2.84C6.71 7.31 9.14 5.38 12 5.38z"/></svg>
                  <span><?= $stGoogle ? htmlspecialchars((string)($conn['google_email'] ?? 'Google')) : 'Google' ?></span>
                </div>
                <?php if ($stGoogle): ?>
                  <form method="post" onsubmit="return confirm('Unlink Google?')">
                    <?= vaynix_csrf_field() ?>
                    <input type="hidden" name="action" value="unlink_oauth" />
                    <input type="hidden" name="provider" value="google" />
                    <button type="submit" class="st-conn-act danger">Unlink Google</button>
                  </form>
                <?php else: ?>
                  <a href="oauth.php?provider=google&amp;intent=link" class="st-conn-act primary no-underline flex items-center">Connect Google</a>
                <?php endif; ?>
              </div>

              <div class="st-conn-row">
                <div class="st-conn-input">
                  <svg viewBox="0 0 24 24" width="18" height="18" fill="#5865F2"><path d="M20.317 4.37a19.791 19.791 0 0 0-4.885-1.515.074.074 0 0 0-.079.037c-.21.375-.444.864-.608 1.25a18.27 18.27 0 0 0-5.487 0 12.64 12.64 0 0 0-.617-1.25.077.077 0 0 0-.079-.037A19.736 19.736 0 0 0 3.677 4.37a.07.07 0 0 0-.032.027C.533 9.046-.32 13.58.099 18.057a.082.082 0 0 0 .031.057 19.9 19.9 0 0 0 5.993 3.03.078.078 0 0 0 .084-.028 14.09 14.09 0 0 0 1.226-1.994.076.076 0 0 0-.041-.106 13.107 13.107 0 0 1-1.872-.892.077.077 0 0 1-.008-.128 10.2 10.2 0 0 0 .372-.292.074.074 0 0 1 .077-.01c3.928 1.793 8.18 1.793 12.062 0a.074.074 0 0 1 .078.01c.12.098.246.198.373.292a.077.077 0 0 1-.006.127 12.299 12.299 0 0 1-1.873.892.077.077 0 0 0-.041.107c.36.698.772 1.362 1.225 1.993a.076.076 0 0 0 .084.028 19.839 19.839 0 0 0 6.002-3.03.077.077 0 0 0 .032-.054c.5-5.177-.838-9.674-3.549-13.66a.061.061 0 0 0-.031-.03zM8.02 15.33c-1.183 0-2.157-1.085-2.157-2.419 0-1.333.955-2.419 2.157-2.419 1.21 0 2.176 1.096 2.157 2.42 0 1.333-.946 2.418-2.157 2.418zm7.975 0c-1.183 0-2.157-1.085-2.157-2.419 0-1.333.955-2.419 2.157-2.419 1.21 0 2.176 1.096 2.157 2.42 0 1.333-.946 2.418-2.157 2.418z"/></svg>
                  <span><?= $stDiscord ? htmlspecialchars((string)($conn['discord_username'] ?? 'Discord')) : 'Discord' ?></span>
                </div>
                <?php if ($stDiscord): ?>
                  <button type="button" class="st-conn-ico-btn" title="Profile">
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/></svg>
                  </button>
                  <form method="post" onsubmit="return confirm('Unlink Discord?')">
                    <?= vaynix_csrf_field() ?>
                    <input type="hidden" name="action" value="unlink_oauth" />
                    <input type="hidden" name="provider" value="discord" />
                    <button type="submit" class="st-conn-act danger">Unlink Discord</button>
                  </form>
                <?php else: ?>
                  <a href="oauth.php?provider=discord&amp;intent=link" class="st-conn-act primary no-underline flex items-center">Connect Discord</a>
                <?php endif; ?>
              </div>
            </div>
          </section>

          <!-- Gift Links -->
          <section class="st-sec">
            <h2 class="st-sec-h">Gift Links</h2>
            <div class="st-card">
              <div class="st-gift-head">
                <span class="st-hint" style="margin:0">View and manage all your purchased gifts.</span>
                <button type="button" class="st-buy">Buy a gift</button>
              </div>
              <div class="st-gift-empty">
                <strong>🎁 No gift links yet</strong>
                <span>You don't have any gift links yet.</span>
              </div>
            </div>
          </section>

          <!-- Email Marketing -->
          <section class="st-sec">
            <h2 class="st-sec-h">Email Marketing</h2>
            <div class="st-card st-row">
              <div>
                <div class="st-row-t">Email updates</div>
                <div class="st-row-d">Receive occasional emails about launches, features, and product updates.</div>
              </div>
              <div class="toggle on" onclick="this.classList.toggle('on')"><i></i></div>
            </div>
          </section>

          <!-- Account Actions -->
          <section class="st-sec">
            <h2 class="st-sec-h">Account Actions</h2>
            <div class="st-card">
              <p class="st-hint">Recovery codes are one-time use. Used codes can't be reused.</p>
              <button type="button" class="st-action" disabled style="opacity:.65;cursor:not-allowed">
                Regenerate Recovery Codes
                <span class="st-badge">3 codes left</span>
              </button>
              <button type="button" class="st-action" id="st-open-email">Change Email</button>
              <p class="st-hint" style="margin-top:4px">By changing your password, you will be logged out of every device.</p>
              <button type="button" class="st-action" id="st-open-pass">Change Password</button>
              <a href="?logout=1" class="st-action danger">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="m16 17 5-5-5-5"/><path d="M21 12H9"/></svg>
                Logout
              </a>
              <button type="button" class="st-action danger-soft" disabled style="opacity:.7;cursor:not-allowed">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 6h18M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2m3 0v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6h14z"/></svg>
                Delete Account
              </button>
            </div>
          </section>
        </div>

        <!-- Change Email modal -->
        <div id="st-email-modal" class="fixed inset-0 z-50 hidden items-center justify-center p-4" style="background:rgba(0,0,0,.7);backdrop-filter:blur(5px)">
          <div class="w-full max-w-[400px] rounded-2xl border border-[#2a2a32] bg-[#141416] shadow-2xl p-6 relative">
            <button type="button" class="absolute right-3 top-3 w-8 h-8 rounded-lg text-zinc-500 hover:text-white hover:bg-white/5 text-lg leading-none" data-st-close>&times;</button>
            <h3 class="text-[16px] font-semibold text-white mb-1">Change Email</h3>
            <p class="text-[12.5px] text-zinc-500 mb-5">Enter your new email. You may need your current password to confirm.</p>
            <form method="post" class="space-y-3">
              <?= vaynix_csrf_field() ?>
              <input type="hidden" name="action" value="change_email" />
              <div>
                <label class="st-label">Current email</label>
                <div class="st-field opacity-70">
                  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="16" height="16"><rect width="20" height="16" x="2" y="4" rx="2"/><path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7"/></svg>
                  <span class="text-[13px] truncate"><?= htmlspecialchars((string)$email) ?></span>
                </div>
              </div>
              <div>
                <label class="st-label">New email</label>
                <div class="st-field">
                  <input type="email" name="new_email" required placeholder="you@example.com" autocomplete="email" class="w-full" />
                </div>
              </div>
              <div>
                <label class="st-label">Password <span class="text-zinc-600 font-normal">(recommended)</span></label>
                <div class="st-field">
                  <input type="password" name="password" placeholder="Your account password" autocomplete="current-password" class="w-full" />
                </div>
              </div>
              <div class="flex gap-2 pt-2">
                <button type="submit" class="btn-purple flex-1">Save Email</button>
                <button type="button" class="st-action flex-1 mb-0" data-st-close style="margin:0">Cancel</button>
              </div>
            </form>
          </div>
        </div>

        <!-- Change Password modal -->
        <div id="st-pass-modal" class="fixed inset-0 z-50 hidden items-center justify-center p-4" style="background:rgba(0,0,0,.7);backdrop-filter:blur(5px)">
          <div class="w-full max-w-[400px] rounded-2xl border border-[#2a2a32] bg-[#141416] shadow-2xl p-6 relative">
            <button type="button" class="absolute right-3 top-3 w-8 h-8 rounded-lg text-zinc-500 hover:text-white hover:bg-white/5 text-lg leading-none" data-st-close>&times;</button>
            <h3 class="text-[16px] font-semibold text-white mb-1">Change Password</h3>
            <p class="text-[12.5px] text-zinc-500 mb-5">After changing your password you may be logged out of other devices.</p>
            <form method="post" class="space-y-3">
              <?= vaynix_csrf_field() ?>
              <input type="hidden" name="action" value="change_password" />
              <div>
                <label class="st-label">Current password</label>
                <div class="st-field">
                  <input type="password" name="current_password" required placeholder="Current password" autocomplete="current-password" class="w-full" />
                </div>
              </div>
              <div>
                <label class="st-label">New password</label>
                <div class="st-field">
                  <input type="password" name="new_password" required minlength="8" placeholder="At least 8 characters" autocomplete="new-password" class="w-full" />
                </div>
              </div>
              <div>
                <label class="st-label">Confirm new password</label>
                <div class="st-field">
                  <input type="password" name="confirm_password" required minlength="8" placeholder="Repeat new password" autocomplete="new-password" class="w-full" />
                </div>
              </div>
              <div class="flex gap-2 pt-2">
                <button type="submit" class="btn-purple flex-1">Save Password</button>
                <button type="button" class="st-action flex-1 mb-0" data-st-close style="margin:0">Cancel</button>
              </div>
            </form>
          </div>
        </div>

        <script>
          (function () {
            const btn = document.getElementById('st-email-toggle');
            const mask = document.getElementById('st-email-mask');
            if (btn && mask) {
              const real = <?= json_encode((string)$email) ?>;
              const dots = <?= json_encode($stEmailDots) ?>;
              let shown = false;
              btn.addEventListener('click', () => {
                shown = !shown;
                mask.textContent = shown ? real : dots;
                mask.style.letterSpacing = shown ? 'normal' : '';
              });
            }

            function openModal(id) {
              const m = document.getElementById(id);
              if (!m) return;
              m.classList.remove('hidden');
              m.classList.add('flex');
              const input = m.querySelector('input:not([type=hidden])');
              if (input) setTimeout(() => input.focus(), 50);
            }
            function closeModal(m) {
              m.classList.add('hidden');
              m.classList.remove('flex');
            }
            document.getElementById('st-open-email')?.addEventListener('click', () => openModal('st-email-modal'));
            document.getElementById('st-open-pass')?.addEventListener('click', () => openModal('st-pass-modal'));
            document.querySelectorAll('[data-st-close]').forEach(el => {
              el.addEventListener('click', () => {
                const modal = el.closest('[id$="-modal"]');
                if (modal) closeModal(modal);
              });
            });
            ['st-email-modal', 'st-pass-modal'].forEach(id => {
              const m = document.getElementById(id);
              m?.addEventListener('click', e => { if (e.target === m) closeModal(m); });
            });
            document.addEventListener('keydown', e => {
              if (e.key !== 'Escape') return;
              ['st-email-modal', 'st-pass-modal'].forEach(id => {
                const m = document.getElementById(id);
                if (m && !m.classList.contains('hidden')) closeModal(m);
              });
            });
          })();
        </script>

      <?php /* ===================== LINKS ===================== */ ?>
      <?php elseif ($tab === 'links'): ?>
        <?php
          $lkPaths = [
            'snapchat' => '<path fill="#FFFC00" d="M12.206.793c.99 0 4.347.276 5.93 3.821.529 1.193.403 3.219.299 4.847l-.003.06c-.012.18-.022.345-.03.51.075.045.203.09.401.09.3-.016.659-.12 1.033-.301.165-.088.344-.104.464-.104.182 0 .359.029.509.09.45.149.734.479.734.838.015.449-.39.839-1.213 1.168-.089.029-.209.075-.344.119-.45.135-1.139.36-1.333.81-.09.224-.061.524.12.868l.015.015c.06.136 1.526 3.475 4.791 4.014.255.044.435.27.42.509 0 .075-.015.149-.045.225-.24.569-1.273.988-3.146 1.271-.059.091-.12.375-.164.57-.029.179-.074.36-.134.553-.076.271-.27.405-.555.405h-.03c-.135 0-.313-.031-.538-.074-.36-.075-.765-.135-1.273-.135-.3 0-.599.015-.913.074-.6.104-1.123.464-1.723.884-.853.599-1.826 1.288-3.294 1.288-.06 0-.119-.015-.18-.015h-.149c-1.468 0-2.427-.675-3.279-1.288-.599-.42-1.107-.779-1.707-.884-.314-.045-.629-.074-.928-.074-.54 0-.958.089-1.272.149-.211.043-.391.074-.54.074-.374 0-.523-.224-.583-.42-.061-.192-.09-.389-.135-.567-.046-.181-.105-.494-.166-.57-1.918-.222-2.95-.642-3.189-1.226-.031-.063-.052-.15-.055-.225-.015-.243.165-.465.42-.509 3.264-.54 4.73-3.879 4.791-4.02l.016-.029c.18-.345.224-.645.119-.869-.195-.434-.884-.658-1.332-.809-.121-.029-.24-.074-.346-.119-1.107-.435-1.257-.93-1.197-1.273.09-.479.674-.793 1.168-.793.146 0 .27.029.383.074.42.194.789.3 1.104.3.234 0 .384-.06.465-.105l-.046-.569c-.098-1.626-.225-3.651.307-4.837C7.392 1.077 10.739.807 11.727.807l.419-.015h.06z"/>',
            'youtube' => '<path fill="#FF0000" d="M23.498 6.186a3.016 3.016 0 0 0-2.122-2.136C19.505 3.545 12 3.545 12 3.545s-7.505 0-9.377.505A3.017 3.017 0 0 0 .502 6.186C0 8.07 0 12 0 12s0 3.93.502 5.814a3.016 3.016 0 0 0 2.122 2.136c1.871.505 9.376.505 9.376.505s7.505 0 9.377-.505a3.015 3.015 0 0 0 2.122-2.136C24 15.93 24 12 24 12s0-3.93-.502-5.814zM9.545 15.568V8.432L15.818 12l-6.273 3.568z"/>',
            'discord' => '<path fill="#5865F2" d="M20.317 4.3698a19.7913 19.7913 0 00-4.8851-1.5152.0741.0741 0 00-.0785.0371c-.211.3753-.4447.8648-.6083 1.2495-1.8447-.2762-3.68-.2762-5.4868 0-.1636-.3933-.4058-.8742-.6177-1.2495a.077.077 0 00-.0785-.037 19.7363 19.7363 0 00-4.8852 1.515.0699.0699 0 00-.0321.0277C.5334 9.0458-.319 13.5799.0992 18.0578a.0824.0824 0 00.0312.0561c2.0528 1.5076 4.0413 2.4228 5.9929 3.0294a.0777.0777 0 00.0842-.0276c.4616-.6304.8731-1.2952 1.226-1.9942a.076.076 0 00-.0416-.1057c-.6528-.2476-1.2743-.5495-1.8722-.8923a.077.077 0 01-.0076-.1277c.1258-.0943.2517-.1923.3718-.2914a.0743.0743 0 01.0776-.0105c3.9278 1.7933 8.18 1.7933 12.0614 0a.0739.0739 0 01.0785.0095c.1202.099.246.1981.3728.2924a.077.077 0 01-.0066.1276 12.2986 12.2986 0 01-1.873.8914.0766.0766 0 00-.0407.1067c.3604.698.7719 1.3628 1.225 1.9932a.076.076 0 00.0842.0286c1.961-.6067 3.9495-1.5219 6.0023-3.0294a.077.077 0 00.0313-.0552c.5004-5.177-.8382-9.6739-3.5485-13.6604a.061.061 0 00-.0312-.0286zM8.02 15.3312c-1.1825 0-2.1569-1.0857-2.1569-2.419 0-1.3332.9555-2.4189 2.157-2.4189 1.2108 0 2.1757 1.0952 2.1568 2.419 0 1.3332-.9555 2.4189-2.1569 2.4189zm7.9748 0c-1.1825 0-2.1569-1.0857-2.1569-2.419 0-1.3332.9554-2.4189 2.1569-2.4189 1.2108 0 2.1757 1.0952 2.1568 2.419 0 1.3332-.946 2.4189-2.1568 2.4189Z"/>',
            'spotify' => '<path fill="#1DB954" d="M12 0C5.4 0 0 5.4 0 12s5.4 12 12 12 12-5.4 12-12S18.66 0 12 0zm5.521 17.34c-.24.359-.66.48-1.021.24-2.82-1.74-6.36-2.101-10.561-1.141-.418.122-.779-.179-.899-.539-.12-.421.18-.78.54-.9 4.56-1.021 8.52-.6 11.64 1.32.42.18.479.659.301 1.02zm1.44-3.3c-.301.42-.841.6-1.262.3-3.239-1.98-8.159-2.58-11.939-1.38-.479.12-1.02-.12-1.14-.6-.12-.48.12-1.021.6-1.141C9.6 9.9 15 10.561 18.72 12.84c.361.181.54.78.241 1.2zm.12-3.36C15.24 8.4 8.82 8.16 5.16 9.301c-.6.179-1.2-.181-1.38-.721-.18-.601.18-1.2.72-1.381 4.26-1.26 11.28-1.02 15.721 1.621.539.3.719 1.02.419 1.56-.299.421-1.02.599-1.559.3z"/>',
            'instagram' => '<path fill="#E4405F" d="M7.0301.084c-1.2768.0602-2.1487.264-2.911.5634-.7888.3075-1.4575.72-2.1228 1.3877-.6652.6677-1.075 1.3368-1.3802 2.127-.2954.7638-.4956 1.6365-.552 2.914-.0564 1.2775-.0689 1.6882-.0626 4.947.0062 3.2586.0206 3.6671.0825 4.9473.061 1.2765.264 2.1482.5635 2.9107.308.7889.72 1.4573 1.388 2.1228.6679.6655 1.3365 1.0743 2.1285 1.38.7632.295 1.6361.4961 2.9134.552 1.2773.056 1.6884.069 4.9462.0627 3.2578-.0062 3.668-.0207 4.9478-.0814 1.28-.0607 2.147-.2652 2.9098-.5633.7889-.3086 1.4578-.72 2.1228-1.3881.665-.6682 1.0745-1.3378 1.3795-2.1284.2957-.7632.4966-1.636.552-2.9124.056-1.2809.0692-1.6898.063-4.948-.0063-3.2583-.021-3.6668-.0817-4.9465-.0607-1.2797-.264-2.1487-.5633-2.9117-.3084-.7889-.72-1.4568-1.3876-2.1228C21.2982 1.33 20.628.9208 19.8378.6165 19.074.321 18.2017.1197 16.9244.0645 15.6471.0093 15.236-.005 11.977.0014 8.718.0076 8.31.0215 7.0301.0839m.1402 21.6932c-1.17-.0509-1.8053-.2453-2.2287-.408-.5606-.216-.96-.4771-1.3819-.895-.422-.4178-.6811-.8186-.9-1.378-.1644-.4234-.3624-1.058-.4171-2.228-.0595-1.2645-.072-1.6442-.079-4.848-.007-3.2037.0053-3.583.0607-4.848.05-1.169.2456-1.805.408-2.2282.216-.5613.4762-.96.895-1.3816.4188-.4217.8184-.6814 1.3783-.9003.423-.1651 1.0575-.3614 2.227-.4171 1.2655-.06 1.6447-.072 4.848-.079 3.2033-.007 3.5835.005 4.8495.0608 1.169.0508 1.8053.2445 2.228.408.5608.216.96.4754 1.3816.895.4217.4194.6816.8176.9005 1.3787.1653.4217.3617 1.056.4169 2.2263.0602 1.2655.0739 1.645.0796 4.848.0058 3.203-.0055 3.5834-.061 4.848-.051 1.17-.245 1.8055-.408 2.2294-.216.5604-.4763.96-.8954 1.3814-.419.4215-.8181.6811-1.3783.9-.4224.1649-1.0577.3617-2.2262.4174-1.2656.0595-1.6448.072-4.8493.079-3.2045.007-3.5825-.006-4.848-.0608M16.953 5.5864A1.44 1.44 0 1 0 18.39 4.144a1.44 1.44 0 0 0-1.437 1.4424M5.8385 12.012c.0067 3.4032 2.7706 6.1557 6.173 6.1493 3.4026-.0065 6.157-2.7701 6.1506-6.1733-.0065-3.4032-2.771-6.1565-6.174-6.1498-3.403.0067-6.156 2.771-6.1496 6.1738M8 12.0077a4 4 0 1 1 4.008 3.9921A3.9996 3.9996 0 0 1 8 12.0077"/>',
            'x' => '<path fill="#FFFFFF" d="M18.901 1.153h3.68l-8.04 9.19L24 22.846h-7.406l-5.8-7.584-6.638 7.584H.474l8.6-9.83L0 1.154h7.594l5.243 6.932ZM17.61 20.644h2.039L6.486 3.24H4.298Z"/>',
            'tiktok' => '<path fill="#FFFFFF" d="M12.525.02c1.31-.02 2.61-.01 3.91-.02.08 1.53.63 3.09 1.75 4.17 1.12 1.11 2.7 1.62 4.24 1.79v4.03c-1.44-.05-2.89-.35-4.2-.97-.57-.26-1.1-.59-1.62-.93-.01 2.92.01 5.84-.02 8.75-.08 1.4-.54 2.79-1.35 3.94-1.31 1.92-3.58 3.17-5.91 3.21-1.43.08-2.86-.31-4.08-1.03-2.02-1.19-3.44-3.37-3.65-5.71-.02-.5-.03-1-.01-1.49.18-1.9 1.12-3.72 2.58-4.96 1.66-1.44 3.98-2.13 6.15-1.72.02 1.48-.04 2.96-.04 4.44-.99-.32-2.15-.23-3.02.37-.63.41-1.11 1.04-1.36 1.75-.21.51-.15 1.07-.14 1.61.24 1.64 1.82 3.02 3.5 2.87 1.12-.01 2.19-.66 2.77-1.61.19-.33.4-.67.41-1.06.1-1.79.06-3.57.07-5.36.01-4.03-.01-8.05.02-12.07z"/>',
            'telegram' => '<path fill="#26A5E4" d="M11.944 0A12 12 0 0 0 0 12a12 12 0 0 0 12 12 12 12 0 0 0 12-12A12 12 0 0 0 12 0a12 12 0 0 0-.056 0zm4.962 7.224c.1-.002.321.023.465.14a.506.506 0 0 1 .171.325c.016.093.036.306.02.472-.18 1.898-.962 6.502-1.36 8.627-.168.9-.499 1.201-.82 1.23-.696.065-1.225-.46-1.9-.902-1.056-.693-1.653-1.124-2.678-1.8-1.185-.78-.417-1.21.258-1.91.177-.184 3.247-2.977 3.307-3.23.007-.032.014-.15-.056-.212s-.174-.041-.249-.024c-.106.024-1.793 1.14-5.061 3.345-.48.33-.913.49-1.302.48-.428-.008-1.252-.241-1.865-.44-.752-.245-1.349-.374-1.297-.789.027-.216.325-.437.893-.663 3.498-1.524 5.83-2.529 6.998-3.014 3.332-1.386 4.025-1.627 4.476-1.635z"/>',
            'soundcloud' => '<path fill="#FF3300" d="M23.999 14.165c-.052 1.796-1.612 3.169-3.4 3.169h-8.18a.68.68 0 0 1-.675-.683V7.862a.747.747 0 0 1 .452-.724s.75-.513 2.333-.513a5.364 5.364 0 0 1 2.763.755 5.433 5.433 0 0 1 2.57 3.54c.282-.08.574-.121.868-.12.884 0 1.73.358 2.347.992s.948 1.49.922 2.373ZM10.721 8.421c.247 2.98.427 5.697 0 8.672a.264.264 0 0 1-.53 0c-.395-2.946-.22-5.718 0-8.672a.264.264 0 0 1 .53 0ZM9.072 9.448c.285 2.659.37 4.986-.006 7.655a.277.277 0 0 1-.55 0c-.331-2.63-.256-5.02 0-7.655a.277.277 0 0 1 .556 0Zm-1.663-.257c.27 2.726.39 5.171 0 7.904a.266.266 0 0 1-.532 0c-.38-2.69-.257-5.21 0-7.904a.266.266 0 0 1 .532 0Zm-1.647.77a26.108 26.108 0 0 1-.008 7.147.272.272 0 0 1-.542 0 27.955 27.955 0 0 1 0-7.147.275.275 0 0 1 .55 0Zm-1.67 1.769c.421 1.865.228 3.5-.029 5.388a.257.257 0 0 1-.514 0c-.21-1.858-.398-3.549 0-5.389a.272.272 0 0 1 .543 0Zm-1.655-.273c.388 1.897.26 3.508-.01 5.412-.026.28-.514.283-.54 0-.244-1.878-.347-3.54-.01-5.412a.283.283 0 0 1 .56 0Zm-1.668.911c.4 1.268.257 2.292-.026 3.572a.257.257 0 0 1-.514 0c-.241-1.262-.354-2.312-.023-3.572a.283.283 0 0 1 .563 0Z"/>',
            'paypal' => '<path fill="#003087" d="M7.016 19.198h-4.2a.562.562 0 0 1-.555-.65L5.093.584A.692.692 0 0 1 5.776 0h7.222c3.417 0 5.904 2.488 5.846 5.5-.006.25-.027.5-.066.747A6.794 6.794 0 0 1 12.071 12H8.743a.69.69 0 0 0-.682.583l-.325 2.056-.013.083-.692 4.39-.015.087zM19.79 6.142c-.01.087-.01.175-.023.261a7.76 7.76 0 0 1-7.695 6.598H9.007l-.283 1.795-.013.083-.692 4.39-.134.843-.014.088H6.86l-.497 3.15a.562.562 0 0 0 .555.65h3.612c.34 0 .63-.249.683-.585l.952-6.031a.692.692 0 0 1 .683-.584h2.126a6.793 6.793 0 0 0 6.707-5.752c.306-1.95-.466-3.744-1.89-4.906z"/>',
            'github' => '<path fill="#FFFFFF" d="M12 .297c-6.63 0-12 5.373-12 12 0 5.303 3.438 9.8 8.205 11.385.6.113.82-.258.82-.577 0-.285-.01-1.04-.015-2.04-3.338.724-4.042-1.61-4.042-1.61C4.422 18.07 3.633 17.7 3.633 17.7c-1.087-.744.084-.729.084-.729 1.205.084 1.838 1.236 1.838 1.236 1.07 1.835 2.809 1.305 3.495.998.108-.776.417-1.305.76-1.605-2.665-.3-5.466-1.332-5.466-5.93 0-1.31.465-2.38 1.235-3.22-.135-.303-.54-1.523.105-3.176 0 0 1.005-.322 3.3 1.23.96-.267 1.98-.399 3-.405 1.02.006 2.04.138 3 .405 2.28-1.552 3.285-1.23 3.285-1.23.645 1.653.24 2.873.12 3.176.765.84 1.23 1.91 1.23 3.22 0 4.61-2.805 5.625-5.475 5.92.42.36.81 1.096.81 2.22 0 1.606-.015 2.896-.015 3.286 0 .315.21.69.825.57C20.565 22.092 24 17.592 24 12.297c0-6.627-5.373-12-12-12"/>',
            'roblox' => '<path fill="#E2231A" d="M18.926 23.998 0 18.892 5.075.002 24 5.108ZM15.348 10.09l-5.282-1.453-1.414 5.273 5.282 1.453z"/>',
            'cashapp' => '<path fill="#00C244" d="M23.59 3.475a5.1 5.1 0 00-3.05-3.05c-1.31-.42-2.5-.42-4.92-.42H8.36c-2.4 0-3.61 0-4.9.4a5.1 5.1 0 00-3.05 3.06C0 4.765 0 5.965 0 8.365v7.27c0 2.41 0 3.6.4 4.9a5.1 5.1 0 003.05 3.05c1.3.41 2.5.41 4.9.41h7.28c2.41 0 3.61 0 4.9-.4a5.1 5.1 0 003.06-3.06c.41-1.3.41-2.5.41-4.9v-7.25c0-2.41 0-3.61-.41-4.91zm-6.17 4.63l-.93.93a.5.5 0 01-.67.01 5 5 0 00-3.22-1.18c-.97 0-1.94.32-1.94 1.21 0 .9 1.04 1.2 2.24 1.65 2.1.7 3.84 1.58 3.84 3.64 0 2.24-1.74 3.78-4.58 3.95l-.26 1.2a.49.49 0 01-.48.39H9.63l-.09-.01a.5.5 0 01-.38-.59l.28-1.27a6.54 6.54 0 01-2.88-1.57v-.01a.48.48 0 010-.68l1-.97a.49.49 0 01.67 0c.91.86 2.13 1.34 3.39 1.32 1.3 0 2.17-.55 2.17-1.42 0-.87-.88-1.1-2.54-1.72-1.76-.63-3.43-1.52-3.43-3.6 0-2.42 2.01-3.6 4.39-3.71l.25-1.23a.48.48 0 01.48-.38h1.78l.1.01c.26.06.43.31.37.57l-.27 1.37c.9.3 1.75.77 2.48 1.39l.02.02c.19.2.19.5 0 .68z"/>',
            'venmo' => '<path fill="#008CFF" d="M21.772 13.119c-.267 0-.381-.251-.38-.655 0-.533.121-1.575.712-1.575.267 0 .357.243.357.598 0 .533-.13 1.632-.689 1.632Zm.502-3.377c-1.677 0-2.405 1.285-2.405 2.658 0 1.042.421 1.874 1.693 1.874 1.717 0 2.438-1.406 2.438-2.763 0-1.025-.462-1.769-1.726-1.769Zm-3.833 0c-.558 0-.964.17-1.393.477-.154-.275-.462-.477-.932-.477-.542 0-.947.219-1.247.437l-.04-.364H13.54l-.688 4.354h1.506l.479-3.053c.129-.065.323-.154.518-.154.145 0 .267.049.267.267 0 .056-.016.145-.024.218l-.429 2.722h1.498l.478-3.053c.138-.073.324-.154.51-.154.146 0 .268.049.268.267 0 .056-.017.145-.025.218l-.429 2.722h1.499l.461-2.908c.025-.153.049-.388.049-.549 0-.582-.267-.97-1.037-.97Zm-6.871 0c-.575 0-.98.219-1.287.421l-.017-.348H8.962l-.689 4.354H9.78l.478-3.053c.13-.065.324-.154.518-.154.147 0 .268.049.268.242 0 .081-.024.227-.032.299l-.422 2.666h1.499l.462-2.908c.024-.153.049-.388.049-.549 0-.582-.268-.97-1.03-.97Zm-5.631 1.834c.041-.485.413-.824.697-.824.162 0 .299.097.299.291 0 .404-.713.533-.996.533Zm.843-1.834c-1.604 0-2.382 1.39-2.382 2.698 0 1.01.478 1.817 1.814 1.817.527 0 1.07-.113 1.418-.282l.186-1.26c-.494.25-.874.347-1.271.347-.365 0-.64-.194-.64-.687.826-.008 2.252-.347 2.252-1.453 0-.687-.494-1.18-1.377-1.18Zm-4.239.267c.089.186.146.412.146.743 0 .606-.429 1.494-.777 2.06l-.373-2.989L0 9.969l.705 4.2h1.757c.77-1.01 1.718-2.448 1.718-3.554 0-.347-.073-.622-.235-.889l-1.402.283Z"/>',
            'playstation' => '<path fill="#0070D1" d="M8.984 2.596v17.547l3.915 1.261V6.688c0-.69.304-1.151.794-.991.636.18.76.814.76 1.505v5.875c2.441 1.193 4.362-.002 4.362-3.152 0-3.237-1.126-4.675-4.438-5.827-1.307-.448-3.728-1.186-5.39-1.502zm4.656 16.241l6.296-2.275c.715-.258.826-.625.246-.818-.586-.192-1.637-.139-2.357.123l-4.205 1.5V14.98l.24-.085s1.201-.42 2.913-.615c1.696-.18 3.785.03 5.437.661 1.848.601 2.04 1.472 1.576 2.072-.465.6-1.622 1.036-1.622 1.036l-8.544 3.107V18.86zM1.807 18.6c-1.9-.545-2.214-1.668-1.352-2.32.801-.586 2.16-1.052 2.16-1.052l5.615-2.013v2.313L4.205 17c-.705.271-.825.632-.239.826.586.195 1.637.15 2.343-.12L8.247 17v2.074c-.12.03-.256.044-.39.073-1.939.331-3.996.196-6.038-.479z"/>',
            'xbox' => '<path fill="#107C10" d="M4.102 21.033C6.211 22.881 8.977 24 12 24c3.026 0 5.789-1.119 7.902-2.967 1.877-1.912-4.316-8.709-7.902-11.417-3.582 2.708-9.779 9.505-7.898 11.417zm11.16-14.406c2.5 2.961 7.484 10.313 6.076 12.912C23.002 17.48 24 14.861 24 12.004c0-3.34-1.365-6.362-3.57-8.536 0 0-.027-.022-.082-.042-.063-.022-.152-.045-.281-.045-.592 0-1.985.434-4.805 3.246zM3.654 3.426c-.057.02-.082.041-.086.042C1.365 5.642 0 8.664 0 12.004c0 2.854.998 5.473 2.661 7.533-1.401-2.605 3.579-9.951 6.08-12.91-2.82-2.813-4.216-3.245-4.806-3.245-.131 0-.223.021-.281.046v-.002zM12 3.551S9.055 1.828 6.755 1.746c-.903-.033-1.454.295-1.521.339C7.379.646 9.659 0 11.984 0H12c2.334 0 4.605.646 6.766 2.085-.068-.046-.615-.372-1.52-.339C14.946 1.828 12 3.545 12 3.545v.006z"/>',
            'music' => '<path fill="#FA243C" d="M23.994 6.124a9.23 9.23 0 00-.24-2.19c-.317-1.31-1.062-2.31-2.18-3.043a5.022 5.022 0 00-1.877-.726 10.496 10.496 0 00-1.564-.15c-.04-.003-.083-.01-.124-.013H5.986c-.152.01-.303.017-.455.026-.747.043-1.49.123-2.193.4-1.336.53-2.3 1.452-2.865 2.78-.192.448-.292.925-.363 1.408-.056.392-.088.785-.1 1.18 0 .032-.007.062-.01.093v12.223c.01.14.017.283.027.424.05.815.154 1.624.497 2.373.65 1.42 1.738 2.353 3.234 2.801.42.127.856.187 1.293.228.555.053 1.11.06 1.667.06h11.03a12.5 12.5 0 001.57-.1c.822-.106 1.596-.35 2.295-.81a5.046 5.046 0 001.88-2.207c.186-.42.293-.87.37-1.324.113-.675.138-1.358.137-2.04-.002-3.8 0-7.595-.003-11.393zm-6.423 3.99v5.712c0 .417-.058.827-.244 1.206-.29.59-.76.962-1.388 1.14-.35.1-.706.157-1.07.173-.95.045-1.773-.6-1.943-1.536a1.88 1.88 0 011.038-2.022c.323-.16.67-.25 1.018-.324.378-.082.758-.153 1.134-.24.274-.063.457-.23.51-.516a.904.904 0 00.02-.193c0-1.815 0-3.63-.002-5.443a.725.725 0 00-.026-.185c-.04-.15-.15-.243-.304-.234-.16.01-.318.035-.475.066-.76.15-1.52.303-2.28.456l-2.325.47-1.374.278c-.016.003-.032.01-.048.013-.277.077-.377.203-.39.49-.002.042 0 .086 0 .13-.002 2.602 0 5.204-.003 7.805 0 .42-.047.836-.215 1.227-.278.64-.77 1.04-1.434 1.233-.35.1-.71.16-1.075.172-.96.036-1.755-.6-1.92-1.544-.14-.812.23-1.685 1.154-2.075.357-.15.73-.232 1.108-.31.287-.06.575-.116.86-.177.383-.083.583-.323.6-.714v-.15c0-2.96 0-5.922.002-8.882 0-.123.013-.25.042-.37.07-.285.273-.448.546-.518.255-.066.515-.112.774-.165.733-.15 1.466-.296 2.2-.444l2.27-.46c.67-.134 1.34-.27 2.01-.403.22-.043.442-.088.663-.106.31-.025.523.17.554.482.008.073.012.148.012.223.002 1.91.002 3.822 0 5.732z"/>',
            'gitlab' => '<path fill="#FC6D26" d="m23.6004 9.5927-.0337-.0862L20.3.9814a.851.851 0 0 0-.3362-.405.8748.8748 0 0 0-.9997.0539.8748.8748 0 0 0-.29.4399l-2.2055 6.748H7.5375l-2.2057-6.748a.8573.8573 0 0 0-.29-.4412.8748.8748 0 0 0-.9997-.0537.8585.8585 0 0 0-.3362.4049L.4332 9.5015l-.0325.0862a6.0657 6.0657 0 0 0 2.0119 7.0105l.0113.0087.03.0213 4.976 3.7264 2.462 1.8633 1.4995 1.1321a1.0085 1.0085 0 0 0 1.2197 0l1.4995-1.1321 2.4619-1.8633 5.006-3.7489.0125-.01a6.0682 6.0682 0 0 0 2.0094-7.003z"/>',
            'twitch' => '<path fill="#9146FF" d="M11.571 4.714h1.715v5.143H11.57zm4.715 0H18v5.143h-1.714zM6 0L1.714 4.286v15.428h5.143V24l4.286-4.286h3.428L22.286 12V0zm14.571 11.143l-3.428 3.428h-3.429l-3 3v-3H6.857V1.714h13.714Z"/>',
            'reddit' => '<path fill="#FF4500" d="M12 0C5.373 0 0 5.373 0 12c0 3.314 1.343 6.314 3.515 8.485l-2.286 2.286C.775 23.225 1.097 24 1.738 24H12c6.627 0 12-5.373 12-12S18.627 0 12 0Zm4.388 3.199c1.104 0 1.999.895 1.999 1.999 0 1.105-.895 2-1.999 2-.946 0-1.739-.657-1.947-1.539v.002c-1.147.162-2.032 1.15-2.032 2.341v.007c1.776.067 3.4.567 4.686 1.363.473-.363 1.064-.58 1.707-.58 1.547 0 2.802 1.254 2.802 2.802 0 1.117-.655 2.081-1.601 2.531-.088 3.256-3.637 5.876-7.997 5.876-4.361 0-7.905-2.617-7.998-5.87-.954-.447-1.614-1.415-1.614-2.538 0-1.548 1.255-2.802 2.803-2.802.645 0 1.239.218 1.712.585 1.275-.79 2.881-1.291 4.64-1.365v-.01c0-1.663 1.263-3.034 2.88-3.207.188-.911.993-1.595 1.959-1.595Zm-8.085 8.376c-.784 0-1.459.78-1.506 1.797-.047 1.016.64 1.429 1.426 1.429.786 0 1.371-.369 1.418-1.385.047-1.017-.553-1.841-1.338-1.841Zm7.406 0c-.786 0-1.385.824-1.338 1.841.047 1.017.634 1.385 1.418 1.385.785 0 1.473-.413 1.426-1.429-.046-1.017-.721-1.797-1.506-1.797Zm-3.703 4.013c-.974 0-1.907.048-2.77.135-.147.015-.241.168-.183.305.483 1.154 1.622 1.964 2.953 1.964 1.33 0 2.47-.81 2.953-1.964.057-.137-.037-.29-.184-.305-.863-.087-1.795-.135-2.769-.135Z"/>',
            'vk' => '<path fill="#0077FF" d="m9.489.004.729-.003h3.564l.73.003.914.01.433.007.418.011.403.014.388.016.374.021.36.025.345.03.333.033c1.74.196 2.933.616 3.833 1.516.9.9 1.32 2.092 1.516 3.833l.034.333.029.346.025.36.02.373.025.588.012.41.013.644.009.915.004.98-.001 3.313-.003.73-.01.914-.007.433-.011.418-.014.403-.016.388-.021.374-.025.36-.03.345-.033.333c-.196 1.74-.616 2.933-1.516 3.833-.9.9-2.092 1.32-3.833 1.516l-.333.034-.346.029-.36.025-.373.02-.588.025-.41.012-.644.013-.915.009-.98.004-3.313-.001-.73-.003-.914-.01-.433-.007-.418-.011-.403-.014-.388-.016-.374-.021-.36-.025-.345-.03-.333-.033c-1.74-.196-2.933-.616-3.833-1.516-.9-.9-1.32-2.092-1.516-3.833l-.034-.333-.029-.346-.025-.36-.02-.373-.025-.588-.012-.41-.013-.644-.009-.915-.004-.98.001-3.313.003-.73.01-.914.007-.433.011-.418.014-.403.016-.388.021-.374.025-.36.03-.345.033-.333c.196-1.74.616-2.933 1.516-3.833.9-.9 2.092-1.32 3.833-1.516l.333-.034.346-.029.36-.025.373-.02.588-.025.41-.012.644-.013.915-.009ZM6.79 7.3H4.05c.13 6.24 3.25 9.99 8.72 9.99h.31v-3.57c2.01.2 3.53 1.67 4.14 3.57h2.84c-.78-2.84-2.83-4.41-4.11-5.01 1.28-.74 3.08-2.54 3.51-4.98h-2.58c-.56 1.98-2.22 3.78-3.8 3.95V7.3H10.5v6.92c-1.6-.4-3.62-2.34-3.71-6.92Z"/>',
            'bluesky' => '<path fill="#1285FE" d="M12 10.8c-1.087-2.114-4.046-6.053-6.798-7.995C2.566.944 1.561 1.266.902 1.565.139 1.908 0 3.08 0 3.768c0 .69.378 5.65.624 6.479.815 2.736 3.713 3.66 6.383 3.364.136-.02.275-.039.415-.056-.138.022-.276.04-.415.056-3.912.58-7.387 2.005-2.83 7.078 5.013 5.19 6.87-1.113 7.823-4.308.953 3.195 2.05 9.271 7.733 4.308 4.267-4.308 1.172-6.498-2.74-7.078a8.741 8.741 0 0 1-.415-.056c.14.017.279.036.415.056 2.67.297 5.568-.628 6.383-3.364.246-.828.624-5.79.624-6.478 0-.69-.139-1.861-.902-2.206-.659-.298-1.664-.62-4.3 1.24C16.046 4.748 13.087 8.687 12 10.8Z"/>',
            'lastfm' => '<path fill="#D51007" d="M10.584 17.21l-.88-2.392s-1.43 1.594-3.573 1.594c-1.897 0-3.244-1.649-3.244-4.288 0-3.382 1.704-4.591 3.381-4.591 2.42 0 3.189 1.567 3.849 3.574l.88 2.749c.88 2.666 2.529 4.81 7.285 4.81 3.409 0 5.718-1.044 5.718-3.793 0-2.227-1.265-3.381-3.63-3.931l-1.758-.385c-1.21-.275-1.567-.77-1.567-1.595 0-.934.742-1.484 1.952-1.484 1.32 0 2.034.495 2.144 1.677l2.749-.33c-.22-2.474-1.924-3.492-4.729-3.492-2.474 0-4.893.935-4.893 3.932 0 1.87.907 3.051 3.189 3.601l1.87.44c1.402.33 1.869.907 1.869 1.704 0 1.017-.99 1.43-2.86 1.43-2.776 0-3.93-1.457-4.59-3.464l-.907-2.75c-1.155-3.573-2.997-4.893-6.653-4.893C2.144 5.333 0 7.89 0 12.233c0 4.18 2.144 6.434 5.993 6.434 3.106 0 4.591-1.457 4.591-1.457z"/>',
            'linkedin' => '<path fill="#0A66C2" d="M20.447 20.452h-3.554v-5.569c0-1.328-.027-3.037-1.852-3.037-1.853 0-2.136 1.445-2.136 2.939v5.667H9.351V9h3.414v1.561h.046c.477-.9 1.637-1.85 3.37-1.85 3.601 0 4.267 2.37 4.267 5.455v6.286zM5.337 7.433c-1.144 0-2.063-.926-2.063-2.065 0-1.138.92-2.063 2.063-2.063 1.14 0 2.064.925 2.064 2.063 0 1.139-.925 2.065-2.064 2.065zm1.782 13.019H3.555V9h3.564v11.452zM22.225 0H1.771C.792 0 0 .774 0 1.729v20.542C0 23.227.792 24 1.771 24h20.451C23.2 24 24 23.227 24 22.271V1.729C24 .774 23.2 0 22.222 0h.003z"/>',
            'steam' => '<path fill="#FFFFFF" d="M11.979 0C5.678 0 .511 4.86.022 11.037l6.432 2.658c.545-.371 1.203-.59 1.912-.59.063 0 .125.004.188.006l2.861-4.142V8.91c0-2.495 2.028-4.524 4.524-4.524 2.494 0 4.524 2.031 4.524 4.527s-2.03 4.525-4.524 4.525h-.105l-4.076 2.911c0 .052.004.105.004.159 0 1.875-1.515 3.396-3.39 3.396-1.635 0-3.016-1.173-3.331-2.727L.436 15.27C1.862 20.307 6.486 24 11.979 24c6.627 0 11.999-5.373 11.999-12S18.605 0 11.979 0zM7.54 18.21l-1.473-.61c.262.543.714.999 1.314 1.25 1.297.539 2.793-.076 3.332-1.375.263-.63.264-1.319.005-1.949s-.75-1.121-1.377-1.383c-.624-.26-1.29-.249-1.878-.03l1.523.63c.956.4 1.409 1.5 1.009 2.455-.397.957-1.497 1.41-2.454 1.012H7.54zm11.415-9.303c0-1.662-1.353-3.015-3.015-3.015-1.665 0-3.015 1.353-3.015 3.015 0 1.665 1.35 3.015 3.015 3.015 1.663 0 3.015-1.35 3.015-3.015zm-5.273-.005c0-1.252 1.013-2.266 2.265-2.266 1.249 0 2.266 1.014 2.266 2.266 0 1.251-1.017 2.265-2.266 2.265-1.253 0-2.265-1.014-2.265-2.265z"/>',
            'kick' => '<path fill="#53FC18" d="M1.333 0h8v5.333H12V2.667h2.667V0h8v8H20v2.667h-2.667v2.666H20V16h2.667v8h-8v-2.667H12v-2.666H9.333V24h-8Z"/>',
            'pinterest' => '<path fill="#BD081C" d="M12.017 0C5.396 0 .029 5.367.029 11.987c0 5.079 3.158 9.417 7.618 11.162-.105-.949-.199-2.403.041-3.439.219-.937 1.406-5.957 1.406-5.957s-.359-.72-.359-1.781c0-1.663.967-2.911 2.168-2.911 1.024 0 1.518.769 1.518 1.688 0 1.029-.653 2.567-.992 3.992-.285 1.193.6 2.165 1.775 2.165 2.128 0 3.768-2.245 3.768-5.487 0-2.861-2.063-4.869-5.008-4.869-3.41 0-5.409 2.562-5.409 5.199 0 1.033.394 2.143.889 2.741.099.12.112.225.085.345-.09.375-.293 1.199-.334 1.363-.053.225-.172.271-.401.165-1.495-.69-2.433-2.878-2.433-4.646 0-3.776 2.748-7.252 7.92-7.252 4.158 0 7.392 2.967 7.392 6.923 0 4.135-2.607 7.462-6.233 7.462-1.214 0-2.354-.629-2.758-1.379l-.749 2.848c-.269 1.045-1.004 2.352-1.498 3.146 1.123.345 2.306.535 3.55.535 6.607 0 11.985-5.365 11.985-11.987C23.97 5.39 18.592.026 11.985.026L12.017 0z"/>',
            'statsfm' => '<path fill="#1DB954" d="M12 0C5.4 0 0 5.4 0 12s5.4 12 12 12 12-5.4 12-12S18.66 0 12 0zm5.521 17.34c-.24.359-.66.48-1.021.24-2.82-1.74-6.36-2.101-10.561-1.141-.418.122-.779-.179-.899-.539-.12-.421.18-.78.54-.9 4.56-1.021 8.52-.6 11.64 1.32.42.18.479.659.301 1.02zm1.44-3.3c-.301.42-.841.6-1.262.3-3.239-1.98-8.159-2.58-11.939-1.38-.479.12-1.02-.12-1.14-.6-.12-.48.12-1.021.6-1.141C9.6 9.9 15 10.561 18.72 12.84c.361.181.54.78.241 1.2zm.12-3.36C15.24 8.4 8.82 8.16 5.16 9.301c-.6.179-1.2-.181-1.38-.721-.18-.601.18-1.2.72-1.381 4.26-1.26 11.28-1.02 15.721 1.621.539.3.719 1.02.419 1.56-.299.421-1.02.599-1.559.3z"/>',
            'onlyfans' => '<path fill="#00AFF0" d="M24 4.003h-4.015c-3.45 0-5.3.197-6.748 1.957a7.996 7.996 0 1 0 2.103 9.211c3.182-.231 5.39-2.134 6.085-5.173 0 0-2.399.585-4.43 0 4.018-.777 6.333-3.037 7.005-5.995zM5.61 11.999A2.391 2.391 0 0 1 9.28 9.97a2.966 2.966 0 0 1 2.998-2.528h.008c-.92 1.778-1.407 3.352-1.998 5.263A2.392 2.392 0 0 1 5.61 12Zm2.386-7.996a7.996 7.996 0 1 0 7.996 7.996 7.996 7.996 0 0 0-7.996-7.996Zm0 10.394A2.399 2.399 0 1 1 10.395 12a2.396 2.396 0 0 1-2.399 2.398Z"/>',
            'buymeacoffee' => '<path fill="#FFDD00" d="M20.216 6.415l-.132-.666c-.119-.598-.388-1.163-1.001-1.379-.197-.069-.42-.098-.57-.241-.152-.143-.196-.366-.231-.572-.065-.378-.125-.756-.192-1.133-.057-.325-.102-.69-.25-.987-.195-.4-.597-.634-.996-.788a5.723 5.723 0 00-.626-.194c-1-.263-2.05-.36-3.077-.416a25.834 25.834 0 00-3.7.062c-.915.083-1.88.184-2.75.5-.318.116-.646.256-.888.501-.297.302-.393.77-.177 1.146.154.267.415.456.692.58.36.162.737.284 1.123.366 1.075.238 2.189.331 3.287.37 1.218.05 2.437.01 3.65-.118.299-.033.598-.073.896-.119.352-.054.578-.513.474-.834-.124-.383-.457-.531-.834-.473-.466.074-.96.108-1.382.146-1.177.08-2.358.082-3.536.006a22.228 22.228 0 01-1.157-.107c-.086-.01-.18-.025-.258-.036-.243-.036-.484-.08-.724-.13-.111-.027-.111-.185 0-.212h.005c.277-.06.557-.108.838-.147h.002c.131-.009.263-.032.394-.048a25.076 25.076 0 013.426-.12c.674.019 1.347.067 2.017.144l.228.031c.267.04.533.088.798.145.392.085.895.113 1.07.542.055.137.08.288.111.431l.319 1.484a.237.237 0 01-.199.284h-.003c-.037.006-.075.01-.112.015a36.704 36.704 0 01-4.743.295 37.059 37.059 0 01-4.699-.304c-.14-.017-.293-.042-.417-.06-.326-.048-.649-.108-.973-.161-.393-.065-.768-.032-1.123.161-.29.16-.527.404-.675.701-.154.316-.199.66-.267 1-.069.34-.176.707-.135 1.056.087.753.613 1.365 1.37 1.502a39.69 39.69 0 0011.343.376.483.483 0 01.535.53l-.071.697-1.018 9.907c-.041.41-.047.832-.125 1.237-.122.637-.553 1.028-1.182 1.171-.577.131-1.165.2-1.756.205-.656.004-1.31-.025-1.966-.022-.699.004-1.556-.06-2.095-.58-.475-.458-.54-1.174-.605-1.793l-.731-7.013-.322-3.094c-.037-.351-.286-.695-.678-.678-.336.015-.718.3-.678.679l.228 2.185.949 9.112c.147 1.344 1.174 2.068 2.446 2.272.742.12 1.503.144 2.257.156.966.016 1.942.053 2.892-.122 1.408-.258 2.465-1.198 2.616-2.657.34-3.332.683-6.663 1.024-9.995l.215-2.087a.484.484 0 01.39-.426c.402-.078.787-.212 1.074-.518.455-.488.546-1.124.385-1.766zm-1.478.772c-.145.137-.363.201-.578.233-2.416.359-4.866.54-7.308.46-1.748-.06-3.477-.254-5.207-.498-.17-.024-.353-.055-.47-.18-.22-.236-.111-.71-.054-.995.052-.26.152-.609.463-.646.484-.057 1.046.148 1.526.22.577.088 1.156.159 1.737.212 2.48.226 5.002.19 7.472-.14.45-.06.899-.13 1.345-.21.399-.072.84-.206 1.08.206.166.281.188.657.162.974a.544.544 0 01-.169.364zm-6.159 3.9c-.862.37-1.84.788-3.109.788a5.884 5.884 0 01-1.569-.217l.877 9.004c.065.78.717 1.38 1.5 1.38 0 0 1.243.065 1.658.065.447 0 1.786-.065 1.786-.065.783 0 1.434-.6 1.499-1.38l.94-9.95a3.996 3.996 0 00-1.322-.238c-.826 0-1.491.284-2.26.613z"/>',
            'kofi' => '<path fill="#FF5E5B" d="M11.351 2.715c-2.7 0-4.986.025-6.83.26C2.078 3.285 0 5.154 0 8.61c0 3.506.182 6.13 1.585 8.493 1.584 2.701 4.233 4.182 7.662 4.182h.83c4.209 0 6.494-2.234 7.637-4a9.5 9.5 0 0 0 1.091-2.338C21.792 14.688 24 12.22 24 9.208v-.415c0-3.247-2.13-5.507-5.792-5.87-1.558-.156-2.65-.208-6.857-.208m0 1.947c4.208 0 5.09.052 6.571.182 2.624.311 4.13 1.584 4.13 4v.39c0 2.156-1.792 3.844-3.87 3.844h-.935l-.156.649c-.208 1.013-.597 1.818-1.039 2.546-.909 1.428-2.545 3.064-5.922 3.064h-.805c-2.571 0-4.831-.883-6.078-3.195-1.09-2-1.298-4.155-1.298-7.506 0-2.181.857-3.402 3.012-3.714 1.533-.233 3.559-.26 6.39-.26m6.547 2.287c-.416 0-.65.234-.65.546v2.935c0 .311.234.545.65.545 1.324 0 2.051-.754 2.051-2s-.727-2.026-2.052-2.026m-10.39.182c-1.818 0-3.013 1.48-3.013 3.142 0 1.533.858 2.857 1.949 3.897.727.701 1.87 1.429 2.649 1.896a1.47 1.47 0 0 0 1.507 0c.78-.467 1.922-1.195 2.623-1.896 1.117-1.039 1.974-2.364 1.974-3.897 0-1.662-1.247-3.142-3.039-3.142-1.065 0-1.792.545-2.338 1.298-.493-.753-1.246-1.298-2.312-1.298"/>',
            'facebook' => '<path fill="#1877F2" d="M9.101 23.691v-7.98H6.627v-3.667h2.474v-1.58c0-4.085 1.848-5.978 5.858-5.978.401 0 .955.042 1.468.103a8.68 8.68 0 0 1 1.141.195v3.325a8.623 8.623 0 0 0-.653-.036 26.805 26.805 0 0 0-.733-.009c-.707 0-1.259.096-1.675.309a1.686 1.686 0 0 0-.679.622c-.258.42-.374.995-.374 1.752v1.297h3.919l-.386 2.103-.287 1.564h-3.246v8.245C19.396 23.238 24 18.179 24 12.044c0-6.627-5.373-12-12-12s-12 5.373-12 12c0 5.628 3.874 10.35 9.101 11.647Z"/>',
            'threads' => '<path fill="#FFFFFF" d="M12.186 24h-.007c-3.581-.024-6.334-1.205-8.184-3.509C2.35 18.44 1.5 15.586 1.472 12.01v-.017c.03-3.579.879-6.43 2.525-8.482C5.845 1.205 8.6.024 12.18 0h.014c2.746.02 5.043.725 6.826 2.098 1.677 1.29 2.858 3.13 3.509 5.467l-2.04.569c-1.104-3.96-3.898-5.984-8.304-6.015-2.91.022-5.11.936-6.54 2.717C4.307 6.504 3.616 8.914 3.589 12c.027 3.086.718 5.496 2.057 7.164 1.43 1.783 3.631 2.698 6.54 2.717 2.623-.02 4.358-.631 5.8-2.045 1.647-1.613 1.618-3.593 1.09-4.798-.31-.71-.873-1.3-1.634-1.75-.192 1.352-.622 2.446-1.284 3.272-.886 1.102-2.14 1.704-3.73 1.79-1.202.065-2.361-.218-3.259-.801-1.063-.689-1.685-1.74-1.752-2.964-.065-1.19.408-2.285 1.33-3.082.88-.76 2.119-1.207 3.583-1.291a13.853 13.853 0 0 1 3.02.142c-.126-.742-.375-1.332-.75-1.757-.513-.586-1.308-.883-2.359-.89h-.029c-.844 0-1.992.232-2.721 1.32L7.734 7.847c.98-1.454 2.568-2.256 4.478-2.256h.044c3.194.02 5.097 1.975 5.287 5.388.108.046.216.094.321.142 1.49.7 2.58 1.761 3.154 3.07.797 1.82.871 4.79-1.548 7.158-1.85 1.81-4.094 2.628-7.277 2.65Zm1.003-11.69c-.242 0-.487.007-.739.021-1.836.103-2.98.946-2.916 2.143.067 1.256 1.452 1.839 2.784 1.767 1.224-.065 2.818-.543 3.086-3.71a10.5 10.5 0 0 0-2.215-.221z"/>',
            'patreon' => '<path fill="#FF424D" d="M22.957 7.21c-.004-3.064-2.391-5.576-5.191-6.482-3.478-1.125-8.064-.962-11.384.604C2.357 3.231 1.093 7.391 1.046 11.54c-.039 3.411.302 12.396 5.369 12.46 3.765.047 4.326-4.804 6.068-7.141 1.24-1.662 2.836-2.132 4.801-2.618 3.376-.836 5.678-3.501 5.673-7.031Z"/>',
            'bitcoin' => '<path fill="#F7931A" d="M23.638 14.904c-1.602 6.43-8.113 10.34-14.542 8.736C2.67 22.05-1.244 15.525.362 9.105 1.962 2.67 8.475-1.243 14.9.358c6.43 1.605 10.342 8.115 8.738 14.548v-.002zm-6.35-4.613c.24-1.59-.974-2.45-2.64-3.03l.54-2.153-1.315-.33-.525 2.107c-.345-.087-.705-.167-1.064-.25l.526-2.127-1.32-.33-.54 2.165c-.285-.067-.565-.132-.84-.2l-1.815-.45-.35 1.407s.975.225.955.236c.535.136.63.486.615.766l-1.477 5.92c-.075.166-.24.406-.614.314.015.02-.96-.24-.96-.24l-.66 1.51 1.71.426.93.242-.54 2.19 1.32.327.54-2.17c.36.1.705.19 1.05.273l-.51 2.154 1.32.33.545-2.19c2.24.427 3.93.257 4.64-1.774.57-1.637-.03-2.58-1.217-3.196.854-.193 1.5-.76 1.68-1.93h.01zm-3.01 4.22c-.404 1.64-3.157.75-4.05.53l.72-2.9c.896.23 3.757.67 3.33 2.37zm.41-4.24c-.37 1.49-2.662.735-3.405.55l.654-2.64c.744.18 3.137.524 2.75 2.084v.006z"/>',
            'ethereum' => '<path fill="#627EEA" d="M11.944 17.97L4.58 13.62 11.943 24l7.37-10.38-7.372 4.35h.003zM12.056 0L4.69 12.223l7.365 4.354 7.365-4.35L12.056 0z"/>',
            'litecoin' => '<path fill="#A6A9AA" d="M12 0a12 12 0 1012 12A12 12 0 0012 0zm-.2617 3.6777h2.584a.3425.3425 0 01.33.4356l-2.0312 6.918 1.9062-.582-.4082 1.3847-1.9238.5605-1.248 4.213h6.6757a.3425.3425 0 01.3282.4374l-.582 2a.4586.4586 0 01-.4395.3301H6.7324l1.7227-5.8223-1.9063.5801.42-1.3613 1.9101-.58 2.4219-8.1798a.4557.4557 0 01.4375-.334Z"/>',
            'solana' => '<path fill="#9945FF" d="m23.8764 18.0313-3.962 4.1393a.9201.9201 0 0 1-.306.2106.9407.9407 0 0 1-.367.0742H.4599a.4689.4689 0 0 1-.2522-.0733.4513.4513 0 0 1-.1696-.1962.4375.4375 0 0 1-.0314-.2545.4438.4438 0 0 1 .117-.2298l3.9649-4.1393a.92.92 0 0 1 .3052-.2102.9407.9407 0 0 1 .3658-.0746H23.54a.4692.4692 0 0 1 .2523.0734.4531.4531 0 0 1 .1697.196.438.438 0 0 1 .0313.2547.4442.4442 0 0 1-.1169.2297zm-3.962-8.3355a.9202.9202 0 0 0-.306-.2106.941.941 0 0 0-.367-.0742H.4599a.4687.4687 0 0 0-.2522.0734.4513.4513 0 0 0-.1696.1961.4376.4376 0 0 0-.0314.2546.444.444 0 0 0 .117.2297l3.9649 4.1394a.9204.9204 0 0 0 .3052.2102c.1154.049.24.0744.3658.0746H23.54a.469.469 0 0 0 .2523-.0734.453.453 0 0 0 .1697-.1961.4382.4382 0 0 0 .0313-.2546.4444.4444 0 0 0-.1169-.2297zM.46 6.7225h18.7815a.9411.9411 0 0 0 .367-.0742.9202.9202 0 0 0 .306-.2106l3.962-4.1394a.4442.4442 0 0 0 .117-.2297.4378.4378 0 0 0-.0314-.2546.453.453 0 0 0-.1697-.196.469.469 0 0 0-.2523-.0734H4.7596a.941.941 0 0 0-.3658.0745.9203.9203 0 0 0-.3052.2102L.1246 5.9687a.4438.4438 0 0 0-.1169.2295.4375.4375 0 0 0 .0312.2544.4512.4512 0 0 0 .1692.196.4689.4689 0 0 0 .2518.0739z"/>',
            'monero' => '<path fill="#FF6600" d="M12 0C5.365 0 0 5.373 0 12.015c0 1.335.228 2.607.618 3.81h3.577V5.729L12 13.545l7.805-7.815v10.095h3.577c.389-1.203.618-2.475.618-3.81C24 5.375 18.635 0 12 0zm-1.788 15.307l-3.417-3.421v6.351H1.758C3.87 21.689 7.678 24 12 24s8.162-2.311 10.245-5.764h-5.04v-6.351l-3.386 3.421-1.788 1.79-1.814-1.79h-.005z"/>',
          ];

          $lkIco = function (string $key, int $size = 20) use ($lkPaths): string {
            $s = (int)$size;
            if ($key === 'custom') {
              return '<svg width="'.$s.'" height="'.$s.'" viewBox="0 0 24 24" fill="none" stroke="#a0a0b0" stroke-width="2"><circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>';
            }
            if ($key === 'email') {
              return '<svg width="'.$s.'" height="'.$s.'" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2"><rect x="2" y="4" width="20" height="16" rx="2"/><path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7"/></svg>';
            }
            if ($key === 'namemc') {
              return '<svg width="'.$s.'" height="'.$s.'" viewBox="0 0 24 24"><path fill="#8B8B8B" d="M4 3h11l5 5v13a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1z"/><path fill="#B0B0B0" d="M15 3v5h5"/><path fill="#666" d="M7 12h10v1.5H7zm0 3.5h7V17H7z"/></svg>';
            }
            $inner = $lkPaths[$key] ?? null;
            if (!$inner) {
              return '<svg width="'.$s.'" height="'.$s.'" viewBox="0 0 24 24" fill="#888"><circle cx="12" cy="12" r="8"/></svg>';
            }
            return '<svg width="'.$s.'" height="'.$s.'" viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">'.$inner.'</svg>';
          };

          $platformMeta = [
            'snapchat'=>'Snapchat','youtube'=>'YouTube','discord'=>'Discord','spotify'=>'Spotify',
            'instagram'=>'Instagram','x'=>'X','tiktok'=>'TikTok','telegram'=>'Telegram',
            'soundcloud'=>'SoundCloud','paypal'=>'PayPal','github'=>'GitHub','roblox'=>'Roblox',
            'cashapp'=>'Cash App','venmo'=>'Venmo','playstation'=>'PlayStation','xbox'=>'Xbox',
            'music'=>'Music','gitlab'=>'GitLab','twitch'=>'Twitch','reddit'=>'Reddit','vk'=>'VK',
            'namemc'=>'NameMC','bluesky'=>'Bluesky','lastfm'=>'Last.fm','linkedin'=>'LinkedIn',
            'steam'=>'Steam','kick'=>'Kick','pinterest'=>'Pinterest','statsfm'=>'Stats.fm',
            'onlyfans'=>'OnlyFans','buymeacoffee'=>'Buy Me a Coffee','kofi'=>'Ko-fi',
            'facebook'=>'Facebook','threads'=>'Threads','patreon'=>'Patreon',
            'bitcoin'=>'Bitcoin','ethereum'=>'Ethereum','litecoin'=>'Litecoin','solana'=>'Solana',
            'monero'=>'Monero','email'=>'Email','custom'=>'Custom URL',
          ];
          $linkPh = [
            'youtube'=>'youtube.com/...','instagram'=>'instagram.com/...','tiktok'=>'tiktok.com/@...',
            'x'=>'x.com/...','discord'=>'discord.gg/...','kick'=>'kick.com/...','github'=>'github.com/...',
            'twitch'=>'twitch.tv/...','telegram'=>'t.me/...','spotify'=>'open.spotify.com/...',
            'email'=>'you@email.com','custom'=>'https://...','namemc'=>'namemc.com/profile/...',
            'lastfm'=>'last.fm/user/...','onlyfans'=>'onlyfans.com/...','buymeacoffee'=>'buymeacoffee.com/...',
            'kofi'=>'ko-fi.com/...','patreon'=>'patreon.com/...','steam'=>'steamcommunity.com/id/...',
          ];
          $textPh = [
            'youtube'=>'@channel','instagram'=>'@username','tiktok'=>'@username','x'=>'@handle',
            'discord'=>'username','kick'=>'username','github'=>'username','twitch'=>'username',
            'telegram'=>'@username','email'=>'you@email.com','custom'=>'label',
          ];
        ?>
        <style>
          .lk-wrap { max-width: 1180px; }
          .lk-head-card {
            background: #121214; border: 1px solid #1c1c20; border-radius: 18px; padding: 18px 20px 16px; margin-bottom: 16px;
          }
          .lk-title { font-size: 15px; font-weight: 600; color: #fff; display: flex; align-items: center; gap: 8px; margin: 0 0 3px; }
          .lk-sub { font-size: 12.5px; color: #8a8a98; margin: 0 0 14px; }
          .lk-grid { display: flex; flex-wrap: wrap; gap: 8px; }
          .lk-platform {
            width: 44px; height: 44px; border-radius: 12px; border: 1px solid #25252c; background: #0c0c0e;
            display: inline-flex; align-items: center; justify-content: center; cursor: pointer;
            transition: border-color .12s, background .12s, transform .12s; padding: 0; font-family: inherit;
          }
          .lk-platform:hover { border-color: #7c3aed; background: #1a1228; transform: translateY(-1px); }
          .lk-platform svg { display: block; }
          .lk-custom {
            display: inline-flex; align-items: center; gap: 12px; margin-top: 12px;
            background: #0c0c0e; border: 1px solid #25252c; border-radius: 14px; padding: 11px 18px 11px 12px;
            cursor: pointer; text-align: left; color: inherit; font-family: inherit;
            transition: border-color .12s, background .12s; max-width: 340px;
          }
          .lk-custom:hover { border-color: #3a3a48; background: #121216; }
          .lk-custom-ico {
            width: 36px; height: 36px; border-radius: 10px; background: #16161a; border: 1px solid #2a2a32;
            display: flex; align-items: center; justify-content: center; flex-shrink: 0; color: #a0a0b0;
          }
          .lk-custom strong { display: block; font-size: 13.5px; color: #fff; font-weight: 600; line-height: 1.2; }
          .lk-custom span { font-size: 12px; color: #7a7a88; line-height: 1.35; }
          .lk-list { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
          @media (max-width: 900px) { .lk-list { grid-template-columns: 1fr; } }
          .lk-card {
            background: #121214; border: 1px solid #1c1c20; border-radius: 14px; padding: 12px 12px 12px 10px;
            display: flex; align-items: center; gap: 8px;
          }
          .lk-drag { color: #3f3f48; cursor: grab; font-size: 13px; user-select: none; letter-spacing: -2px; padding: 0 2px; }
          .lk-card-body { flex: 1; min-width: 0; }
          .lk-card-name { font-size: 13px; font-weight: 600; color: #fff; margin-bottom: 6px; }
          .lk-card-url {
            display: flex; align-items: center; gap: 8px;
            background: #0a0a0c; border: 1px solid #1e1e24; border-radius: 10px; padding: 9px 12px;
            font-size: 12.5px; color: #9a9aa8;
          }
          .lk-card-url svg { flex-shrink: 0; width: 16px; height: 16px; }
          .lk-card-url span { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
          .lk-acts { display: flex; align-items: center; gap: 1px; flex-shrink: 0; margin-left: 4px; }
          .lk-act {
            width: 28px; height: 28px; border-radius: 8px; border: 0; background: transparent;
            color: #5a5a66; cursor: pointer; display: inline-flex; align-items: center; justify-content: center;
            text-decoration: none;
          }
          .lk-act:hover { background: rgba(255,255,255,.06); color: #ddd; }
          .lk-act.danger:hover { color: #f87171; background: rgba(248,113,113,.1); }
          .lk-modal {
            position: fixed; inset: 0; z-index: 60; display: none; align-items: center; justify-content: center;
            padding: 16px; background: rgba(0,0,0,.7); backdrop-filter: blur(5px);
          }
          .lk-modal.open { display: flex; }
          .lk-modal-box {
            width: 100%; max-width: 360px; background: #141416; border: 1px solid #2a2a32;
            border-radius: 18px; padding: 20px; position: relative;
          }
          .lk-modal-box h3 { font-size: 15px; font-weight: 600; color: #fff; margin: 0 0 14px; }
          .lk-modal-x {
            position: absolute; right: 10px; top: 10px; width: 32px; height: 32px; border: 0;
            background: transparent; color: #888; font-size: 18px; cursor: pointer; border-radius: 8px;
          }
          .lk-modal-x:hover { background: rgba(255,255,255,.06); color: #fff; }
          .lk-mode-lab { font-size: 12px; color: #9a9aa8; margin-bottom: 8px; }
          .lk-modes {
            display: flex; gap: 6px; padding: 4px; border-radius: 12px; background: #0c0c0e; border: 1px solid #222;
            margin-bottom: 12px;
          }
          .lk-mode {
            flex: 1; height: 36px; border-radius: 10px; border: 0; background: transparent;
            color: #8b8b96; font-size: 13px; font-weight: 500; cursor: pointer; font-family: inherit;
            display: flex; align-items: center; justify-content: center; gap: 6px;
          }
          .lk-mode.active { background: #1c1c22; color: #fff; }
          .lk-url-row {
            display: flex; align-items: center; gap: 8px; height: 44px; border-radius: 12px;
            background: #0c0c0e; border: 1px solid #26262e; padding: 0 12px; margin-bottom: 14px;
          }
          .lk-url-row:focus-within { border-color: #7c3aed; box-shadow: 0 0 0 3px rgba(124,58,237,.12); }
          .lk-url-row #modal-icon { display: flex; width: 18px; height: 18px; flex-shrink: 0; }
          .lk-url-row #modal-icon svg { width: 18px; height: 18px; }
          .lk-url-row input {
            flex: 1; min-width: 0; background: transparent; border: 0; outline: none;
            color: #fff; font-size: 13.5px; font-family: inherit; height: 100%;
          }
          .lk-foot { display: flex; align-items: center; gap: 12px; }
          .lk-help { font-size: 12px; color: #7a7a88; text-decoration: none; }
          .lk-help:hover { color: #bbb; }
        </style>

        <div class="lk-wrap">
          <div class="lk-head-card">
            <h1 class="lk-title">
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg>
              Link your social media profiles.
            </h1>
            <p class="lk-sub">Pick a social media to add to your profile.</p>
            <div class="lk-grid">
              <?php foreach ($platformMeta as $key => $name): if ($key === 'custom') continue; ?>
                <button type="button" class="lk-platform" title="<?= htmlspecialchars($name) ?>"
                  data-platform="<?= htmlspecialchars($key) ?>" data-name="<?= htmlspecialchars($name) ?>"
                  data-ph-link="<?= htmlspecialchars($linkPh[$key] ?? ($key.'.com/...')) ?>"
                  data-ph-text="<?= htmlspecialchars($textPh[$key] ?? '@username') ?>"
                  data-icon="<?= htmlspecialchars($key) ?>"
                  onclick="openSocialModal(this)">
                  <?= $lkIco($key, 20) ?>
                </button>
              <?php endforeach; ?>
            </div>
            <button type="button" class="lk-custom" data-platform="custom" data-name="Custom URL"
              data-ph-link="https://..." data-ph-text="label" data-icon="custom" onclick="openSocialModal(this)">
              <div class="lk-custom-ico"><?= $lkIco('custom', 18) ?></div>
              <div>
                <strong>Add Custom URL</strong>
                <span>Use your own URL and choose an icon to match.</span>
              </div>
            </button>
          </div>

          <div class="lk-list">
            <?php if (!$links): ?>
              <div class="lk-card" style="grid-column:1/-1;justify-content:center;color:#7a7a88;font-size:13px;padding:28px">No links yet — pick a platform above.</div>
            <?php endif; ?>
            <?php foreach ($links as $link):
              $pk = strtolower((string)$link['platform']);
              $name = $platformMeta[$pk] ?? 'Custom';
              $displayUrl = (string)$link['url'];
              $pretty = preg_replace('#^https?://#i', '', $displayUrl);
              $pretty = preg_replace('#^mailto:#i', '', $pretty);
            ?>
              <div class="lk-card">
                <span class="lk-drag">⋮⋮</span>
                <div class="lk-card-body">
                  <div class="lk-card-name"><?= htmlspecialchars($name) ?></div>
                  <div class="lk-card-url">
                    <?= $lkIco($pk, 16) ?>
                    <span title="<?= htmlspecialchars($displayUrl) ?>"><?= htmlspecialchars($pretty) ?></span>
                  </div>
                </div>
                <div class="lk-acts">
                  <button type="button" class="lk-act" title="Edit" onclick="editLink(<?= json_encode($pk) ?>, <?= json_encode($name) ?>, <?= json_encode($displayUrl) ?>)">
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 20h9"/><path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4Z"/></svg>
                  </button>
                  <a class="lk-act" title="Open" href="<?= htmlspecialchars($displayUrl) ?>" target="_blank" rel="noopener">
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg>
                  </a>
                  <form method="post" onsubmit="return confirm('Remove this link?')" style="display:inline">
                    <?= vaynix_csrf_field() ?>
                    <input type="hidden" name="action" value="delete_link" />
                    <input type="hidden" name="link_id" value="<?= (int)$link['id'] ?>" />
                    <button type="submit" class="lk-act danger" title="Delete">
                      <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 6h18M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2m3 0v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6h14z"/></svg>
                    </button>
                  </form>
                </div>
              </div>
            <?php endforeach; ?>
          </div>
        </div>

        <div class="lk-modal" id="social-modal">
          <div class="lk-modal-box">
            <button type="button" class="lk-modal-x" onclick="closeSocialModal()">&times;</button>
            <h3 id="modal-title">Add Social</h3>
            <div class="lk-mode-lab">Social Mode <span title="Link = full URL, Text = username only">?</span></div>
            <div class="lk-modes">
              <button type="button" class="lk-mode active" id="mode-link" onclick="setSocialMode('link')">🔗 Link</button>
              <button type="button" class="lk-mode" id="mode-text" onclick="setSocialMode('text')">A Text</button>
            </div>
            <form method="post" id="social-form">
              <?= vaynix_csrf_field() ?>
              <input type="hidden" name="action" value="add_link" />
              <input type="hidden" name="platform" id="modal-platform" value="custom" />
              <input type="hidden" name="social_mode" id="modal-mode" value="link" />
              <input type="hidden" name="label" id="modal-label" value="" />
              <div class="lk-url-row">
                <span id="modal-icon"></span>
                <input name="url" id="modal-url" placeholder="youtube.com/..." required autocomplete="off" />
              </div>
              <div class="lk-foot">
                <button type="submit" class="btn-purple px-5">Add</button>
                <a href="#" class="lk-help" onclick="return false">Need help?</a>
              </div>
            </form>
          </div>
        </div>

        <script>
        (function(){
          const ICONS = <?= json_encode(array_combine(array_keys($platformMeta), array_map(fn($k) => $lkIco($k, 18), array_keys($platformMeta)))) ?>;
          let socialMode = 'link', currentPlatform = 'youtube', phLink = 'youtube.com/...', phText = '@channel';
          const baseBuild = {
            tiktok: v => 'https://tiktok.com/@' + v.replace(/^@/, ''),
            instagram: v => 'https://instagram.com/' + v.replace(/^@/, ''),
            youtube: v => 'https://youtube.com/' + (v.startsWith('@') ? v : '@' + v.replace(/^@/, '')),
            x: v => 'https://x.com/' + v.replace(/^@/, ''),
            kick: v => 'https://kick.com/' + v.replace(/^@/, ''),
            github: v => 'https://github.com/' + v.replace(/^@/, ''),
            twitch: v => 'https://twitch.tv/' + v.replace(/^@/, ''),
            telegram: v => 'https://t.me/' + v.replace(/^@/, ''),
            email: v => v.includes('@') ? 'mailto:' + v.replace(/^mailto:/,'') : v,
            spotify: v => v.startsWith('http') ? v : 'https://open.spotify.com/' + v.replace(/^\//,''),
            roblox: v => 'https://www.roblox.com/users/profile?username=' + encodeURIComponent(v.replace(/^@/,'')),
            linkedin: v => 'https://linkedin.com/in/' + v.replace(/^@/,''),
            facebook: v => 'https://facebook.com/' + v.replace(/^@/,''),
            reddit: v => 'https://reddit.com/u/' + v.replace(/^u\//,'').replace(/^@/,''),
            steam: v => 'https://steamcommunity.com/id/' + v.replace(/^@/,''),
          };
          window.openSocialModal = function(btn){
            currentPlatform = btn.dataset.platform || 'custom';
            const name = btn.dataset.name || 'Social';
            phLink = btn.dataset.phLink || (currentPlatform + '.com/...');
            phText = btn.dataset.phText || '@username';
            document.getElementById('modal-title').textContent = 'Add ' + name + ' Social';
            document.getElementById('modal-platform').value = currentPlatform;
            document.getElementById('modal-label').value = name;
            document.getElementById('modal-icon').innerHTML = ICONS[currentPlatform] || ICONS.custom || '';
            setSocialMode('link');
            document.getElementById('modal-url').value = '';
            document.getElementById('social-modal').classList.add('open');
            setTimeout(() => document.getElementById('modal-url').focus(), 40);
          };
          window.closeSocialModal = function(){ document.getElementById('social-modal').classList.remove('open'); };
          window.setSocialMode = function(mode){
            socialMode = mode;
            document.getElementById('modal-mode').value = mode;
            document.getElementById('mode-link').classList.toggle('active', mode==='link');
            document.getElementById('mode-text').classList.toggle('active', mode==='text');
            document.getElementById('modal-url').placeholder = mode==='link' ? phLink : phText;
          };
          window.editLink = function(platform, name, url){
            const btn = document.querySelector('.lk-platform[data-platform="'+platform+'"]') || document.querySelector('.lk-custom');
            if (btn) openSocialModal(btn);
            document.getElementById('modal-url').value = url;
            setSocialMode('link');
          };
          document.getElementById('social-modal')?.addEventListener('click', e => { if (e.target.id==='social-modal') closeSocialModal(); });
          document.addEventListener('keydown', e => { if (e.key==='Escape') closeSocialModal(); });
          document.getElementById('social-form')?.addEventListener('submit', function(){
            const input = document.getElementById('modal-url');
            let v = (input.value||'').trim();
            if (!v) return;
            const p = currentPlatform;
            if (socialMode === 'text') {
              document.getElementById('modal-label').value = v; // keep typed text
              if (baseBuild[p]) v = baseBuild[p](v);
              else if (!/^https?:\/\//i.test(v) && !v.startsWith('mailto:')) v = 'https://' + v.replace(/^@/,'');
            } else {
              if (p==='email' && v.includes('@') && !v.startsWith('mailto:')) v = 'mailto:' + v;
              else if (!/^https?:\/\//i.test(v) && !v.startsWith('mailto:')) v = 'https://' + v;
            }
            input.value = v;
          });
        })();
        </script>

      <?php /* ===================== CUSTOMIZE ===================== */ ?>
      <?php elseif ($tab === 'customize'): ?>
        <?php
          $x = $extra;
          $bgEffect = (string)($x['background_effect'] ?? 'none');
          $userEffect = (string)($x['username_effect'] ?? 'none');
          $widget = (string)($x['profile_widget'] ?? 'discord');
          $opacity = (int)($profile['opacity'] ?? 100);
          $blur = (int)($profile['blur_px'] ?? 0);
          $glowUser = !empty($x['glow_username']);
          $glowSoc = !empty($x['glow_socials']);
          $glowBadge = !empty($x['glow_badges']);
          $gradOn = !empty($x['profile_gradient']);
          $resolveAsset = function (?string $p): string {
            $p = trim((string)$p);
            if ($p === '') return '';
            if (preg_match('~^https?://~i', $p)) return $p;
            $p = ltrim(str_replace('\\', '/', $p), '/');
            return $p;
          };
          $bgPath = $resolveAsset($profile['bg_path'] ?? '');
          $avPath = $resolveAsset($profile['avatar_path'] ?? '');
          $auPath = $resolveAsset($x['audio_url'] ?? '');
          $cursorUrl = trim((string)($x['custom_cursor_url'] ?? ''));
          $bgEffects = [
            'none' => 'None', 'dither' => 'Dither', 'plasma' => 'Plasma', 'aurora' => 'Aurora',
            'snowflakes' => 'Snowflakes', 'rain' => 'Rain', 'blurred' => 'Blurred Background', 'night_time' => 'Night Time',
          ];
          $userEffects = [
            'none' => 'None', 'typewriter' => 'Typewriter', 'rainbow' => 'Rainbow', 'fuzzy' => 'Fuzzy',
            'shuffle' => 'Shuffle', 'particles' => 'Particles', 'blue' => 'Blue', 'green' => 'Green',
            'red' => 'Red', 'white' => 'White', 'yellow' => 'Yellow',
          ];
          $widgets = [
            'discord' => 'Discord Presence', 'youtube' => 'YouTube', 'spotify' => 'Spotify',
            'discord_server' => 'Discord Server', 'telegram' => 'Telegram', 'roblox' => 'Roblox',
            'github' => 'GitHub', 'lastfm' => 'Last.fm', 'weather' => 'Weather', 'timezone' => 'Timezone',
            'disabled' => 'Disabled',
          ];
          $extOf = function ($p) {
            if ($p === '') return '';
            $e = strtoupper(pathinfo(parse_url($p, PHP_URL_PATH) ?: $p, PATHINFO_EXTENSION));
            return $e !== '' ? '.' . $e : '';
          };
        ?>
        <style>
          .cz-h { font-size: 15px; font-weight: 600; color: #fff; margin: 0 0 14px; }
          .cz-panel { background: #121214; border: 1px solid #1e1e22; border-radius: 18px; padding: 18px 18px 16px; margin-bottom: 22px; }
          .cz-assets { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px; }
          @media (max-width: 1100px) { .cz-assets { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
          @media (max-width: 640px) { .cz-assets { grid-template-columns: 1fr; } }
          .cz-asset-wrap { display: flex; flex-direction: column; gap: 8px; min-width: 0; }
          .cz-asset-title { font-size: 12.5px; font-weight: 500; color: #b0b0bc; padding-left: 2px; }
          .cz-asset {
            position: relative; min-height: 118px; border-radius: 14px; border: 1px solid #26262e;
            background: #0c0c0e; overflow: hidden; cursor: pointer; display: flex; flex-direction: column;
            align-items: center; justify-content: center; color: #8a8a98; text-align: center; padding: 12px;
            transition: border-color .15s, background .15s;
          }
          .cz-asset:hover { border-color: #3a3a48; background: #101014; }
          .cz-asset img, .cz-asset video {
            position: absolute; inset: 0; width: 100%; height: 100%; object-fit: cover;
          }
          .cz-asset .cz-badge {
            position: absolute; top: 8px; right: 8px; z-index: 3;
            font-size: 10px; font-weight: 700; background: rgba(12,12,14,.85); border: 1px solid #333; color: #ddd;
            border-radius: 6px; padding: 2px 6px; backdrop-filter: blur(4px);
          }
          .cz-asset .cz-x {
            position: absolute; top: 8px; right: 8px; z-index: 4; width: 22px; height: 22px; border-radius: 6px;
            background: rgba(12,12,14,.9); border: 1px solid #333; color: #f87171; display: none; align-items: center; justify-content: center;
            font-size: 13px; cursor: pointer; line-height: 1;
          }
          .cz-asset.has-media .cz-x { display: flex; right: 46px; }
          .cz-asset input[type=file] { position: absolute; inset: 0; opacity: 0; cursor: pointer; z-index: 1; }
          .cz-asset .cz-ph { position: relative; z-index: 1; font-size: 12.5px; line-height: 1.4; color: #7a7a88; pointer-events: none; }
          .cz-asset .cz-ph svg { width: 22px; height: 22px; margin: 0 auto 8px; display: block; opacity: .65; }
          .cz-asset .cz-cursor-url {
            position: relative; z-index: 2; width: 88%; margin-top: 8px;
            background: #17171c; border: 1px solid #333; border-radius: 8px; padding: 7px 10px;
            color: #fff; font-size: 11px; font-family: inherit;
          }
          .cz-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px 16px; }
          @media (max-width: 1100px) { .cz-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
          @media (max-width: 640px) { .cz-grid { grid-template-columns: 1fr; } }
          .cz-field { display: flex; flex-direction: column; gap: 7px; }
          .cz-lab { font-size: 12px; font-weight: 500; color: #9a9aa8; display: flex; align-items: center; gap: 6px; }
          .cz-lab .new { font-size: 9px; font-weight: 700; background: #7c3aed; color: #fff; border-radius: 999px; padding: 2px 6px; }
          .cz-input, .cz-select {
            height: 42px; border-radius: 12px; background: #0c0c0e; border: 1px solid #26262e;
            color: #eee; padding: 0 12px; font-size: 13.5px; font-family: inherit; width: 100%;
          }
          .cz-select { appearance: none; background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='12' height='8' fill='%23888'%3E%3Cpath d='M0 0l6 8 6-8z'/%3E%3C/svg%3E"); background-repeat: no-repeat; background-position: right 12px center; padding-right: 32px; }
          .cz-input:focus, .cz-select:focus { outline: none; border-color: #7c3aed; box-shadow: 0 0 0 3px rgba(124,58,237,.12); }
          .cz-range { width: 100%; accent-color: #a855f7; }
          .cz-range-marks { display: flex; justify-content: space-between; font-size: 11px; color: #6a6a78; margin-top: 2px; }
          .cz-widget-btn, .cz-effect-btn {
            height: 42px; border-radius: 12px; background: #0c0c0e; border: 1px solid #26262e;
            color: #e8e8f0; padding: 0 12px; font-size: 13.5px; font-family: inherit; width: 100%;
            display: flex; align-items: center; gap: 8px; cursor: pointer; text-align: left;
          }
          .cz-widget-btn:hover, .cz-effect-btn:hover { border-color: #3a3a48; }
          .cz-widget-btn .gear { margin-left: auto; opacity: .5; }
          .cz-glow { display: flex; flex-wrap: wrap; gap: 8px; }
          .cz-glow-btn {
            height: 34px; padding: 0 12px; border-radius: 10px; font-size: 12.5px; font-weight: 600;
            border: 1px solid #1f3d2a; background: #12301c; color: #86efac; cursor: pointer; font-family: inherit;
            display: inline-flex; align-items: center; gap: 6px; transition: .15s;
          }
          .cz-glow-btn.off { background: #141418; border-color: #2a2a32; color: #8a8a98; }
          .cz-glow-btn:not(.off):hover { filter: brightness(1.08); }
          .cz-color-grid { display: grid; grid-template-columns: 1fr 1fr 1.4fr; gap: 14px 16px; align-items: end; }
          @media (max-width: 900px) { .cz-color-grid { grid-template-columns: 1fr 1fr; } }
          .cz-color {
            display: flex; align-items: center; gap: 10px; height: 42px; border-radius: 12px;
            background: #0c0c0e; border: 1px solid #26262e; padding: 0 12px;
          }
          .cz-color input[type=color] {
            width: 18px; height: 18px; border: 0; padding: 0; background: transparent; border-radius: 50%;
            cursor: pointer; appearance: none; -webkit-appearance: none;
          }
          .cz-color input[type=color]::-webkit-color-swatch-wrapper { padding: 0; }
          .cz-color input[type=color]::-webkit-color-swatch { border: 0; border-radius: 50%; }
          .cz-color .hex { font-size: 12.5px; color: #a0a0b0; font-family: ui-monospace, monospace; flex: 1; }
          .cz-grad-btn {
            height: 42px; border-radius: 12px; width: 100%; font-size: 13.5px; font-weight: 600;
            border: 1px solid #5c1a22; background: #4a1520; color: #fecaca; cursor: pointer; font-family: inherit;
          }
          .cz-grad-btn.on { background: #1f3d2a; border-color: #2a5a3a; color: #86efac; }
          .cz-other { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 14px 18px; }
          @media (max-width: 900px) { .cz-other { grid-template-columns: 1fr 1fr; } }
          .cz-tog { display: flex; flex-direction: column; gap: 8px; }
          .cz-tog-lab { font-size: 13px; font-weight: 500; color: #d0d0d8; display: flex; align-items: center; gap: 5px; }
          .cz-modal {
            position: fixed; inset: 0; z-index: 60; display: none; align-items: center; justify-content: center;
            padding: 16px; background: rgba(0,0,0,.7); backdrop-filter: blur(5px);
          }
          .cz-modal.open { display: flex; }
          .cz-modal-box {
            width: 100%; max-width: 480px; background: #141416; border: 1px solid #2a2a32;
            border-radius: 18px; padding: 20px; position: relative; max-height: 90vh; overflow-y: auto;
          }
          .cz-modal-box h3 { font-size: 16px; font-weight: 600; color: #fff; margin: 0 0 14px; }
          .cz-modal-x { position: absolute; right: 12px; top: 12px; width: 32px; height: 32px; border: 0; background: transparent; color: #888; font-size: 18px; cursor: pointer; border-radius: 8px; }
          .cz-modal-x:hover { background: rgba(255,255,255,.06); color: #fff; }
          .cz-eff-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; margin-bottom: 14px; }
          .cz-eff-item {
            height: 64px; border-radius: 12px; border: 1px solid #2a2a32; background: #0c0c0e;
            color: #c8c8d0; font-size: 12px; cursor: pointer; display: flex; align-items: center; justify-content: center;
            text-align: center; padding: 6px; font-family: inherit; position: relative;
          }
          .cz-eff-item.active { border-color: #a855f7; box-shadow: 0 0 0 1px #a855f7; }
          .cz-eff-item .prem { position: absolute; top: 4px; right: 6px; font-size: 10px; }
          .cz-preview {
            background: #0c0c0e; border: 1px solid #2a2a32; border-radius: 12px; padding: 18px; text-align: center;
            color: #fff; font-size: 18px; font-weight: 600; margin-bottom: 10px; min-height: 64px;
            display: flex; align-items: center; justify-content: center;
          }
          .cz-wgrid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; margin: 12px 0; }
          .cz-witem {
            height: 40px; border-radius: 10px; border: 1px solid #2a2a32; background: #0c0c0e; color: #c8c8d0;
            font-size: 12.5px; cursor: pointer; font-family: inherit; display: flex; align-items: center; justify-content: center; gap: 6px;
          }
          .cz-witem.active { background: #5b21b6; border-color: #7c3aed; color: #fff; }
          .cz-enadis { display: flex; gap: 8px; margin-bottom: 8px; }
          .cz-enadis button {
            flex: 1; height: 36px; border-radius: 10px; border: 1px solid #2a2a32; background: #0c0c0e;
            color: #9a9aa8; font-size: 13px; cursor: pointer; font-family: inherit;
          }
          .cz-enadis button.active { background: #1a1a22; color: #fff; border-color: #3a3a48; }
          .cz-modal-foot { display: flex; justify-content: flex-end; gap: 8px; margin-top: 14px; }
          .cz-modal-foot .btn-cancel {
            height: 40px; padding: 0 16px; border-radius: 12px; border: 1px solid #2a2a32;
            background: #1a1a20; color: #ccc; cursor: pointer; font-family: inherit;
          }
        </style>

        <form method="post" enctype="multipart/form-data" id="customize-form">
          <?= vaynix_csrf_field() ?>
          <input type="hidden" name="action" value="save_profile" />
          <input type="hidden" name="return_tab" value="customize" />
          <input type="hidden" name="customize_group" value="1" />
          <input type="hidden" name="toggle_group" value="1" />
          <input type="hidden" name="username_effect" id="cz-username-effect" value="<?= htmlspecialchars($userEffect) ?>" />
          <input type="hidden" name="profile_widget" id="cz-profile-widget" value="<?= htmlspecialchars($widget) ?>" />
          <input type="hidden" name="glow_username" id="cz-glow-user" value="<?= $glowUser ? '1' : '0' ?>" />
          <input type="hidden" name="glow_socials" id="cz-glow-soc" value="<?= $glowSoc ? '1' : '0' ?>" />
          <input type="hidden" name="glow_badges" id="cz-glow-badge" value="<?= $glowBadge ? '1' : '0' ?>" />
          <input type="hidden" name="profile_gradient" id="cz-grad" value="<?= $gradOn ? '1' : '0' ?>" />

          <input type="hidden" name="avatar_ring" value="<?= htmlspecialchars((string)($x['avatar_ring'] ?? 'purple')) ?>" />

          <!-- Assets -->
          <div class="cz-h">Assets Uploader</div>
          <div class="cz-panel">
            <div class="cz-assets">
              <?php
                $assets = [
                  ['background', 'Background', $bgPath, 'image/*,video/mp4,video/webm'],
                  ['audio', 'Audio', $auPath, 'audio/*'],
                  ['avatar', 'Profile Avatar', $avPath, 'image/*,video/mp4,video/webm'],
                ];
                foreach ($assets as [$key, $label, $cur, $accept]):
                  $ext = $extOf($cur);
                  $has = $cur !== '';
                  $isVid = $has && preg_match('/\.(mp4|webm|mov)$/i', $cur);
              ?>
                <div class="cz-asset-wrap">
                  <div class="cz-asset-title"><?= htmlspecialchars($label) ?></div>
                  <div class="cz-asset <?= ($has && $key !== 'audio') ? 'has-media' : '' ?>" data-asset="<?= $key ?>">
                    <?php if ($has && $key !== 'audio'): ?>
                      <?php if ($isVid): ?>
                        <video src="<?= htmlspecialchars($cur) ?>" muted loop autoplay playsinline></video>
                      <?php else: ?>
                        <img src="<?= htmlspecialchars($cur) ?>" alt="" />
                      <?php endif; ?>
                      <?php if ($ext): ?><span class="cz-badge"><?= htmlspecialchars($ext) ?></span><?php endif; ?>
                      <button type="button" class="cz-x" title="Remove" onclick="event.preventDefault();event.stopPropagation();const a=this.closest('.cz-asset');a.classList.remove('has-media');a.querySelector('img,video')?.remove();a.querySelector('.cz-badge')?.remove();this.remove();">&times;</button>
                    <?php else: ?>
                      <div class="cz-ph">
                        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><?= $key === 'audio' ? '<path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/><path d="M12 11v6M9 14h6"/>' : '<rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8.5" cy="8.5" r="1.5"/><path d="m21 15-5-5L5 21"/>' ?></svg>
                        <?= $key === 'audio' ? 'Click to open audio manager' : 'Click to upload a file' ?>
                      </div>
                    <?php endif; ?>
                    <input type="file" name="asset_<?= $key ?>" accept="<?= $accept ?>" />
                  </div>
                </div>
              <?php endforeach; ?>
              <div class="cz-asset-wrap">
                <div class="cz-asset-title">Custom Cursor</div>
                <div class="cz-asset">
                  <div class="cz-ph">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8.5" cy="8.5" r="1.5"/><path d="m21 15-5-5L5 21"/></svg>
                    Click to upload a file
                  </div>
                  <input class="cz-cursor-url" type="text" name="custom_cursor_url" value="<?= htmlspecialchars($cursorUrl) ?>" placeholder="https://.../cursor.png" onclick="event.stopPropagation()" />
                </div>
              </div>
            </div>
          </div>

          <!-- General -->
          <div class="cz-h">General Customization</div>
          <div class="cz-panel">
            <div class="cz-grid">
              <div class="cz-field" style="grid-column: span 1">
                <div class="cz-lab">Description</div>
                <?php $twOnCz = !empty($x['typewriter_enabled']); ?>
                <?php if ($twOnCz): ?>
                  <input class="cz-input" value="Typewriter in Premium is already enabled." disabled style="opacity:.7;cursor:not-allowed" />
                  <input type="hidden" name="description" value="<?= htmlspecialchars((string)$profile['description']) ?>" />
                <?php else: ?>
                  <input class="cz-input" name="description" value="<?= htmlspecialchars((string)$profile['description']) ?>" placeholder="Your bio" />
                <?php endif; ?>
              </div>
              <div class="cz-field">
                <div class="cz-lab">Profile Widget <span class="new">New</span></div>
                <button type="button" class="cz-widget-btn" id="cz-open-widget">
                  <span id="cz-widget-label"><?= htmlspecialchars($widgets[$widget] ?? 'Discord Presence') ?></span>
                  <svg class="gear" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"/><path d="M12 1v2M12 21v2M4.2 4.2l1.4 1.4M18.4 18.4l1.4 1.4M1 12h2M21 12h2M4.2 19.8l1.4-1.4M18.4 5.6l1.4-1.4"/></svg>
                </button>
              </div>
              <div class="cz-field">
                <div class="cz-lab">Profile Opacity <span class="text-zinc-600">?</span></div>
                <input class="cz-range" type="range" name="opacity" min="0" max="100" value="<?= $opacity ?>" />
                <div class="cz-range-marks"><span>20%</span><span>50%</span><span>80%</span></div>
              </div>
              <div class="cz-field">
                <div class="cz-lab">Profile Blur <span class="text-zinc-600">?</span></div>
                <input class="cz-range" type="range" name="blur_px" min="0" max="80" value="<?= $blur ?>" />
                <div class="cz-range-marks"><span>20px</span><span>50px</span><span>80px</span></div>
              </div>
              <div class="cz-field">
                <div class="cz-lab">Background Effects</div>
                <select class="cz-select" name="background_effect">
                  <?php foreach ($bgEffects as $k => $lab): ?>
                    <option value="<?= $k ?>" <?= $bgEffect === $k ? 'selected' : '' ?>><?= $lab ?></option>
                  <?php endforeach; ?>
                </select>
              </div>
              <div class="cz-field">
                <div class="cz-lab">Username Effects</div>
                <button type="button" class="cz-effect-btn" id="cz-open-effect">
                  <span>✦</span> <span id="cz-effect-label"><?= htmlspecialchars($userEffects[$userEffect] ?? 'Username Effects') ?></span>
                </button>
              </div>
              <div class="cz-field">
                <div class="cz-lab">Location</div>
                <input class="cz-input" name="location" value="<?= htmlspecialchars((string)$profile['location']) ?>" placeholder="United States" />
              </div>
              <div class="cz-field">
                <div class="cz-lab">Glow Settings <span class="text-zinc-600">?</span></div>
                <div class="cz-glow">
                  <button type="button" class="cz-glow-btn <?= $glowUser ? '' : 'off' ?>" data-glow="cz-glow-user">✦ Username</button>
                  <button type="button" class="cz-glow-btn <?= $glowSoc ? '' : 'off' ?>" data-glow="cz-glow-soc">✦ Socials</button>
                  <button type="button" class="cz-glow-btn <?= $glowBadge ? '' : 'off' ?>" data-glow="cz-glow-badge">✦ Badges</button>
                </div>
              </div>
            </div>
          </div>

          <!-- Colors -->
          <div class="cz-h">Color Customization</div>
          <div class="cz-panel">
            <div class="cz-color-grid">
              <?php
                $colors = [
                  ['accent_color', 'Accent Color', $profile['accent_color'] ?: '#1b1b1b'],
                  ['text_color', 'Text Color', $profile['text_color'] ?: '#ffffff'],
                  ['bg_color', 'Background Color', $profile['bg_color'] ?: '#000000'],
                  ['icon_color', 'Icon Color', $profile['icon_color'] ?: '#ffffff'],
                  ['background_effect_color', 'Background Effect Color', $x['background_effect_color'] ?? '#000000'],
                ];
                foreach ($colors as [$name, $lab, $val]):
              ?>
                <div class="cz-field">
                  <div class="cz-lab"><?= $lab ?></div>
                  <div class="cz-color">
                    <input type="color" name="<?= $name ?>" value="<?= htmlspecialchars((string)$val) ?>" oninput="this.nextElementSibling.textContent=this.value" />
                    <span class="hex"><?= htmlspecialchars((string)$val) ?></span>
                  </div>
                </div>
              <?php endforeach; ?>
              <div class="cz-field" style="grid-row: span 2; align-self: stretch">
                <div class="cz-lab" style="opacity:0">Gradient</div>
                <button type="button" class="cz-grad-btn <?= $gradOn ? 'on' : '' ?>" id="cz-grad-btn"><?= $gradOn ? 'Profile Gradient Enabled' : 'Enable Profile Gradient' ?></button>
                <input type="hidden" name="gradient_color" value="<?= htmlspecialchars((string)($x['gradient_color'] ?? '#a855f7')) ?>" />
              </div>
            </div>
          </div>

          <!-- Other -->
          <div class="cz-h">Other Customization</div>
          <div class="cz-panel">
            <div class="cz-other">
              <?php
                $others = [
                  ['monochrome_icons', 'Monochrome Icons', !empty($profile['monochrome_icons'])],
                  ['animated_title', 'Animated Title', array_key_exists('animated_title', $profile) ? !empty($profile['animated_title']) : true],
                  ['swap_box_colors', 'Swap Box Colors', !empty($x['swap_box_colors'])],
                  ['volume_control', 'Volume Control', array_key_exists('volume_control', $profile) ? !empty($profile['volume_control']) : true],
                  ['use_discord_avatar', 'Use Discord Avatar', !empty($x['use_discord_avatar'])],
                  ['discord_avatar_decoration', 'Discord Avatar Decoration', !empty($x['discord_avatar_decoration'])],
                ];
                foreach ($others as [$name, $lab, $on]):
              ?>
                <div class="cz-tog">
                  <div class="cz-tog-lab"><?= htmlspecialchars($lab) ?></div>
                  <div class="inline-flex items-center">
                    <input type="hidden" name="<?= htmlspecialchars($name) ?>" value="0" />
                    <input type="checkbox" name="<?= htmlspecialchars($name) ?>" id="cz-tog-<?= htmlspecialchars($name) ?>" value="1" class="sr-only" <?= $on ? 'checked' : '' ?> />
                    <span class="toggle <?= $on ? 'on' : '' ?>" role="switch" tabindex="0"
                      data-tog="cz-tog-<?= htmlspecialchars($name) ?>"
                      onclick="this.classList.toggle('on');var c=document.getElementById(this.dataset.tog);if(c)c.checked=this.classList.contains('on');"
                      onkeydown="if(event.key===' '||event.key==='Enter'){event.preventDefault();this.click();}"><i></i></span>
                  </div>
                </div>
              <?php endforeach; ?>
            </div>
          </div>

          <!-- hidden extras kept for save -->
          <input type="hidden" name="display_name" value="<?= htmlspecialchars((string)$profile['display_name']) ?>" />
          <input type="hidden" name="discord_idle_text" id="cz-idle-text" value="<?= htmlspecialchars((string)($x['discord_idle_text'] ?? $x['discord_activity'] ?? '')) ?>" />
          <input type="hidden" name="discord_show_badges" id="cz-show-badges" value="<?= !empty($x['discord_show_badges']) ? '1' : '0' ?>" />
          <input type="hidden" name="discord_guild_tag" id="cz-guild-tag" value="<?= !empty($x['discord_guild_tag']) ? '1' : '0' ?>" />
          <input type="hidden" name="audio_title" value="<?= htmlspecialchars((string)($x['audio_title'] ?? 'Soundtrack')) ?>" />
          <input type="hidden" name="audio_url" value="<?= htmlspecialchars($auPath) ?>" />

          <button type="submit" class="btn-purple px-8 mt-2">Save Changes</button>
        </form>

        <!-- Username Effects modal -->
        <div class="cz-modal" id="cz-effect-modal">
          <div class="cz-modal-box">
            <button type="button" class="cz-modal-x" data-cz-close>&times;</button>
            <h3>Username Effects</h3>
            <div class="cz-eff-grid" id="cz-eff-grid">
              <?php foreach ($userEffects as $k => $lab): ?>
                <button type="button" class="cz-eff-item <?= $userEffect === $k ? 'active' : '' ?>" data-effect="<?= $k ?>">
                  <?php if (in_array($k, ['typewriter','rainbow','fuzzy','shuffle'], true)): ?><span class="prem">💎</span><?php endif; ?>
                  <?= htmlspecialchars($lab) ?>
                </button>
              <?php endforeach; ?>
            </div>
            <div class="cz-preview" id="cz-eff-preview"><?= htmlspecialchars($username) ?></div>
            <div class="text-[12px] text-zinc-500 mb-3" id="cz-eff-note"></div>
            <div class="cz-modal-foot">
              <button type="button" class="btn-cancel" data-cz-close>Cancel</button>
              <button type="button" class="btn-purple px-5" id="cz-eff-save">Save</button>
            </div>
          </div>
        </div>

        <!-- Profile Widget modal -->
        <div class="cz-modal" id="cz-widget-modal">
          <div class="cz-modal-box">
            <button type="button" class="cz-modal-x" data-cz-close>&times;</button>
            <h3>Profile Widget</h3>
            <div class="cz-enadis">
              <button type="button" id="cz-w-en" class="<?= $widget !== 'disabled' ? 'active' : '' ?>">Enabled</button>
              <button type="button" id="cz-w-dis" class="<?= $widget === 'disabled' ? 'active' : '' ?>">Disabled</button>
            </div>
            <div class="cz-wgrid" id="cz-wgrid">
              <?php foreach ($widgets as $k => $lab): if ($k === 'disabled') continue; ?>
                <button type="button" class="cz-witem <?= $widget === $k ? 'active' : '' ?>" data-widget="<?= $k ?>"><?= htmlspecialchars($lab) ?></button>
              <?php endforeach; ?>
            </div>
            <div class="flex gap-6 my-3">
              <div class="cz-tog">
                <div class="cz-tog-lab">Show Discord Badges</div>
                <span class="toggle <?= !empty($x['discord_show_badges']) ? 'on' : '' ?>" id="cz-tog-badges" onclick="this.classList.toggle('on')"><i></i></span>
              </div>
              <div class="cz-tog">
                <div class="cz-tog-lab">Show Guild Tag</div>
                <span class="toggle <?= !empty($x['discord_guild_tag']) ? 'on' : '' ?>" id="cz-tog-guild" onclick="this.classList.toggle('on')"><i></i></span>
              </div>
            </div>
            <div class="cz-lab mb-1">Custom Idle Text</div>
            <input class="cz-input" id="cz-idle-input" value="<?= htmlspecialchars((string)($x['discord_idle_text'] ?? $x['discord_activity'] ?? '')) ?>" placeholder="Living in a NightMare" />
            <div class="cz-modal-foot">
              <button type="button" class="btn-cancel" data-cz-close>Cancel</button>
              <button type="button" class="btn-purple px-5" id="cz-w-apply">Apply</button>
            </div>
          </div>
        </div>

        <script>
          (function () {
            // glow toggles
            document.querySelectorAll('[data-glow]').forEach(btn => {
              btn.addEventListener('click', () => {
                btn.classList.toggle('off');
                const hid = document.getElementById(btn.dataset.glow);
                if (hid) hid.value = btn.classList.contains('off') ? '0' : '1';
              });
            });
            // gradient
            const gradBtn = document.getElementById('cz-grad-btn');
            const gradHid = document.getElementById('cz-grad');
            gradBtn?.addEventListener('click', () => {
              const on = !gradBtn.classList.contains('on');
              gradBtn.classList.toggle('on', on);
              gradBtn.textContent = on ? 'Profile Gradient Enabled' : 'Enable Profile Gradient';
              if (gradHid) gradHid.value = on ? '1' : '0';
            });

            // modals
            function openM(id) { document.getElementById(id)?.classList.add('open'); }
            function closeM(el) {
              const m = el.closest?.('.cz-modal') || el;
              m.classList?.remove('open');
            }
            document.getElementById('cz-open-effect')?.addEventListener('click', () => openM('cz-effect-modal'));
            document.getElementById('cz-open-widget')?.addEventListener('click', () => openM('cz-widget-modal'));
            document.querySelectorAll('[data-cz-close]').forEach(b => b.addEventListener('click', () => closeM(b)));
            document.querySelectorAll('.cz-modal').forEach(m => m.addEventListener('click', e => { if (e.target === m) closeM(m); }));

            // username effects
            let pendingEffect = document.getElementById('cz-username-effect')?.value || 'none';
            const labels = <?= json_encode($userEffects) ?>;
            document.querySelectorAll('#cz-eff-grid .cz-eff-item').forEach(item => {
              item.addEventListener('click', () => {
                document.querySelectorAll('#cz-eff-grid .cz-eff-item').forEach(i => i.classList.remove('active'));
                item.classList.add('active');
                pendingEffect = item.dataset.effect;
                const note = document.getElementById('cz-eff-note');
                if (note) note.textContent = ['typewriter','rainbow','fuzzy','shuffle'].includes(pendingEffect) ? 'This is a Premium effect' : '';
              });
            });
            document.getElementById('cz-eff-save')?.addEventListener('click', () => {
              const hid = document.getElementById('cz-username-effect');
              if (hid) hid.value = pendingEffect;
              const lab = document.getElementById('cz-effect-label');
              if (lab) lab.textContent = labels[pendingEffect] || 'Username Effects';
              closeM(document.getElementById('cz-effect-modal'));
            });

            // widget
            let pendingWidget = document.getElementById('cz-profile-widget')?.value || 'discord';
            const wLabels = <?= json_encode($widgets) ?>;
            document.getElementById('cz-w-en')?.addEventListener('click', () => {
              document.getElementById('cz-w-en').classList.add('active');
              document.getElementById('cz-w-dis').classList.remove('active');
              if (pendingWidget === 'disabled') pendingWidget = 'discord';
            });
            document.getElementById('cz-w-dis')?.addEventListener('click', () => {
              document.getElementById('cz-w-dis').classList.add('active');
              document.getElementById('cz-w-en').classList.remove('active');
              pendingWidget = 'disabled';
              document.querySelectorAll('#cz-wgrid .cz-witem').forEach(i => i.classList.remove('active'));
            });
            document.querySelectorAll('#cz-wgrid .cz-witem').forEach(item => {
              item.addEventListener('click', () => {
                document.querySelectorAll('#cz-wgrid .cz-witem').forEach(i => i.classList.remove('active'));
                item.classList.add('active');
                pendingWidget = item.dataset.widget;
                document.getElementById('cz-w-en')?.classList.add('active');
                document.getElementById('cz-w-dis')?.classList.remove('active');
              });
            });
            document.getElementById('cz-w-apply')?.addEventListener('click', () => {
              const hid = document.getElementById('cz-profile-widget');
              if (hid) hid.value = pendingWidget;
              const lab = document.getElementById('cz-widget-label');
              if (lab) lab.textContent = wLabels[pendingWidget] || pendingWidget;
              const badges = document.getElementById('cz-tog-badges');
              const guild = document.getElementById('cz-tog-guild');
              const sb = document.getElementById('cz-show-badges');
              const gt = document.getElementById('cz-guild-tag');
              if (sb) sb.value = badges?.classList.contains('on') ? '1' : '0';
              if (gt) gt.value = guild?.classList.contains('on') ? '1' : '0';
              const idle = document.getElementById('cz-idle-input');
              const idleHid = document.getElementById('cz-idle-text');
              if (idle && idleHid) idleHid.value = idle.value;
              closeM(document.getElementById('cz-widget-modal'));
            });

            // keep all 0/1 hidden fields enabled so backend always receives explicit values
            document.getElementById('customize-form')?.addEventListener('submit', () => {
              ['cz-glow-user','cz-glow-soc','cz-glow-badge','cz-grad','cz-show-badges','cz-guild-tag'].forEach(id => {
                const el = document.getElementById(id);
                if (el) el.disabled = false;
              });
            });
          })();
        </script>

      <?php /* ===================== PREMIUM ===================== */ ?>
      <?php elseif ($tab === 'premium'): ?>
        <?php if ($sub === 'metadata'): ?>
        <?php
          $metaTitle = (string)($profile['meta_title'] ?: ('@'.$username.' | '.$brand));
          $metaDesc = (string)($profile['meta_description'] ?? '');
          $metaImage = trim((string)($extra['meta_image'] ?? $extra['og_image'] ?? ''));
          $metaFavicon = trim((string)($extra['meta_favicon'] ?? $extra['favicon'] ?? ''));
          $metaOverlay = !empty($extra['meta_overlay']);
          $avPrev = trim((string)($profile['avatar_path'] ?? $avatarUrl ?? ''));
        ?>
        <style>
          .md-wrap { display: grid; grid-template-columns: 1.15fr 1fr; gap: 20px; }
          @media (max-width: 980px) { .md-wrap { grid-template-columns: 1fr; } }
          .md-card { background: #121214; border: 1px solid #1e1e22; border-radius: 18px; padding: 20px; }
          .md-title { font-size: 15px; font-weight: 600; color: #fff; display: flex; align-items: center; gap: 8px; margin: 0 0 6px; }
          .md-sub { font-size: 12.5px; color: #8a8a98; margin: 0 0 18px; line-height: 1.45; }
          .md-lab { font-size: 12px; color: #9a9aa8; margin-bottom: 7px; font-weight: 500; }
          .md-input {
            width: 100%; height: 42px; border-radius: 12px; background: #0c0c0e; border: 1px solid #26262e;
            color: #eee; padding: 0 12px; font-size: 13.5px; font-family: inherit;
          }
          .md-input:focus { outline: none; border-color: #7c3aed; }
          textarea.md-input { height: auto; min-height: 72px; padding: 10px 12px; resize: vertical; }
          .md-up {
            height: 110px; border-radius: 14px; border: 1px solid #26262e; background: #0c0c0e;
            display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 6px;
            color: #7a7a88; font-size: 12px; cursor: pointer; position: relative; overflow: hidden;
          }
          .md-up:hover { border-color: #3a3a48; color: #aaa; }
          .md-up input { position: absolute; inset: 0; opacity: 0; cursor: pointer; }
          .md-up img, .md-up video { position: absolute; inset: 0; width: 100%; height: 100%; object-fit: cover; }
          .md-preview-box {
            background: #000; border-radius: 14px; border: 1px solid #222; padding: 28px 20px;
            text-align: center; min-height: 220px; display: flex; flex-direction: column; align-items: center; justify-content: center;
          }
          .md-preview-box img { width: 88px; height: 88px; border-radius: 50%; object-fit: cover; margin-bottom: 14px; }
          .md-preview-box .name { font-size: 22px; font-weight: 700; color: #fff; letter-spacing: -0.02em; }
          .md-preview-box .path { font-size: 13px; color: #8a8a98; margin-top: 4px; }
          .md-link { color: #3b82f6; font-size: 14px; font-weight: 600; }
          .md-desc-prev { color: #9a9aa8; font-size: 13px; margin: 6px 0 14px; }
        </style>
        <form method="post" enctype="multipart/form-data" class="md-wrap" id="meta-form">
          <?= vaynix_csrf_field() ?>
          <input type="hidden" name="action" value="save_profile" />
          <input type="hidden" name="return_tab" value="premium" />
          <input type="hidden" name="return_sub" value="metadata" />
          <input type="hidden" name="customize_group" value="1" />
          <input type="hidden" name="meta_overlay" id="md-overlay" value="<?= $metaOverlay ? '1' : '0' ?>" />

          <div class="md-card">
            <div class="md-title">👁 Profile Metadata</div>
            <p class="md-sub">With metadata, you can customize your favicon, title, and embed image to improve SEO and search rankings.</p>

            <div class="mb-4">
              <div class="md-lab">Website Title</div>
              <input class="md-input" name="meta_title" id="md-title" value="<?= htmlspecialchars($metaTitle) ?>" />
            </div>
            <div class="mb-4">
              <div class="md-lab">Website Description</div>
              <textarea class="md-input" name="meta_description" id="md-desc" rows="3"><?= htmlspecialchars($metaDesc) ?></textarea>
            </div>
            <div class="grid grid-cols-2 gap-3 mb-4">
              <div>
                <div class="md-lab">Website Image</div>
                <label class="md-up">
                  <?php if ($metaImage !== ''): ?><img src="<?= htmlspecialchars($metaImage) ?>" alt="" /><?php else: ?>
                  <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="9" cy="9" r="2"/><path d="m21 15-3.5-3.5a2 2 0 0 0-2.8 0L6 20"/></svg>
                  <span>Click to upload a file</span><?php endif; ?>
                  <input type="file" name="asset_meta_image" accept="image/*" />
                </label>
              </div>
              <div>
                <div class="md-lab">Website Favicon</div>
                <label class="md-up">
                  <?php if ($metaFavicon !== ''): ?><img src="<?= htmlspecialchars($metaFavicon) ?>" alt="" /><?php else: ?>
                  <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="9" cy="9" r="2"/><path d="m21 15-3.5-3.5a2 2 0 0 0-2.8 0L6 20"/></svg>
                  <span>Click to upload a file</span><?php endif; ?>
                  <input type="file" name="asset_meta_favicon" accept="image/*" />
                </label>
              </div>
            </div>
            <div class="mb-4">
              <div class="md-lab">Add User Information Overlay ?</div>
              <div class="md-input flex items-center gap-2 text-[13px] text-zinc-500" style="cursor:default">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="9" cy="9" r="2"/><path d="m21 15-3.5-3.5a2 2 0 0 0-2.8 0L6 20"/></svg>
                <?= $metaImage !== '' ? 'Overlay enabled when image is set' : 'Please upload a Website Image to use this feature.' ?>
              </div>
            </div>
            <button type="submit" class="btn-purple">Save Metadata</button>
          </div>

          <div class="md-card">
            <div class="text-[12px] text-zinc-500 mb-1">Profile Metadata Preview</div>
            <div class="text-[11px] text-zinc-600 mb-4">It can take up to one hour for your profile metadata to fully update on all websites.</div>
            <div class="md-link" id="md-prev-title"><?= htmlspecialchars($metaTitle) ?></div>
            <div class="md-desc-prev" id="md-prev-desc"><?= htmlspecialchars($metaDesc !== '' ? $metaDesc : ' ') ?></div>
            <div class="md-preview-box">
              <?php if ($avPrev !== ''): ?>
                <img src="<?= htmlspecialchars($avPrev) ?>" alt="" />
              <?php else: ?>
                <div class="w-[88px] h-[88px] rounded-full bg-purple-900/40 mb-3 flex items-center justify-center text-2xl font-bold text-purple-300"><?= strtoupper(substr($username,0,1)) ?></div>
              <?php endif; ?>
              <div class="name"><?= htmlspecialchars($display) ?></div>
              <div class="path"><?= htmlspecialchars($brand) ?>/<?= htmlspecialchars($username) ?></div>
            </div>
          </div>
        </form>
        <script>
          (function(){
            const t = document.getElementById('md-title');
            const d = document.getElementById('md-desc');
            const pt = document.getElementById('md-prev-title');
            const pd = document.getElementById('md-prev-desc');
            t?.addEventListener('input', () => { if (pt) pt.textContent = t.value; });
            d?.addEventListener('input', () => { if (pd) pd.textContent = d.value; });
            document.querySelectorAll('.md-up input[type=file]').forEach(inp => {
              inp.addEventListener('change', function(){
                const f = this.files && this.files[0]; if (!f) return;
                const url = URL.createObjectURL(f);
                const lab = this.closest('.md-up');
                lab.querySelectorAll('img,svg,span').forEach(n => n.remove());
                const img = document.createElement('img'); img.src = url; lab.insertBefore(img, this);
              });
            });
          })();
        </script>

        <?php elseif ($sub === 'layout'): ?>
        <?php
          $x = $extra;
          $btnAlign = (string)($x['btn_align'] ?? 'center');
          $btnShowUrl = !empty($x['btn_show_url']);
          $btnShadow = !empty($x['btn_shadow']);
          $btnRadius = (int)($x['btn_radius'] ?? 12);
          $layoutButtons = $x['layout_buttons'] ?? [];
          if (!is_array($layoutButtons)) $layoutButtons = [];
        ?>
        <style>
          .ly-wrap { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
          @media (max-width: 900px) { .ly-wrap { grid-template-columns: 1fr; } }
          .ly-card { background: #121214; border: 1px solid #1e1e22; border-radius: 18px; padding: 18px; min-height: 320px; }
          .ly-h { font-size: 13.5px; font-weight: 600; color: #fff; margin: 0 0 14px; }
          .ly-add {
            width: 100%; height: 42px; border-radius: 12px; border: 1px solid #2a2a32; background: #0c0c0e;
            color: #9a9aa8; font-size: 13.5px; cursor: pointer; font-family: inherit;
            display: flex; align-items: center; justify-content: center; gap: 8px;
          }
          .ly-add:hover { border-color: #3a3a48; color: #ddd; }
          .ly-lab { font-size: 12px; color: #9a9aa8; margin-bottom: 7px; }
          .ly-select {
            width: 100%; height: 42px; border-radius: 12px; background: #0c0c0e; border: 1px solid #26262e;
            color: #eee; padding: 0 12px; font-size: 13.5px; font-family: inherit;
          }
          .ly-row { display: flex; align-items: center; justify-content: space-between; margin: 14px 0; font-size: 13.5px; color: #ddd; }
          .ly-range { width: 100%; accent-color: #a855f7; }
          .ly-marks { display: flex; justify-content: space-between; font-size: 11px; color: #6a6a78; margin-top: 4px; }
          .ly-btn-item {
            display: flex; align-items: center; gap: 8px; padding: 10px 12px; border-radius: 12px;
            background: #0c0c0e; border: 1px solid #222; margin-bottom: 8px;
          }
          .ly-btn-item input {
            flex: 1; background: transparent; border: 0; outline: none; color: #eee; font: inherit; font-size: 13px;
          }
        </style>
        <h1 class="text-[18px] font-semibold text-white mb-4">Simplistic Layout Settings</h1>
        <form method="post" id="layout-form">
          <?= vaynix_csrf_field() ?>
          <input type="hidden" name="action" value="save_profile" />
          <input type="hidden" name="return_tab" value="premium" />
          <input type="hidden" name="return_sub" value="layout" />
          <input type="hidden" name="customize_group" value="1" />
          <input type="hidden" name="toggle_group" value="1" />
          <input type="hidden" name="btn_show_url" id="ly-show-url" value="<?= $btnShowUrl ? '1' : '0' ?>" />
          <input type="hidden" name="btn_shadow" id="ly-shadow" value="<?= $btnShadow ? '1' : '0' ?>" />
          <input type="hidden" name="layout_buttons" id="ly-buttons-json" value="<?= htmlspecialchars(json_encode(array_values($layoutButtons))) ?>" />

          <div class="ly-wrap">
            <div class="ly-card">
              <div class="ly-h">Button Editor</div>
              <div id="ly-btn-list">
                <?php foreach ($layoutButtons as $i => $b): ?>
                  <div class="ly-btn-item" data-i="<?= (int)$i ?>">
                    <span class="text-zinc-600">⋮⋮</span>
                    <input value="<?= htmlspecialchars((string)($b['label'] ?? $b['text'] ?? 'Button')) ?>" data-f="label" placeholder="Label" />
                    <input value="<?= htmlspecialchars((string)($b['url'] ?? '')) ?>" data-f="url" placeholder="https://..." />
                    <button type="button" class="text-red-400 text-sm ly-del">&times;</button>
                  </div>
                <?php endforeach; ?>
              </div>
              <button type="button" class="ly-add" id="ly-add-btn">+ Add Button</button>
            </div>
            <div class="ly-card">
              <div class="ly-h">Settings</div>
              <div class="mb-4">
                <div class="ly-lab">Button Text Align</div>
                <select class="ly-select" name="btn_align">
                  <?php foreach (['center'=>'Center','left'=>'Left','right'=>'Right'] as $k=>$lab): ?>
                    <option value="<?= $k ?>" <?= $btnAlign===$k?'selected':'' ?>><?= $lab ?></option>
                  <?php endforeach; ?>
                </select>
              </div>
              <div class="ly-row">
                <span>Show URL on button</span>
                <span class="toggle <?= $btnShowUrl?'on':'' ?>" onclick="this.classList.toggle('on');document.getElementById('ly-show-url').value=this.classList.contains('on')?'1':'0'"><i></i></span>
              </div>
              <div class="ly-row">
                <span>Button Shadow</span>
                <span class="toggle <?= $btnShadow?'on':'' ?>" onclick="this.classList.toggle('on');document.getElementById('ly-shadow').value=this.classList.contains('on')?'1':'0'"><i></i></span>
              </div>
              <div class="mt-4">
                <div class="ly-lab">Button Border Radius</div>
                <input type="range" class="ly-range" name="btn_radius" min="0" max="30" value="<?= $btnRadius ?>" id="ly-radius" />
                <div class="ly-marks"><span>0px</span><span>10px</span><span>20px</span><span>30px</span></div>
              </div>
              <button type="submit" class="btn-purple mt-6 w-full">Save Layout</button>
            </div>
          </div>
        </form>
        <script>
        (function(){
          let buttons = [];
          try { buttons = JSON.parse(document.getElementById('ly-buttons-json')?.value || '[]'); } catch(e) {}
          if (!Array.isArray(buttons)) buttons = [];
          const list = document.getElementById('ly-btn-list');
          function sync() {
            document.getElementById('ly-buttons-json').value = JSON.stringify(buttons);
          }
          function render() {
            list.innerHTML = buttons.map((b,i) => `
              <div class="ly-btn-item" data-i="${i}">
                <span class="text-zinc-600">⋮⋮</span>
                <input value="${(b.label||b.text||'').replace(/"/g,'&quot;')}" data-f="label" placeholder="Label" />
                <input value="${(b.url||'').replace(/"/g,'&quot;')}" data-f="url" placeholder="https://..." />
                <button type="button" class="text-red-400 text-sm ly-del">&times;</button>
              </div>`).join('');
            list.querySelectorAll('.ly-btn-item').forEach(row => {
              const i = parseInt(row.dataset.i,10);
              row.querySelectorAll('input').forEach(inp => {
                inp.addEventListener('input', () => {
                  buttons[i] = buttons[i] || {};
                  buttons[i][inp.dataset.f] = inp.value;
                  sync();
                });
              });
              row.querySelector('.ly-del')?.addEventListener('click', () => {
                buttons.splice(i,1); render(); sync();
              });
            });
            sync();
          }
          render();
          document.getElementById('ly-add-btn')?.addEventListener('click', () => {
            buttons.push({ label: 'Button', url: '' });
            render();
          });
        })();
        </script>

        <?php else: ?>
        <?php
          $x = $extra;
          $layout = (string)($profile['layout'] ?? 'simplistic');
          $animation = (string)($profile['animation'] ?? 'unfold');
          $cursorFx = (string)($profile['cursor_effect'] ?? 'particles');
          $cursorColor = (string)($profile['cursor_color'] ?? '#832cbf');
          $enterText = (string)($profile['enter_text'] ?? 'enter');
          $enterSub = (string)($profile['enter_subtitle'] ?? '');
          $enterIcon = trim((string)($x['enter_icon'] ?? ''));
          $enterIconExt = $enterIcon !== '' ? strtoupper(pathinfo(parse_url($enterIcon, PHP_URL_PATH) ?: $enterIcon, PATHINFO_EXTENSION)) : '';
          $hideViews = !empty($profile['hide_views']);
          $parallax = !empty($x['parallax_animation'] ?? true);
          $profileFont = (string)($x['profile_font'] ?? 'Inter');
          $clickSound = (string)($x['click_sound'] ?? 'none');
          $typewriterOn = !empty($x['typewriter_enabled']);
          $typewriterTexts = $x['typewriter_texts'] ?? [];
          if (!is_array($typewriterTexts)) $typewriterTexts = $typewriterTexts !== '' ? [(string)$typewriterTexts] : [];
          $twSpeed = (int)($x['typewriter_speed'] ?? 50);
          $twDelSpeed = (int)($x['typewriter_delete_speed'] ?? 70);
          $fontSize = (string)($x['font_size'] ?? 'normal');
          $letterSpacing = (string)($x['letter_spacing'] ?? 'normal');
          $layouts = ['default'=>'Default','modern'=>'Modern','simplistic'=>'Simplistic','sleek'=>'Sleek','portfolio'=>'Portfolio'];
          $anims = ['fade'=>'Fade','unfold'=>'Unfold','pop'=>'Pop'];
          $cursors = [
            'none'=>'None','cursorcat'=>'Cursor Cat','snowflakes'=>'Snowflakes','ghost'=>'Ghost Cursor',
            'following'=>'Following Dot','bubbles'=>'Bubbles','particles'=>'Particles',
          ];
          $fonts = ['Satoshi','Fira Code','Poppins','JetBrains Mono','Array','Velocity','Outfit','Silkscreen','Inter','Roboto','Montserrat'];
          $sounds = ['none'=>'None','crisp'=>'Crisp Click','pixel'=>'Pixel Click','bass'=>'Bass Tick','mouse'=>'Mouse Click','custom'=>'Custom'];
        ?>
        <style>
          .pg-h { font-size:18px; line-height:22px; font-weight:600; color:#e7e7e7; margin:0 0 12px 4px; }
          .pg-panel { background:#111; border:0; border-radius:14px; padding:18px 19px; margin-bottom:34px; }
          .pg-grid2 { display:grid; grid-template-columns:minmax(0,1fr) minmax(0,1fr); gap:20px 20px; }
          @media (max-width:800px) { .pg-grid2 { grid-template-columns:1fr; } }
          .pg-field { display:flex; flex-direction:column; gap:6px; min-width:0; }
          .pg-lab { font-size:13px; line-height:17px; font-weight:400; color:#eee; }
          .pg-select,.pg-btn {
            box-sizing:border-box; height:36px; min-height:36px; border-radius:12px; background:#0b0b0b;
            border:0; color:#f1f1f1; padding:0 12px; font-size:13px; font-family:inherit; width:100%;
            display:flex; align-items:center; gap:8px; cursor:pointer; text-align:left;
          }
          .pg-select { appearance:none; background-repeat:no-repeat; background-position:right 12px center;
            background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='8' height='14' viewBox='0 0 8 14'%3E%3Cpath fill='%23888' d='M4 0 7 5H1zM4 14 1 9h6z'/%3E%3C/svg%3E");
            padding-right:30px; }
          .pg-select-icon { padding-left:38px; }
          .pg-select-layout { background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='16' height='16' viewBox='0 0 16 16'%3E%3Cpath fill='%23777777' d='M1 1h6v6H1zm8 0h6v6H9zM1 9h6v6H1zm8 0h6v6H9z'/%3E%3C/svg%3E"),url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='8' height='14' viewBox='0 0 8 14'%3E%3Cpath fill='%23888' d='M4 0 7 5H1zM4 14 1 9h6z'/%3E%3C/svg%3E"); background-position:12px center,right 12px center; background-repeat:no-repeat; }
          .pg-select-animation { background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='16' height='16' viewBox='0 0 16 16'%3E%3Cpath fill='%23777777' d='M8 8a3.2 3.2 0 1 0 0-6.4A3.2 3.2 0 0 0 8 8zm-6 6.5c0-2.4 2.7-4.1 6-4.1s6 1.7 6 4.1v.5H2z'/%3E%3C/svg%3E"),url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='8' height='14' viewBox='0 0 8 14'%3E%3Cpath fill='%23888' d='M4 0 7 5H1zM4 14 1 9h6z'/%3E%3C/svg%3E"); background-position:12px center,right 12px center; background-repeat:no-repeat; }
          .pg-select-cursor { background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='16' height='16' viewBox='0 0 16 16'%3E%3Cpath fill='%23777777' d='m8 0 2.1 4.2 4.6.7-3.3 3.2.8 4.6L8 10.5l-4.2 2.2.8-4.6L1.3 4.9l4.6-.7z'/%3E%3C/svg%3E"),url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='8' height='14' viewBox='0 0 8 14'%3E%3Cpath fill='%23888' d='M4 0 7 5H1zM4 14 1 9h6z'/%3E%3C/svg%3E"); background-position:12px center,right 12px center; background-repeat:no-repeat; }
          .pg-btn { justify-content:center; color:#eee; }
          .pg-btn:hover { background:#151515; }
          .pg-color { display:flex; align-items:center; gap:9px; height:36px; border-radius:12px; background:#0b0b0b; border:0; padding:0 10px; }
          .pg-color input[type=color] { width:16px; height:16px; border:0; padding:0; background:transparent; border-radius:50%; cursor:pointer; -webkit-appearance:none; appearance:none; }
          .pg-color input[type=color]::-webkit-color-swatch-wrapper { padding:0; }
          .pg-color input[type=color]::-webkit-color-swatch { border:0; border-radius:50%; }
          .pg-color .hex { font-size:13px; color:#eee; font-family:inherit; }
          .pg-settings { display:grid; grid-template-columns:1.4fr 1fr 1fr; gap:20px; align-items:center; }
          @media (max-width:900px) { .pg-settings { grid-template-columns:1fr; } }
          .pg-tog-wrap { display:flex; flex-direction:column; gap:6px; align-self:center; }
          .pg-tog-wrap .pg-lab { white-space:nowrap; }
          .pg-modal { position:fixed; inset:0; z-index:70; display:none; align-items:center; justify-content:center; padding:0; background:rgba(0,0,0,.76); backdrop-filter:blur(5px); }
          .pg-modal.open { display:flex; }
          .pg-box { box-sizing:content-box; width:326px; max-width:calc(100vw - 48px); background:#111; border:1px solid #242424;
            border-radius:17px; padding:12px; position:relative; max-height:calc(100vh - 24px); overflow-y:auto; color:#eee; }
          .pg-box h3 { font-size:13px; line-height:18px; font-weight:600; color:#f5f5f5; margin:0 0 10px; }
          .pg-x { position:absolute; right:9px; top:6px; width:24px; height:24px; border:0; background:transparent; color:#aaa; font-size:19px; line-height:20px; cursor:pointer; border-radius:7px; }
          .pg-x:hover { background:rgba(255,255,255,.06); color:#fff; }
          .pg-input { box-sizing:border-box; height:36px; border-radius:12px; background:#0b0b0b; border:0; color:#eee; padding:0 10px; font-size:13px; font-family:inherit; width:100%; }
          .pg-input:focus { outline:none; border-color:#7c3aed; }
          .pg-row { display:flex; align-items:center; gap:8px; margin-bottom:18px; }
          .pg-list-item { box-sizing:border-box; display:flex; align-items:center; justify-content:space-between; gap:8px;
            height:36px; padding:0 10px; border-radius:12px; background:#171717; border:1px solid #202020;
            color:#eee; font-size:13px; cursor:pointer; margin-bottom:6px; width:100%; font-family:inherit; text-align:left; }
          .pg-list-item:hover,.pg-list-item.active { border-color:#7c287e; background:#25132a; }
          .pg-list-item .play { width:22px; height:22px; border-radius:7px; border:0; background:#202020; color:#ddd; display:flex; align-items:center; justify-content:center; flex-shrink:0; }
          .pg-save { width:100%; height:36px; border-radius:14px; border:1px solid #743080; background:#421a48; color:#fff; font-size:12px; font-weight:400; cursor:pointer; font-family:inherit; margin-top:10px; }
          .pg-save:hover { filter:brightness(1.1); }
          .pg-range { width:100%; accent-color:#9299a0; margin:0; }
          .pg-range-marks { display:flex; justify-content:space-between; font-size:10px; color:#ddd; padding:0 22%; }
          .pg-green { width:100%; height:35px; border-radius:11px; border:1px solid #175a20; background:#0c3a12; color:#e7ffe9; font-size:12px; font-weight:400; cursor:pointer; font-family:inherit; margin-bottom:6px; }
          .pg-green.off { background:#3a1212; border-color:#5a1a1a; color:#fecaca; }
          #pg-font-modal .pg-box { width:420px; max-width:calc(100vw - 48px); height:650px; max-height:calc(100vh - 24px); display:flex; flex-direction:column; overflow:hidden; }
          #pg-font-modal #pg-font-list { max-height:220px; min-height:0; overflow-y:auto; scrollbar-width:thin; scrollbar-color:#888 transparent; }
          #pg-font-modal .pg-save { margin-top:auto; flex-shrink:0; }
          #pg-font-modal .pg-list-item { height:36px; margin-bottom:6px; }
          #pg-enter-modal .pg-box { width:326px; }
          #pg-enter-modal #pg-enter-icon-box { height:78px; }
          #pg-tw-modal .pg-box { width:418px; }
          #pg-tw-modal .pg-row .btn-purple { width:36px; min-width:36px; height:36px; padding:0; border-radius:10px; }
          #pg-tw-modal .pg-list-item { height:36px; }
          #pg-tw-modal .pg-tw-item { justify-content:flex-start; gap:8px; background:#171717; }
          #pg-tw-modal .pg-tw-grip { color:#666; font-size:15px; letter-spacing:-3px; }
          #pg-tw-modal .pg-tw-text { flex:1; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
          #pg-tw-modal .pg-tw-actions { display:flex; gap:6px; }
          #pg-tw-modal .pg-tw-actions button { width:20px; height:20px; border-radius:7px; background:#242424; color:#999; line-height:18px; }
          #pg-tw-modal .pg-tw-actions .pg-tw-del { color:#f87171; background:#3b1d20; font-size:17px; }
          #pg-sound-modal .pg-box { width:326px; }
          #pg-sound-modal #pg-sound-list .pg-list-item { height:38px; margin-bottom:8px; }
          #pg-sound-modal .pg-save { margin-top:4px; }
          @media(max-width:520px) {
            .pg-panel { padding:16px; }
            #pg-font-modal .pg-box { width:calc(100vw - 50px); height:calc(100vh - 24px); }
            #pg-tw-modal .pg-box { width:calc(100vw - 50px); }
          }
        </style>

        <form method="post" id="premium-general-form" enctype="multipart/form-data">
          <?= vaynix_csrf_field() ?>
          <input type="hidden" name="action" value="save_profile" />
          <input type="hidden" name="return_tab" value="premium" />
          <input type="hidden" name="return_sub" value="general" />
          <input type="hidden" name="customize_group" value="1" />
          <input type="hidden" name="toggle_group" value="1" />
          <input type="hidden" name="parallax_animation" id="pg-parallax" value="<?= $parallax ? '1' : '0' ?>" />
          <input type="hidden" name="hide_views" id="pg-hide-views" value="<?= $hideViews ? '1' : '0' ?>" />
          <input type="hidden" name="profile_font" id="pg-font" value="<?= htmlspecialchars($profileFont) ?>" />
          <input type="hidden" name="click_sound" id="pg-click" value="<?= htmlspecialchars($clickSound) ?>" />
          <input type="hidden" name="typewriter_enabled" id="pg-tw-on" value="<?= $typewriterOn ? '1' : '0' ?>" />
          <input type="hidden" name="typewriter_texts" id="pg-tw-texts" value="<?= htmlspecialchars(json_encode(array_values($typewriterTexts))) ?>" />
          <input type="hidden" name="typewriter_speed" id="pg-tw-speed" value="<?= $twSpeed ?>" />
          <input type="hidden" name="typewriter_delete_speed" id="pg-tw-del" value="<?= $twDelSpeed ?>" />
          <input type="hidden" name="font_size" id="pg-font-size" value="<?= htmlspecialchars($fontSize) ?>" />
          <input type="hidden" name="letter_spacing" id="pg-letter" value="<?= htmlspecialchars($letterSpacing) ?>" />

          <div class="pg-h">Profile Customization</div>
          <div class="pg-panel">
            <div class="pg-grid2">
              <div class="pg-field">
                <div class="pg-lab">Profile Layout</div>
                <select class="pg-select pg-select-icon pg-select-layout" name="layout">
                  <?php foreach ($layouts as $k=>$lab): ?>
                    <option value="<?= $k ?>" <?= $layout===$k?'selected':'' ?>><?= $lab ?></option>
                  <?php endforeach; ?>
                </select>
              </div>
              <div class="pg-field">
                <div class="pg-lab">Profile Animation</div>
                <select class="pg-select pg-select-icon pg-select-animation" name="animation">
                  <?php foreach ($anims as $k=>$lab): ?>
                    <option value="<?= $k ?>" <?= $animation===$k?'selected':'' ?>><?= $lab ?></option>
                  <?php endforeach; ?>
                </select>
              </div>
            </div>
          </div>

          <div class="pg-h">Special Customization</div>
          <div class="pg-panel">
            <div class="pg-grid2">
              <div class="pg-field">
                <div class="pg-lab">Cursor Effects</div>
                <select class="pg-select pg-select-icon pg-select-cursor" name="cursor_effect">
                  <?php foreach ($cursors as $k=>$lab): ?>
                    <option value="<?= $k ?>" <?= $cursorFx===$k?'selected':'' ?>><?= $lab ?></option>
                  <?php endforeach; ?>
                </select>
              </div>
              <div class="pg-field">
                <div class="pg-lab">Cursor Effects Color</div>
                <div class="pg-color">
                  <input type="color" name="cursor_color" value="<?= htmlspecialchars($cursorColor) ?>" oninput="this.nextElementSibling.textContent=this.value" />
                  <span class="hex"><?= htmlspecialchars($cursorColor) ?></span>
                </div>
              </div>
              <div class="pg-field">
                <div class="pg-lab">Text Font</div>
                <button type="button" class="pg-btn" id="pg-open-font">Aa Manage Text Font</button>
              </div>
              <div class="pg-field">
                <div class="pg-lab">Page Enter Screen</div>
                <button type="button" class="pg-btn" id="pg-open-enter">↗ Customize Enter Screen</button>
              </div>
              <div class="pg-field" style="grid-column:1/-1">
                <div class="pg-lab">Page Click Sound</div>
                <button type="button" class="pg-btn" id="pg-open-sound">🔊 Choose Click Sound</button>
              </div>
            </div>
          </div>

          <div class="pg-h">Settings Customization</div>
          <div class="pg-panel">
            <div class="pg-settings">
              <div class="pg-field">
                <div class="pg-lab">Typewriter Description</div>
                <button type="button" class="pg-btn" id="pg-open-tw">☰ Manage Typewriter</button>
              </div>
              <div class="pg-tog-wrap">
                <div class="pg-lab">Parallax Profile Animation ?</div>
                <span class="toggle <?= $parallax?'on':'' ?>" id="pg-tog-parallax" onclick="this.classList.toggle('on');document.getElementById('pg-parallax').value=this.classList.contains('on')?'1':'0'"><i></i></span>
              </div>
              <div class="pg-tog-wrap">
                <div class="pg-lab">Hide Views</div>
                <span class="toggle <?= $hideViews?'on':'' ?>" id="pg-tog-views" onclick="this.classList.toggle('on');document.getElementById('pg-hide-views').value=this.classList.contains('on')?'1':'0'"><i></i></span>
              </div>
            </div>
          </div>

          <!-- hidden enter fields -->
          <input type="hidden" name="enter_text" id="pg-enter-text" value="<?= htmlspecialchars($enterText) ?>" />
          <input type="hidden" name="enter_subtitle" id="pg-enter-sub" value="<?= htmlspecialchars($enterSub) ?>" />

          <button type="submit" class="btn-purple px-8">Save Changes</button>
        </form>

        <!-- Enter Screen modal -->
        <div class="pg-modal" id="pg-enter-modal">
          <div class="pg-box">
            <button type="button" class="pg-x" data-pg-close>&times;</button>
            <h3>Customize Enter Screen</h3>
            <div class="pg-lab mb-1">Click to Enter Text</div>
            <div class="pg-input mb-3" style="display:flex;align-items:center;gap:8px;padding-right:8px">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#888" stroke-width="2"><path d="M15 3h6v6"/><path d="M10 14 21 3"/><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/></svg>
              <input id="pg-m-enter-text" value="<?= htmlspecialchars($enterText) ?>" placeholder="enter" style="flex:1;background:transparent;border:0;outline:none;color:#eee;font:inherit;height:100%" />
            </div>
            <div class="pg-lab mb-1">Subtitle</div>
            <div class="pg-input mb-3" style="display:flex;align-items:center;gap:8px;padding-right:8px">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#888" stroke-width="2"><rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="9" cy="9" r="2"/><path d="m21 15-3.5-3.5a2 2 0 0 0-2.8 0L6 20"/></svg>
              <input id="pg-m-enter-sub" value="<?= htmlspecialchars($enterSub) ?>" placeholder="Welcome to my page" style="flex:1;background:transparent;border:0;outline:none;color:#eee;font:inherit;height:100%" />
            </div>
            <div class="pg-lab mb-1">Enter Screen Icon</div>
            <div id="pg-enter-icon-box" class="rounded-xl border border-[#26262e] bg-[#0c0c0e] h-[88px] flex items-center justify-center text-[12px] text-zinc-500 mb-2 relative overflow-hidden <?= $enterIcon !== '' ? 'has-icon' : '' ?>">
              <?php if ($enterIcon !== ''): ?>
                <?php if (preg_match('/\.(mp4|webm|mov)$/i', $enterIcon)): ?>
                  <video src="<?= htmlspecialchars($enterIcon) ?>" class="absolute inset-0 w-full h-full object-cover" muted loop autoplay playsinline></video>
                <?php else: ?>
                  <img src="<?= htmlspecialchars($enterIcon) ?>" alt="" class="absolute inset-0 w-full h-full object-cover" />
                <?php endif; ?>
                <?php if ($enterIconExt): ?><span class="absolute top-2 right-10 text-[10px] font-bold px-1.5 py-0.5 rounded bg-black/70 border border-white/10 text-white z-10">.<?= htmlspecialchars($enterIconExt) ?></span><?php endif; ?>
                <button type="button" id="pg-enter-icon-clear" class="absolute top-2 right-2 z-10 w-6 h-6 rounded-md bg-black/70 border border-white/10 text-red-400 text-sm leading-none" title="Remove">&times;</button>
              <?php else: ?>
                <span id="pg-enter-icon-ph">Upload icon (optional)</span>
              <?php endif; ?>
              <input type="file" name="asset_enter_icon" id="pg-enter-file" form="premium-general-form" accept="image/*,video/mp4,video/webm" class="absolute inset-0 opacity-0 cursor-pointer z-[5]" />
            </div>
            <input type="hidden" name="clear_enter_icon" id="pg-clear-enter-icon" value="0" form="premium-general-form" />
            <button type="button" class="pg-save" id="pg-enter-save">✎ Save Enter Screen</button>
          </div>
        </div>

        <!-- Font modal -->
        <div class="pg-modal" id="pg-font-modal">
          <div class="pg-box" style="max-width:420px">
            <button type="button" class="pg-x" data-pg-close>&times;</button>
            <h3>Manage Text Font</h3>
            <div class="pg-lab mb-1">Custom Font ?</div>
            <p class="text-[12px] text-zinc-500 mb-3">Add your own font to customize your page's look.</p>
            <div class="rounded-xl border border-[#26262e] bg-[#171717] p-3 mb-2 relative" style="min-height:90px">
              <div class="text-[14px] font-semibold text-white mb-1 pr-8" id="pg-font-preview"><?= htmlspecialchars($profileFont) ?></div>
              <div class="text-[12px] text-[#9b9b9b] leading-5">ⓘ &nbsp;Font Weight: 400</div>
              <div class="text-[12px] text-[#9b9b9b] leading-5">▣ &nbsp;Font Style: Regular</div>
              <button type="button" id="pg-font-remove" aria-label="Remove custom font" class="absolute right-3 top-3 w-7 h-7 rounded-lg bg-[#202020] text-red-500">▥</button>
            </div>
            <details class="mb-3">
              <summary class="pg-list-item" style="cursor:pointer">Custom Font Settings</summary>
              <div class="p-3 space-y-3">
                <div>
                  <div class="pg-lab mb-1">Font Size</div>
                  <input type="range" class="pg-range" id="pg-m-font-size" min="0" max="2" step="1" value="<?= $fontSize==='small'?0:($fontSize==='large'?2:1) ?>" />
                  <div class="pg-range-marks"><span>Small</span><span>Normal</span><span>Large</span></div>
                </div>
                <div>
                  <div class="pg-lab mb-1">Letter Spacing</div>
                  <input type="range" class="pg-range" id="pg-m-letter" min="0" max="2" step="1" value="<?= $letterSpacing==='compact'?0:($letterSpacing==='extended'?2:1) ?>" />
                  <div class="pg-range-marks"><span>Compact</span><span>Normal</span><span>Extended</span></div>
                </div>
              </div>
            </details>
            <div class="pg-lab mb-2">Default Fonts</div>
            <div style="max-height:220px;overflow-y:auto" id="pg-font-list">
              <?php foreach ($fonts as $f): ?>
                <button type="button" class="pg-list-item <?= $profileFont===$f?'active':'' ?>" data-font="<?= htmlspecialchars($f) ?>" style="font-family:<?= htmlspecialchars($f) ?>,sans-serif"><?= htmlspecialchars($f) ?></button>
              <?php endforeach; ?>
            </div>
            <button type="button" class="pg-save" id="pg-font-save">Save Changes</button>
          </div>
        </div>

        <!-- Click sound modal -->
        <div class="pg-modal" id="pg-sound-modal">
          <div class="pg-box">
            <button type="button" class="pg-x" data-pg-close>&times;</button>
            <h3>Choose Click Sound</h3>
            <div id="pg-sound-list">
              <?php foreach ($sounds as $k=>$lab): ?>
                <button type="button" class="pg-list-item <?= $clickSound===$k?'active':'' ?>" data-sound="<?= $k ?>">
                  <span><?= $lab ?></span>
                  <?php if ($k !== 'none'): ?><span class="play">▶</span><?php endif; ?>
                </button>
              <?php endforeach; ?>
            </div>
            <button type="button" class="pg-save" id="pg-sound-save">✎ Save Click Sound</button>
          </div>
        </div>

        <!-- Typewriter modal -->
        <div class="pg-modal" id="pg-tw-modal">
          <div class="pg-box">
            <button type="button" class="pg-x" data-pg-close>&times;</button>
            <h3>Manage Typewriter</h3>
            <button type="button" class="pg-green <?= $typewriterOn?'':'off' ?>" id="pg-tw-toggle"><?= $typewriterOn ? 'Disable Typewriter' : 'Enable Typewriter' ?></button>
            <div class="pg-row">
              <input class="pg-input" id="pg-tw-new" placeholder="Enter text" />
              <button type="button" class="btn-purple px-3 h-[42px]" id="pg-tw-add">+</button>
            </div>
            <div class="pg-lab mb-1">My Texts</div>
            <div id="pg-tw-list" class="mb-3">
              <?php foreach ($typewriterTexts as $i=>$t): ?>
                <div class="pg-list-item pg-tw-item" data-i="<?= (int)$i ?>">
                  <span class="pg-tw-grip">⠿</span>
                  <span class="pg-tw-text"><?= htmlspecialchars((string)$t) ?></span>
                  <span class="pg-tw-actions">
                    <button type="button" class="pg-tw-edit" data-i="<?= (int)$i ?>" aria-label="Edit text">✎</button>
                    <button type="button" class="pg-tw-del" data-i="<?= (int)$i ?>" aria-label="Delete text">×</button>
                  </span>
                </div>
              <?php endforeach; ?>
            </div>
            <div class="pg-lab mb-1">Typewriter Speed</div>
            <input type="range" class="pg-range" id="pg-m-tw-speed" min="10" max="100" value="<?= $twSpeed ?>" />
            <div class="pg-range-marks mb-3"><span>Slow</span><span>Fast</span></div>
            <div class="pg-lab mb-1">Typewriter Delete Speed</div>
            <input type="range" class="pg-range" id="pg-m-tw-del" min="10" max="100" value="<?= $twDelSpeed ?>" />
            <div class="pg-range-marks"><span>Slow</span><span>Fast</span></div>
            <button type="button" class="pg-save" id="pg-tw-save">Save Changes</button>
          </div>
        </div>

        <script>
        (function(){
          const open = id => document.getElementById(id)?.classList.add('open');
          const close = el => (el.closest?.('.pg-modal')||el).classList?.remove('open');
          document.getElementById('pg-open-enter')?.addEventListener('click', () => open('pg-enter-modal'));
          document.getElementById('pg-open-font')?.addEventListener('click', () => open('pg-font-modal'));
          document.getElementById('pg-open-sound')?.addEventListener('click', () => open('pg-sound-modal'));
          document.getElementById('pg-open-tw')?.addEventListener('click', () => open('pg-tw-modal'));
          document.querySelectorAll('[data-pg-close]').forEach(b => b.addEventListener('click', () => close(b)));
          document.querySelectorAll('.pg-modal').forEach(m => m.addEventListener('click', e => { if (e.target===m) close(m); }));

          // enter save + icon preview
          document.getElementById('pg-enter-save')?.addEventListener('click', () => {
            document.getElementById('pg-enter-text').value = document.getElementById('pg-m-enter-text').value;
            document.getElementById('pg-enter-sub').value = document.getElementById('pg-m-enter-sub').value;
            close(document.getElementById('pg-enter-modal'));
            // submit whole form so file upload posts
            const form = document.getElementById('premium-general-form');
            if (form) {
              if (typeof form.requestSubmit === 'function') form.requestSubmit();
              else form.submit();
            }
          });
          document.getElementById('pg-enter-file')?.addEventListener('change', function () {
            const file = this.files && this.files[0];
            const box = document.getElementById('pg-enter-icon-box');
            if (!file || !box) return;
            document.getElementById('pg-clear-enter-icon').value = '0';
            box.querySelectorAll('img,video,#pg-enter-icon-ph,.pg-ext-badge').forEach(n => n.remove());
            const url = URL.createObjectURL(file);
            const isVid = /^video\//.test(file.type);
            const el = document.createElement(isVid ? 'video' : 'img');
            el.src = url;
            el.className = 'absolute inset-0 w-full h-full object-cover';
            if (isVid) { el.muted = true; el.loop = true; el.autoplay = true; el.playsInline = true; }
            box.insertBefore(el, box.firstChild);
            const ext = (file.name.split('.').pop() || '').toUpperCase();
            if (ext) {
              const b = document.createElement('span');
              b.className = 'absolute top-2 right-10 text-[10px] font-bold px-1.5 py-0.5 rounded bg-black/70 border border-white/10 text-white z-10 pg-ext-badge';
              b.textContent = '.' + ext;
              box.appendChild(b);
            }
          });
          document.getElementById('pg-enter-icon-clear')?.addEventListener('click', function (e) {
            e.preventDefault(); e.stopPropagation();
            document.getElementById('pg-clear-enter-icon').value = '1';
            const box = document.getElementById('pg-enter-icon-box');
            const fi = document.getElementById('pg-enter-file');
            if (fi) fi.value = '';
            box.querySelectorAll('img,video,.pg-ext-badge').forEach(n => n.remove());
            this.remove();
            if (!box.querySelector('#pg-enter-icon-ph')) {
              const ph = document.createElement('span');
              ph.id = 'pg-enter-icon-ph';
              ph.textContent = 'Upload icon (optional)';
              box.appendChild(ph);
            }
          });

          // font
          let pendingFont = document.getElementById('pg-font')?.value || 'Inter';
          document.querySelectorAll('#pg-font-list [data-font]').forEach(btn => {
            btn.addEventListener('click', () => {
              document.querySelectorAll('#pg-font-list [data-font]').forEach(b => b.classList.remove('active'));
              btn.classList.add('active');
              pendingFont = btn.dataset.font;
              const prev = document.getElementById('pg-font-preview');
              if (prev) { prev.textContent = pendingFont; prev.style.fontFamily = pendingFont + ',sans-serif'; }
            });
          });
          document.getElementById('pg-font-remove')?.addEventListener('click', () => {
            const first = document.querySelector('#pg-font-list [data-font]');
            if (first) {
              pendingFont = first.dataset.font;
              document.querySelectorAll('#pg-font-list [data-font]').forEach(b => b.classList.toggle('active', b === first));
              const preview = document.getElementById('pg-font-preview');
              if (preview) { preview.textContent = pendingFont; preview.style.fontFamily = pendingFont + ',sans-serif'; }
            }
          });
          document.getElementById('pg-font-save')?.addEventListener('click', () => {
            document.getElementById('pg-font').value = pendingFont;
            const fs = ['small','normal','large'][parseInt(document.getElementById('pg-m-font-size').value,10)||1];
            const ls = ['compact','normal','extended'][parseInt(document.getElementById('pg-m-letter').value,10)||1];
            document.getElementById('pg-font-size').value = fs;
            document.getElementById('pg-letter').value = ls;
            close(document.getElementById('pg-font-modal'));
          });

          // sound
          let pendingSound = document.getElementById('pg-click')?.value || 'none';
          document.querySelectorAll('#pg-sound-list [data-sound]').forEach(btn => {
            btn.addEventListener('click', () => {
              document.querySelectorAll('#pg-sound-list [data-sound]').forEach(b => b.classList.remove('active'));
              btn.classList.add('active');
              pendingSound = btn.dataset.sound;
            });
          });
          document.getElementById('pg-sound-save')?.addEventListener('click', () => {
            document.getElementById('pg-click').value = pendingSound;
            close(document.getElementById('pg-sound-modal'));
          });

          // typewriter
          let twTexts = [];
          try { twTexts = JSON.parse(document.getElementById('pg-tw-texts')?.value || '[]'); } catch(e) { twTexts = []; }
          if (!Array.isArray(twTexts)) twTexts = [];
          let twOn = document.getElementById('pg-tw-on')?.value === '1';
          function renderTw() {
            const list = document.getElementById('pg-tw-list');
            if (!list) return;
            list.replaceChildren();
            twTexts.forEach((value, index) => {
              const row = document.createElement('div');
              row.className = 'pg-list-item pg-tw-item';
              const grip = document.createElement('span'); grip.className = 'pg-tw-grip'; grip.textContent = '⠿';
              const label = document.createElement('span'); label.className = 'pg-tw-text'; label.textContent = String(value);
              const actions = document.createElement('span'); actions.className = 'pg-tw-actions';
              const edit = document.createElement('button'); edit.type = 'button'; edit.className = 'pg-tw-edit'; edit.textContent = '✎'; edit.setAttribute('aria-label','Edit text');
              edit.addEventListener('click', () => {
                const updated = window.prompt('Edit text', String(twTexts[index]));
                if (updated !== null && updated.trim()) { twTexts[index] = updated.trim(); renderTw(); }
              });
              const remove = document.createElement('button'); remove.type = 'button'; remove.className = 'pg-tw-del'; remove.textContent = '×'; remove.setAttribute('aria-label','Delete text');
              remove.addEventListener('click', () => { twTexts.splice(index, 1); renderTw(); });
              actions.append(edit, remove); row.append(grip, label, actions); list.appendChild(row);
            });
          }
          renderTw();
          document.getElementById('pg-tw-toggle')?.addEventListener('click', function(){
            twOn = !twOn;
            this.textContent = twOn ? 'Disable Typewriter' : 'Enable Typewriter';
            this.classList.toggle('off', !twOn);
          });
          document.getElementById('pg-tw-add')?.addEventListener('click', () => {
            const v = (document.getElementById('pg-tw-new').value||'').trim();
            if (!v) return;
            twTexts.push(v);
            document.getElementById('pg-tw-new').value = '';
            renderTw();
          });
          document.getElementById('pg-tw-save')?.addEventListener('click', () => {
            document.getElementById('pg-tw-on').value = twOn ? '1' : '0';
            document.getElementById('pg-tw-texts').value = JSON.stringify(twTexts);
            document.getElementById('pg-tw-speed').value = document.getElementById('pg-m-tw-speed').value;
            document.getElementById('pg-tw-del').value = document.getElementById('pg-m-tw-del').value;
            close(document.getElementById('pg-tw-modal'));
          });
        })();
        </script>
        <?php endif; ?>

      <?php /* ===================== TEMPLATES ===================== */ ?>
      <?php elseif ($tab === 'templates'): ?>
        <h1 class="text-[18px] font-semibold text-white mb-1">📦 Discover the perfect Template for your Profile</h1>
        <p class="text-[13px] text-zinc-500 mb-5">Browse community-created templates, or design your own.</p>
        <div class="flex flex-wrap gap-2 mb-5 text-[12px]">
          <?php foreach (['Template Library','Favorite Templates','Last Used Templates','My Uploads'] as $i=>$lab): ?>
            <span class="px-3 py-1.5 rounded-lg <?= $i===0?'bg-purple-600/30 text-purple-200 border border-purple-500/30':'bg-[#15151b] text-zinc-400 border border-[#26262e]' ?>"><?= $lab ?></span>
          <?php endforeach; ?>
          <button class="btn-purple ml-auto text-[12px]">+ Create Template</button>
        </div>
        <div class="grid sm:grid-cols-2 xl:grid-cols-4 gap-3">
          <?php
          $tpls = [
            ['free cool dark bio','@cisek','201,853','free · bio · dark'],
            ['Best 4K bio v2','@cisek','198,092','Best4kbio · dark'],
            ['Your name, non premium','@ak213','137,364','anime · nonpremium'],
            ['svart','@yuez','133,341','#black · #idk'],
          ];
          foreach ($tpls as [$title,$author,$uses,$tags]): ?>
            <div class="panel overflow-hidden">
              <div class="h-36 bg-gradient-to-br from-[#1a1025] to-black flex items-center justify-center text-zinc-700 text-xs relative">
                <span class="absolute top-2 right-2 text-yellow-400">★</span>
                Preview
              </div>
              <div class="p-3">
                <div class="text-[13px] font-semibold text-white truncate"><?= $title ?></div>
                <div class="text-[11px] text-zinc-500"><?= $author ?></div>
                <div class="text-[10px] text-zinc-600 mt-1">⏱ <?= $uses ?> uses · Trending</div>
                <div class="flex flex-wrap gap-1 mt-2">
                  <?php foreach (explode(' · ', $tags) as $tg): ?>
                    <span class="text-[9px] px-1.5 py-0.5 rounded bg-[#1a1a22] text-zinc-400"><?= $tg ?></span>
                  <?php endforeach; ?>
                </div>
                <button class="btn-purple w-full mt-3 text-[12px] py-2">Use Template</button>
              </div>
            </div>
          <?php endforeach; ?>
        </div>

      <?php /* ===================== IMAGE HOST ===================== */ ?>
      <?php else: ?>
        <h1 class="text-[20px] font-bold text-white mb-1">Image Host</h1>
        <p class="text-[13px] text-zinc-500 mb-6">Fast and secure file hosting for profile assets.</p>
        <div class="panel p-10 text-center max-w-lg">
          <div class="text-4xl mb-3 opacity-30">🖼️</div>
          <p class="text-[13px] text-zinc-400 mb-4">Upload backgrounds, avatars, audio and custom cursors.</p>
          <button class="btn-purple opacity-60 cursor-not-allowed">Upload coming soon</button>
        </div>
      <?php endif; ?>
    </div>
  </main>
</body>
</html>
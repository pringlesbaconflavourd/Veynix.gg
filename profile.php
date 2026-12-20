<?php
declare(strict_types=1);
require_once __DIR__ . '/db.php';
if (is_file(__DIR__ . '/icons.php')) require_once __DIR__ . '/icons.php';
vaynix_security_headers();


if (!function_exists('vaynix_profile_asset_src')) {
  function vaynix_profile_asset_src(?string $value): ?string {
    $value = trim((string)$value);
    if ($value === '') return null;
    if (preg_match('~^https://~i', $value)) return $value;
    if (preg_match('~^http://~i', $value)) return null;
    $relative = ltrim(str_replace('\\', '/', $value), '/');
    if (str_contains($relative, '..')) return null;
    $scriptDir = rtrim(str_replace('\\', '/', dirname((string)($_SERVER['SCRIPT_NAME'] ?? '/profile.php'))), '/');
    return ($scriptDir !== '' ? $scriptDir : '') . '/' . $relative;
  }
}

if (!function_exists('vaynix_discord_avatar_src')) {
  function vaynix_discord_avatar_src(array $user): ?string {
    $v = trim((string)($user['oauth_avatar'] ?? ''));
    if ($v === '') return null;
    if (preg_match('~^https://~i', $v)) return $v;
    if (preg_match('~^(a_)?[a-f0-9]{32}$~i', $v) && !empty($user['discord_id'])) {
      $ext = strncmp($v, 'a_', 2) === 0 ? 'gif' : 'png';
      return 'https://cdn.discordapp.com/avatars/' . rawurlencode((string)$user['discord_id']) . '/' . $v . '.' . $ext . '?size=256';
    }
    return vaynix_profile_asset_src($v);
  }
}

if (!function_exists('vaynix_last_seen_text')) {
  function vaynix_last_seen_text(array $user): string {
    foreach (['last_seen', 'last_seen_at', 'last_login', 'last_login_at', 'last_active', 'last_active_at', 'last_activity'] as $k) {
      if (empty($user[$k])) continue;
      $v = $user[$k];
      $t = is_numeric($v) ? (int)$v : (int)strtotime((string)$v);
      if ($t <= 0) continue;
      if ($t > 20000000000) $t = intdiv($t, 1000);
      $d = max(0, time() - $t);
      if ($d < 60) return 'last seen just now';
      foreach ([[31536000, 'year'], [2592000, 'month'], [86400, 'day'], [3600, 'hour'], [60, 'minute']] as [$s, $n]) {
        if ($d >= $s) {
          $c = intdiv($d, $s);
          return 'last seen ' . $c . ' ' . $n . ($c === 1 ? '' : 's') . ' ago';
        }
      }
    }
    return 'last seen recently';
  }
}

if (!function_exists('social_btn_html')) {
  function social_btn_html(string $platform, string $url): string {
    $p = strtolower($platform);
    $glow = '#ffffff';
    if ($p === 'instagram') {
      $glow = '#f0407f';
      $icon = '<svg width="30" height="30" viewBox="0 0 24 24" fill="none"><rect x="0.5" y="0.5" width="23" height="23" rx="7" fill="#ef3f7e"/><rect x="5" y="5" width="14" height="14" rx="4.2" stroke="#fff" stroke-width="1.8"/><circle cx="12" cy="12" r="3.3" stroke="#fff" stroke-width="1.8"/><circle cx="16.2" cy="7.8" r="1" fill="#fff"/></svg>';
    } elseif ($p === 'kick') {
      $glow = '#53fc18';
      $icon = '<svg width="28" height="28" viewBox="0 0 24 24"><path fill="#53FC18" d="M1.333 0h8v5.333H12V2.667h2.667V0h8v8H20v2.667h-2.667v2.666H20V16h2.667v8h-8v-2.667H12v-2.666H9.333V24h-8Z"/></svg>';
    } elseif (function_exists('vaynix_social_icon')) {
      $icon = vaynix_social_icon($p, 26);
    } else {
      $icon = '<span style="font-size:14px;font-weight:700">' . htmlspecialchars(strtoupper(substr($p, 0, 2))) . '</span>';
    }
    return '<a class="sbtn" style="--glow:' . $glow . '" href="' . htmlspecialchars($url, ENT_QUOTES, 'UTF-8') . '" target="_blank" rel="noopener noreferrer" title="' . htmlspecialchars($p, ENT_QUOTES, 'UTF-8') . '">' . $icon . '</a>';
  }
}


$brand = vaynix_cfg('app.brand') ?: 'vaynix.gg';
$username = preg_replace('/[^a-z0-9._-]/i', '', strtolower(trim((string)($_GET['u'] ?? ''))));
if ($username === '') { header('Location: index.php'); exit; }

$user = vaynix_user_by_username($username);
$missing = !$user;

if (!$missing) {
  $pdo = vaynix_pdo();
  if ($pdo && function_exists('vaynix_ensure_oauth_columns')) vaynix_ensure_oauth_columns($pdo);
  $uid = (int)$user['id'];
  $user = vaynix_user_by_id($uid) ?: $user;
  $profile = vaynix_get_profile($uid);
  $links = array_values(array_filter(vaynix_get_links($uid), fn($l) => (int)($l['visible'] ?? 1) === 1));
  if (function_exists('vaynix_record_profile_view')) {
    vaynix_record_profile_view($uid, $_SERVER['HTTP_REFERER'] ?? null);
  }
  $user = vaynix_user_by_id($uid) ?: $user;

  $views       = (int)($user['profile_views'] ?? 0);
  $display     = trim((string)($profile['display_name'] ?: $user['username']));
  $desc        = trim((string)($profile['description'] ?? ''));
  $location    = trim((string)($profile['location'] ?? ''));
  $accent      = $profile['accent_color'] ?: '#a855f7';
  $bgColor     = $profile['bg_color'] ?: '#0b0614';
  $textColor   = $profile['text_color'] ?: '#ffffff';
  $hideViews   = (int)($profile['hide_views'] ?? 0) === 1;
  $volumeOn    = (int)($profile['volume_control'] ?? 1) === 1;
  $animated    = (int)($profile['animated_title'] ?? 1) === 1;
  $enterText   = (string)($profile['enter_text'] ?: 'enter');
  $enterSub    = (string)($profile['enter_subtitle'] ?: ('Welcome to my ' . $brand));
  $avatar      = vaynix_profile_asset_src((string)($profile['avatar_path'] ?? ''));
  $bgPath      = vaynix_profile_asset_src((string)($profile['bg_path'] ?? ''));
  $bgIsVideo   = $bgPath && preg_match('~\.(mp4|webm|ogv|mov)(?:[?#].*)?$~i', $bgPath);
  $opacity     = max(20, min(100, (int)($profile['opacity'] ?? 100)));
  $blur        = max(0, min(80, (int)($profile['blur_px'] ?? 0)));

  $extra = function_exists('vaynix_profile_extra') ? vaynix_profile_extra($profile) : [];
  if (!is_array($extra)) $extra = [];

  // Enter screen icon (premium) — falls back to avatar
  $enterIcon = vaynix_profile_asset_src((string)($extra['enter_icon'] ?? ''));
  $enterIconIsVideo = $enterIcon && preg_match('~\.(mp4|webm|mov)(?:[?#].*)?$~i', $enterIcon);

  // Fonts (premium + customize)
  $fontAllow = [
    'Inter','Roboto','Poppins','Montserrat','Nunito','Lato','Raleway','Oswald',
    'Playfair Display','Lilita One','Orbitron','Space Grotesk','Satoshi','Fira Code',
    'JetBrains Mono','Array','Velocity','Outfit','Silkscreen',
  ];
  $profileFont = (string)($extra['profile_font'] ?? 'Inter');
  if (!in_array($profileFont, $fontAllow, true)) $profileFont = 'Inter';
  $qf = trim((string)($_GET['font'] ?? ''));
  if ($qf !== '' && in_array($qf, $fontAllow, true)) $profileFont = $qf;

  // Animation from premium general (profile.animation column) or extra
  $animAllow = ['none', 'fade', 'pop', 'unfold', 'slide'];
  $anim = strtolower(trim((string)($profile['animation'] ?? '')));
  if ($anim === '' || !in_array($anim, $animAllow, true)) {
    foreach (['profile_animation', 'entrance_animation', 'page_animation', 'animation'] as $ak) {
      $cand = strtolower(trim((string)($extra[$ak] ?? '')));
      if ($cand !== '' && in_array($cand, $animAllow, true)) { $anim = $cand; break; }
    }
  }
  if ($anim === '' || !in_array($anim, $animAllow, true)) $anim = 'fade';
  $qa = strtolower(trim((string)($_GET['anim'] ?? '')));
  if ($qa !== '' && in_array($qa, $animAllow, true)) $anim = $qa;

  // Cursor effect (premium)
  $cursorFx = strtolower(trim((string)($profile['cursor_effect'] ?? ($extra['cursor_effect'] ?? 'none'))));
  $cursorColor = (string)($profile['cursor_color'] ?? ($extra['cursor_color'] ?? '#832cbf'));
  if (!preg_match('/^#[0-9a-fA-F]{3,8}$/', $cursorColor)) $cursorColor = '#832cbf';
  $customCursor = trim((string)($extra['custom_cursor_url'] ?? ''));

  // Click sound
  $clickSound = strtolower(trim((string)($extra['click_sound'] ?? 'none')));

  // Typewriter (premium)
  $typewriterOn = !empty($extra['typewriter_enabled']);
  $typewriterTexts = $extra['typewriter_texts'] ?? [];
  if (is_string($typewriterTexts)) {
    $decoded = json_decode($typewriterTexts, true);
    $typewriterTexts = is_array($decoded) ? $decoded : ($typewriterTexts !== '' ? [$typewriterTexts] : []);
  }
  if (!is_array($typewriterTexts)) $typewriterTexts = [];
  $typewriterTexts = array_values(array_filter(array_map('strval', $typewriterTexts)));
  $twSpeed = max(10, min(100, (int)($extra['typewriter_speed'] ?? 50)));
  $twDelSpeed = max(10, min(100, (int)($extra['typewriter_delete_speed'] ?? 70)));

  // Parallax
  $parallax = !isset($extra['parallax_animation']) || !empty($extra['parallax_animation']);

  $avatarRing = in_array((string)($extra['avatar_ring'] ?? 'purple'), ['none','purple','rainbow','gold','fire','ice'], true)
    ? (string)($extra['avatar_ring'] ?? 'purple') : 'purple';

  $discordAvatarSrc = function_exists('vaynix_discord_avatar_src')
    ? vaynix_discord_avatar_src($user)
    : null;
  if (!$discordAvatarSrc) {
    $ov = trim((string)($user['oauth_avatar'] ?? ''));
    if (preg_match('~^https://~i', $ov)) $discordAvatarSrc = $ov;
    elseif (preg_match('~^(a_)?[a-f0-9]{32}$~i', $ov) && !empty($user['discord_id'])) {
      $ext = strncmp($ov, 'a_', 2) === 0 ? 'gif' : 'png';
      $discordAvatarSrc = 'https://cdn.discordapp.com/avatars/' . rawurlencode((string)$user['discord_id']) . '/' . $ov . '.' . $ext . '?size=256';
    }
  }
  $useDiscordAvatar = !empty($extra['use_discord_avatar']) && $discordAvatarSrc;
  $discordDecorationUrl = '';
  if (!empty($extra['discord_avatar_decoration']) && !empty($extra['discord_avatar_decoration_url'])) {
    $candidateDecoration = (string)$extra['discord_avatar_decoration_url'];
    if (preg_match('~^https://cdn\.discordapp\.com/avatar-decoration-presets/[a-zA-Z0-9_./-]+\.png(?:\?.*)?$~', $candidateDecoration)) {
      $discordDecorationUrl = $candidateDecoration;
    }
  }
  if ($useDiscordAvatar) $avatar = $discordAvatarSrc;
  if (!$avatar && $discordAvatarSrc) $avatar = $discordAvatarSrc;

  $audioUrl      = (string)(vaynix_profile_asset_src((string)($extra['audio_url'] ?? '')) ?? '');
  $audioTitle    = (string)($extra['audio_title'] ?? 'Soundtrack');
  $showBadges    = $extra['badges'] ?? ['million'=>true,'verified'=>true,'premium'=>true,'gifter'=>true];
  if (!is_array($showBadges)) $showBadges = [];
  $badgeColor    = !empty($extra['monochrome_badges']) ? (string)($extra['badge_color'] ?? '#ffffff') : '#ffffff';

  $discordLinked = !empty($user['discord_id']);
  $presenceName  = $discordLinked && !empty($user['discord_username'])
    ? (string)$user['discord_username']
    : (string)($profile['display_name'] ?: $user['username']);
  $presenceAvatar = null;
  if ($discordLinked && $discordAvatarSrc) $presenceAvatar = $discordAvatarSrc;
  elseif ($avatar) $presenceAvatar = $avatar;

  $presenceStatus = (string)($extra['discord_status'] ?? 'dnd');
  $presenceText = trim((string)($extra['discord_activity'] ?? ''));
  if ($presenceText === '') $presenceText = trim((string)($extra['discord_idle_text'] ?? ''));
  $presenceLast = false;
  if ($presenceText === '') {
    if ($presenceStatus === 'offline') {
      $presenceText = function_exists('vaynix_last_seen_text') ? vaynix_last_seen_text($user) : 'last seen recently';
      $presenceLast = true;
    } else {
      $presenceText = match ($presenceStatus) {
        'dnd' => 'Do Not Disturb', 'idle' => 'Idle', default => 'Online',
      };
    }
  }
  $presenceDot = match ($presenceStatus) {
    'online' => '#23a559', 'idle' => '#f0b232', 'offline' => '#80848e', default => '#f23f43',
  };

  $layout = strtolower((string)($profile['layout'] ?? 'simplistic'));
  $bgEffect = (string)($extra['background_effect'] ?? 'none');
  $usernameEffect = (string)($extra['username_effect'] ?? 'none');
  $profileWidget = (string)($extra['profile_widget'] ?? 'discord');
}

$googleFonts = [
  'Inter'=>'Inter:wght@400;500;600;700;800',
  'Roboto'=>'Roboto:wght@400;500;700',
  'Poppins'=>'Poppins:wght@400;500;600;700',
  'Montserrat'=>'Montserrat:wght@400;500;600;700',
  'Nunito'=>'Nunito:wght@400;500;700',
  'Lato'=>'Lato:wght@400;700',
  'Raleway'=>'Raleway:wght@400;500;700',
  'Oswald'=>'Oswald:wght@400;500;700',
  'Playfair Display'=>'Playfair+Display:wght@400;700',
  'Lilita One'=>'Lilita+One',
  'Orbitron'=>'Orbitron:wght@400;500;700',
  'Space Grotesk'=>'Space+Grotesk:wght@400;500;700',
  'Fira Code'=>'Fira+Code:wght@400;500;700',
  'JetBrains Mono'=>'JetBrains+Mono:wght@400;500;700',
  'Outfit'=>'Outfit:wght@400;500;700',
  'Silkscreen'=>'Silkscreen:wght@400;700',
];
$fontQuery = $googleFonts[$profileFont ?? 'Inter'] ?? $googleFonts['Inter'];
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title><?= $missing ? 'Not found' : htmlspecialchars(($profile['meta_title'] ?? '') ?: '@'.$user['username'].' | '.$brand) ?></title>
<?php if (!$missing): ?>
<meta name="description" content="<?= htmlspecialchars((string)($profile['meta_description'] ?? $desc)) ?>" />
<?php if (!empty($extra['meta_image'])): ?><meta property="og:image" content="<?= htmlspecialchars(vaynix_profile_asset_src((string)$extra['meta_image']) ?: '') ?>" /><?php endif; ?>
<?php if (!empty($extra['meta_favicon'])): ?><link rel="icon" href="<?= htmlspecialchars(vaynix_profile_asset_src((string)$extra['meta_favicon']) ?: '') ?>" /><?php endif; ?>
<?php endif; ?>
<link href="https://fonts.googleapis.com/css2?family=<?= htmlspecialchars($fontQuery) ?>&display=swap" rel="stylesheet" />
<style>
*{box-sizing:border-box;margin:0;padding:0}
html,body{min-height:100%;background:#050308;color:#fff;font-family:"<?= htmlspecialchars($profileFont ?? 'Inter', ENT_QUOTES, 'UTF-8') ?>",system-ui,sans-serif;-webkit-font-smoothing:antialiased}
button{font-family:inherit}

/* ENTER SCREEN */
#enter{position:fixed;inset:0;z-index:200;display:flex;align-items:center;justify-content:center;cursor:pointer;background:#0a0612;transition:opacity .75s cubic-bezier(.22,1,.36,1),visibility .75s,transform .75s,filter .75s}
#enter.go{opacity:0;visibility:hidden;pointer-events:none;transform:scale(1.05);filter:blur(10px)}
#enter .blur{position:absolute;inset:-50px;background:radial-gradient(ellipse 70% 55% at 50% 42%,rgba(124,58,237,.55),transparent 60%),#0a0612;filter:blur(40px)}
#enter .box{position:relative;z-index:2;text-align:center;animation:enterIn .9s cubic-bezier(.22,1,.36,1) both}
#enter .av{width:72px;height:72px;border-radius:50%;margin:0 auto 18px;overflow:hidden;border:2px solid rgba(255,255,255,.12);box-shadow:0 0 48px rgba(139,92,246,.5);background:#1a1025;display:flex;align-items:center;justify-content:center;font-size:28px;font-weight:800;color:#c4b5fd;position:relative}
#enter .av img,#enter .av video{position:absolute;inset:0;width:100%;height:100%;object-fit:cover}
#enter h2{font-size:30px;font-weight:700;letter-spacing:-.02em;text-shadow:0 0 40px rgba(167,139,250,.45)}
#enter p{margin-top:8px;font-size:13.5px;color:rgba(255,255,255,.48)}
@keyframes enterIn{from{opacity:0;transform:translateY(14px) scale(.96)}to{opacity:1;transform:none}}

.stage{min-height:100vh;position:relative;display:flex;align-items:flex-start;justify-content:center;padding:46px 16px 90px;opacity:0;transition:opacity .9s cubic-bezier(.22,1,.36,1)}
.stage.on{opacity:1}
.bg{position:absolute;inset:0;background-size:cover;background-position:center;filter:blur(<?= (int)($blur ?? 0) ?>px) saturate(1.12)}
.bg-upload{position:absolute;inset:-2px;width:calc(100% + 4px);height:calc(100% + 4px);object-fit:cover;filter:blur(<?= (int)($blur ?? 0) ?>px) saturate(1.12);z-index:1;pointer-events:none}
.shade{position:absolute;inset:0;z-index:1;pointer-events:none;background:radial-gradient(ellipse 75% 60% at 50% 40%,rgba(30,8,60,.18),rgba(10,3,24,.38) 70%,rgba(6,2,16,.6))}
.glow{position:absolute;z-index:2;inset:0;pointer-events:none;background:radial-gradient(ellipse 50% 40% at 50% 28%,rgba(168,85,247,.18),transparent 70%)}
.effect-aurora{background:linear-gradient(120deg,transparent 20%,rgba(34,211,238,.12),rgba(168,85,247,.18),transparent 80%);animation:aurora 12s ease-in-out infinite alternate}
.effect-plasma{background:radial-gradient(circle at 20% 30%,#a855f733,transparent 35%),radial-gradient(circle at 80% 70%,#06b6d433,transparent 35%);animation:aurora 8s ease-in-out infinite alternate}
.effect-snowflakes:before{content:"❄   ❅      ❄       ❆     ❄";position:absolute;inset:0;color:#fff8;font-size:28px;letter-spacing:35px;line-height:110px;animation:fall 12s linear infinite}
@keyframes aurora{to{transform:translateX(5%) scale(1.08);filter:hue-rotate(35deg)}}
@keyframes fall{to{background-position:0 100px}}
.parts{position:absolute;z-index:3;inset:0;overflow:hidden;pointer-events:none}
.parts i{position:absolute;bottom:-8px;border-radius:50%;background:rgba(255,220,255,.75);box-shadow:0 0 10px rgba(220,180,255,.8);animation:up linear infinite}
@keyframes up{0%{transform:translate3d(0,0,0) scale(.4);opacity:0}12%{opacity:.9}100%{transform:translate3d(0,-110vh,0) scale(1);opacity:0}}

.vol{position:fixed;top:18px;left:12px;z-index:30;display:flex;align-items:center;height:48px;width:48px;padding:0 0 0 13px;border-radius:12px;background:rgba(118,112,128,.34);border:1px solid rgba(255,255,255,.1);backdrop-filter:blur(14px);overflow:hidden;cursor:pointer;transition:width .5s cubic-bezier(.22,1,.36,1)}
.vol:hover,.vol.open,.vol.dragging{width:128px}
.vol-btn{background:none;border:none;color:#fff;cursor:pointer;padding:0;width:22px;height:22px;display:flex;align-items:center;justify-content:center;flex-shrink:0}
.vol-track{position:relative;width:0;margin-left:0;height:6px;border-radius:99px;background:rgba(255,255,255,.28);cursor:pointer;opacity:0;transition:width .5s,margin .5s,opacity .3s}
.vol:hover .vol-track,.vol.open .vol-track,.vol.dragging .vol-track{width:70px;margin-left:10px;opacity:1}
.vol-fill{position:absolute;left:0;top:0;bottom:0;width:70%;border-radius:99px;background:#fff}
.vol-thumb{position:absolute;top:50%;width:12px;height:12px;border-radius:50%;background:#fff;transform:translate(-50%,-50%) scale(0);left:70%}
.vol-track:hover .vol-thumb,.vol.dragging .vol-thumb{transform:translate(-50%,-50%) scale(1)}
.views{position:fixed;left:12px;bottom:10px;z-index:30;display:flex;align-items:center;gap:6px;height:34px;padding:0 11px;border-radius:9px;background:rgba(18,10,30,.5);border:1px solid rgba(255,255,255,.3);backdrop-filter:blur(12px);font-size:12.5px;color:#fff;font-weight:700}

.wrap{position:relative;z-index:5;width:100%;max-width:540px;text-align:center;display:flex;flex-direction:column;align-items:center}
.avatar{width:104px;height:104px;margin:0 auto 14px;border-radius:24px;padding:3px;position:relative;z-index:2;background:linear-gradient(145deg,rgba(255,255,255,.55),rgba(168,85,247,.8),rgba(88,28,135,.9));box-shadow:0 0 40px rgba(168,85,247,.55);transition:transform .55s cubic-bezier(.34,1.56,.64,1)}
.avatar:hover{transform:scale(1.045)}
.avatar.decorated{width:94px;height:94px;border-radius:50%}
.avatar.ring-none{background:transparent;box-shadow:none}
.avatar.ring-rainbow{background:conic-gradient(red,orange,yellow,lime,cyan,blue,magenta,red)}
.avatar.ring-gold{background:linear-gradient(135deg,#fff1a8,#b7791f,#fff0a0)}
.avatar.ring-fire{background:conic-gradient(#ffef9f,#ff4d00,#8b0000,#ff9b00,#ffef9f)}
.avatar.ring-ice{background:conic-gradient(#fff,#6ee7ff,#2563eb,#dbeafe,#fff)}
.avatar-inner{position:relative;width:100%;height:100%;border-radius:21px;overflow:visible;background:#120a1c}
.avatar.decorated .avatar-inner{border-radius:50%}
.avatar img:not(.discord-decoration){position:absolute;inset:0;width:100%;height:100%;object-fit:cover;border-radius:21px}
.avatar.decorated img:not(.discord-decoration){border-radius:50%}
.avatar .ph{width:100%;height:100%;border-radius:21px;display:flex;align-items:center;justify-content:center;font-size:34px;font-weight:800;color:#d8b4fe;background:radial-gradient(circle at 30% 30%,#3b1d63,#120a1c)}
.avatar .discord-decoration{position:absolute;inset:-10%;z-index:4;width:120%;height:120%;object-fit:contain;pointer-events:none}
.name{font-size:34px;font-weight:700;letter-spacing:-.01em;line-height:1.15;text-shadow:0 0 24px rgba(255,255,255,.2)}
.caret{display:inline-block;width:2px;height:.82em;background:currentColor;margin-left:2px;vertical-align:-2px;animation:blink 1.05s step-end infinite}
@keyframes blink{50%{opacity:0}}
.name.username-effect-rainbow #nm{background:linear-gradient(90deg,#f0f,#0ff,#ff0,#f0f);background-size:250% auto;color:transparent;background-clip:text;-webkit-background-clip:text;animation:rainbowText 4s linear infinite}
@keyframes rainbowText{to{background-position:250% center}}
.glow-username #nm{text-shadow:0 0 12px var(--profile-accent,#a855f7),0 0 26px var(--profile-accent,#a855f7)}
.badges{display:flex;justify-content:center;gap:2px;margin-top:6px;flex-wrap:wrap}
.badge{position:relative;width:19px;height:19px;display:flex;align-items:center;justify-content:center;color:#fff;transition:transform .4s}
.badge:hover{transform:translateY(-3px) scale(1.18)}
.badge svg{width:18px;height:18px;filter:drop-shadow(0 0 4px rgba(255,255,255,.5))}
.badge .tip{position:absolute;left:50%;bottom:calc(100% + 12px);transform:translateX(-50%) translateY(8px) scale(.74);padding:6px 14px;border-radius:12px;background:rgba(22,14,36,.84);backdrop-filter:blur(10px);border:1px solid rgba(255,255,255,.07);color:#fff;font-size:13px;font-weight:700;white-space:nowrap;opacity:0;visibility:hidden;transition:.2s;z-index:40}
.badge:hover .tip{opacity:1;visibility:visible;transform:translateX(-50%) translateY(0) scale(.85)}
.bio{margin-top:16px;font-size:15px;font-weight:600;color:#fff;line-height:1.4;max-width:440px}
.loc{margin-top:11px;font-size:13px;color:rgba(255,255,255,.88);display:inline-flex;align-items:center;gap:5px;font-weight:600}
.presence{display:inline-flex;align-items:center;gap:8px;margin-top:18px;padding:8px 20px 8px 8px;border-radius:20px;background:rgba(255,255,255,calc(.085 * var(--glass,1)));border:1px solid rgba(255,255,255,.08);backdrop-filter:blur(14px);text-align:left;box-shadow:0 8px 30px rgba(0,0,0,.18);transition:transform .45s}
.presence:hover{transform:translateY(-3px)}
.pav{width:58px;height:58px;border-radius:50%;position:relative;flex-shrink:0;padding:1.5px;background:conic-gradient(from 200deg,#c084fc,#7c3aed,#2e1065,#a855f7)}
.pav-inner{position:relative;width:100%;height:100%;border-radius:50%;overflow:hidden;background:#12081d;display:flex;align-items:center;justify-content:center;font-size:18px;font-weight:800;color:#e9d5ff}
.pav img{position:absolute;inset:0;width:100%;height:100%;object-fit:cover}
.pdot{position:absolute;right:0;bottom:0;width:15px;height:15px;border-radius:50%;background:#f23f43;border:2.5px solid #261a36;z-index:2}
.pname{font-size:16px;font-weight:700;color:#fff}
.pstatus{font-size:12.5px;font-weight:600;color:rgba(255,255,255,.72);margin-top:3px}
.socials{display:flex;justify-content:center;flex-wrap:wrap;gap:8px;margin-top:24px}
.sbtn{width:30px;height:30px;display:flex;align-items:center;justify-content:center;background:transparent;border:none;text-decoration:none;transition:transform .4s}
.sbtn:hover{transform:translateY(-4px) scale(1.16)}
.player{margin:20px auto 0;width:min(454px,100%);height:78px;padding:0 14px 0 13px;border-radius:18px;background:rgba(22,10,40,calc(.36 * var(--glass,1)));border:1px solid rgba(255,255,255,.2);backdrop-filter:blur(16px);display:flex;align-items:center;gap:12px;box-shadow:0 8px 28px rgba(0,0,0,.25)}
.pic{width:52px;height:52px;border-radius:9px;flex-shrink:0;background:rgba(255,255,255,.2);display:flex;align-items:center;justify-content:center}
.pmeta{flex:1;min-width:0;text-align:left}
.ptitle{font-size:14.5px;font-weight:700;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.prow{display:flex;align-items:center;gap:9px;margin-top:3px}
.ptc,.ptd{font-size:12px;font-weight:600;min-width:28px}
.pseek{flex:1;height:20px;display:flex;align-items:center;cursor:pointer}
.pline{position:relative;width:100%;height:2px;border-radius:99px;background:rgba(255,255,255,.4)}
.pline i{position:absolute;left:0;top:0;bottom:0;width:0;background:#fff;border-radius:99px}
.pctrl{display:flex;align-items:center;margin-left:2px}
.pctrl button{width:28px;height:28px;display:flex;align-items:center;justify-content:center;background:none;border:none;border-radius:9px;color:#fff;cursor:pointer;opacity:.85}
audio{display:none}
.nf{min-height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;padding:24px}
.nf h1{font-size:22px;margin-top:8px}
.nf p{color:#71717a;margin-top:8px;font-size:14px}
.nf a{margin-top:20px;padding:10px 20px;border-radius:12px;background:#7c3aed;color:#fff;text-decoration:none;font-weight:600;font-size:13px}

.wrap>*:nth-child(1){--i:0}.wrap>*:nth-child(2){--i:1}.wrap>*:nth-child(3){--i:2}.wrap>*:nth-child(4){--i:3}
.wrap>*:nth-child(5){--i:4}.wrap>*:nth-child(6){--i:5}.wrap>*:nth-child(7){--i:6}.wrap>*:nth-child(8){--i:7}.wrap>*:nth-child(9){--i:8}
.stage.on .wrap[class*="anim-"]>*{animation-duration:var(--dur,.9s);animation-timing-function:var(--ease,cubic-bezier(.22,1,.36,1));animation-delay:calc(var(--i,0) * 90ms + 120ms);animation-fill-mode:backwards}
.stage.on .anim-fade>*{animation-name:a-fade;--dur:1.1s}
.stage.on .anim-pop>*{animation-name:a-pop;--dur:.8s;--ease:cubic-bezier(.34,1.56,.64,1)}
.stage.on .anim-unfold>*{animation-name:a-unfold;--dur:1s;transform-origin:50% 0}
.stage.on .anim-slide>*{animation-name:a-slide;--dur:.9s}
@keyframes a-fade{from{opacity:0;transform:translate3d(0,8px,0)}to{opacity:1;transform:none}}
@keyframes a-pop{0%{opacity:0;transform:scale(.5)}55%{opacity:1}100%{opacity:1;transform:scale(1)}}
@keyframes a-unfold{from{opacity:0;transform:perspective(800px) rotateX(-88deg) scaleY(.4)}60%{opacity:1}to{opacity:1;transform:perspective(800px) rotateX(0) scaleY(1)}}
@keyframes a-slide{from{opacity:0;transform:translate3d(0,28px,0)}to{opacity:1;transform:none}}

/* cursor particles */
.cursor-fx{position:fixed;pointer-events:none;z-index:9999;border-radius:50%;width:6px;height:6px;background:var(--cursor-fx-color,#832cbf);box-shadow:0 0 8px var(--cursor-fx-color,#832cbf);opacity:.85;transition:opacity .4s,transform .4s}

@media(max-width:600px){.stage{padding:36px 18px 70px}.name{font-size:30px}.avatar{width:96px;height:96px}}
@media(prefers-reduced-motion:reduce){.stage.on .wrap[class*="anim-"]>*{animation:none!important}}
</style>
</head>
<body<?= !$missing && $customCursor !== '' ? ' style="cursor:url(\''.htmlspecialchars($customCursor, ENT_QUOTES).'\') 16 16, auto"' : '' ?>>
<?php if ($missing): ?>
<div class="nf">
  <div style="font-size:64px;font-weight:900;color:#1a1a22">404</div>
  <h1>Profile not found</h1>
  <p><?= htmlspecialchars($brand) ?>/<?= htmlspecialchars($username) ?></p>
  <a href="register.php">Claim this username</a>
</div>
<?php else: ?>

<div id="enter" onclick="goIn()">
  <div class="blur"></div>
  <div class="box">
    <div class="av">
      <?php
        $enterSrc = $enterIcon ?: $avatar;
        $enterVid = $enterIcon ? $enterIconIsVideo : false;
      ?>
      <?php if ($enterSrc && $enterVid): ?>
        <video src="<?= htmlspecialchars($enterSrc, ENT_QUOTES) ?>" autoplay muted loop playsinline></video>
      <?php elseif ($enterSrc): ?>
        <img src="<?= htmlspecialchars($enterSrc, ENT_QUOTES) ?>" alt="" referrerpolicy="no-referrer" onerror="this.remove()" />
      <?php else: ?>
        <span><?= htmlspecialchars(strtoupper(substr($user['username'],0,1))) ?></span>
      <?php endif; ?>
    </div>
    <h2><?= htmlspecialchars($enterText) ?></h2>
    <p><?= htmlspecialchars($enterSub) ?></p>
  </div>
</div>

<div class="stage" id="stage" style="color:<?= htmlspecialchars($textColor) ?>;--profile-icon:<?= htmlspecialchars((string)($profile['icon_color'] ?? '#ffffff')) ?>;--effect-color:<?= htmlspecialchars((string)($extra['background_effect_color'] ?? '#a855f7')) ?>;--cursor-fx-color:<?= htmlspecialchars($cursorColor) ?>">
  <div class="bg" style="
    background-color:<?= htmlspecialchars($bgColor) ?>;
    background-image:
      <?php if (!empty($extra['profile_gradient'])): ?>linear-gradient(135deg,<?= htmlspecialchars((string)($extra['gradient_color'] ?? '#a855f7')) ?>66,transparent 65%),<?php endif; ?>
      radial-gradient(ellipse 80% 60% at 50% 28%, <?= htmlspecialchars($accent) ?>99 0%, transparent 55%),
      radial-gradient(ellipse 55% 50% at 18% 75%, #6b21a8cc 0%, transparent 50%),
      radial-gradient(ellipse 50% 40% at 85% 35%, #4c1d95bb 0%, transparent 50%),
      linear-gradient(180deg,#2e1065 0%,#1a0533 40%,#0a0612 100%);
  "></div>
  <?php if ($bgPath && $bgIsVideo): ?><video class="bg-upload" src="<?= htmlspecialchars($bgPath, ENT_QUOTES) ?>" autoplay muted loop playsinline preload="auto" onerror="this.remove()"></video>
  <?php elseif ($bgPath): ?><img class="bg-upload" src="<?= htmlspecialchars($bgPath, ENT_QUOTES) ?>" alt="" onerror="this.remove()" /><?php endif; ?>
  <div class="shade"></div>
  <div class="glow effect-<?= htmlspecialchars($bgEffect) ?>"></div>
  <div class="parts" id="parts"></div>

  <?php if ($volumeOn): ?>
  <div class="vol" id="vol-box">
    <button type="button" class="vol-btn" id="mute-btn" aria-label="Volume">
      <svg id="vol-icon" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" width="22" height="22"><polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/><path d="M15.54 8.46a5 5 0 0 1 0 7.07"/><path d="M19.07 4.93a10 10 0 0 1 0 14.14"/></svg>
    </button>
    <div class="vol-track" id="vol-track"><div class="vol-fill" id="vol-fill"></div><div class="vol-thumb" id="vol-thumb"></div></div>
  </div>
  <?php endif; ?>

  <div class="wrap anim-<?= htmlspecialchars($anim) ?> <?= !empty($extra['glow_username']) ? 'glow-username' : '' ?> <?= !empty($extra['glow_badges']) ? 'glow-badges' : '' ?>" style="--glass:<?= $opacity/100 ?>;--profile-accent:<?= htmlspecialchars($accent) ?>">
    <div class="avatar ring-<?= htmlspecialchars($avatarRing) ?> <?= $discordDecorationUrl ? 'decorated' : '' ?>">
      <div class="avatar-inner">
        <div class="ph"><?= htmlspecialchars(strtoupper(substr($user['username'],0,1))) ?></div>
        <?php if ($avatar): ?><img src="<?= htmlspecialchars($avatar, ENT_QUOTES) ?>" alt="" referrerpolicy="no-referrer" onload="this.previousElementSibling.style.display='none'" onerror="this.remove()" /><?php endif; ?>
        <?php if ($discordDecorationUrl): ?><img class="discord-decoration" src="<?= htmlspecialchars($discordDecorationUrl, ENT_QUOTES) ?>" alt="" referrerpolicy="no-referrer" onerror="this.remove()" /><?php endif; ?>
      </div>
    </div>

    <div class="name username-effect-<?= htmlspecialchars($usernameEffect) ?>">
      <span id="nm"><?= htmlspecialchars($display) ?></span><?php if ($animated && !$typewriterOn): ?><span class="caret"></span><?php endif; ?>
    </div>

    <?php
      $bc = htmlspecialchars($badgeColor);
      $badgeSvg = [
        'million'  => ['The Million', '<svg viewBox="0 0 24 24" fill="none" stroke="'.$bc.'" stroke-width="2"><path d="M18.37 2.63 14 7l-1.59-1.59a2 2 0 0 0-2.82 0L8 7l9 9 1.59-1.59a2 2 0 0 0 0-2.82L17 10l4.37-4.37a2.12 2.12 0 1 0-3-3Z"/><path d="M9 8c-2 3-4 3.5-7 4l8 10c2-1 6-5 6-7"/></svg>'],
        'verified' => ['Verified', '<svg viewBox="0 0 24 24" fill="none" stroke="'.$bc.'" stroke-width="2"><path d="m12 14 4-4"/><path d="M3.34 19a10 10 0 1 1 17.32 0"/></svg>'],
        'premium'  => ['Premium', '<svg viewBox="0 0 24 24" fill="none" stroke="'.$bc.'" stroke-width="2"><path d="M6 3h12l4 6-10 13L2 9Z"/><path d="M11 3 8 9l4 13 4-13-3-6"/><path d="M2 9h20"/></svg>'],
        'gifter'   => ['Gifter', '<svg viewBox="0 0 24 24" fill="none" stroke="'.$bc.'" stroke-width="2"><rect x="3" y="8" width="18" height="4" rx="1"/><path d="M12 8v13"/><path d="M19 12v7a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2v-7"/><path d="M7.5 8a2.5 2.5 0 0 1 0-5A4.8 8 0 0 1 12 8a4.8 8 0 0 1 4.5-5 2.5 2.5 0 0 1 0 5"/></svg>'],
      ];
      $anyBadge = false;
      foreach ($showBadges as $on) { if ($on) { $anyBadge = true; break; } }
    ?>
    <?php if ($anyBadge): ?>
    <div class="badges">
      <?php foreach ($badgeSvg as $key => $meta): if (empty($showBadges[$key])) continue; ?>
      <div class="badge"><span class="tip"><?= htmlspecialchars($meta[0]) ?></span><?= $meta[1] ?></div>
      <?php endforeach; ?>
    </div>
    <?php endif; ?>

    <?php if ($typewriterOn && $typewriterTexts): ?>
      <div class="bio" id="tw-bio"><span id="tw-text"></span><span class="caret" style="height:.7em"></span></div>
    <?php elseif ($desc !== ''): ?>
      <div class="bio"><?= nl2br(htmlspecialchars($desc)) ?><?php if ($animated): ?><span class="caret" style="height:.7em"></span><?php endif; ?></div>
    <?php endif; ?>

    <?php if ($location !== ''): ?>
      <div class="loc">
        <svg width="13" height="13" viewBox="0 0 24 24" fill="currentColor"><path d="M12 2C8.13 2 5 5.13 5 9c0 5.25 7 13 7 13s7-7.75 7-13c0-3.87-3.13-7-7-7zm0 9.5a2.5 2.5 0 010-5 2.5 2.5 0 010 5z"/></svg>
        <?= htmlspecialchars($location) ?>
      </div>
    <?php endif; ?>

    <?php if ($profileWidget === 'discord' && !empty($user['discord_id'])): ?>
    <div class="presence">
      <div class="pav">
        <div class="pav-inner">
          <?= htmlspecialchars(strtoupper(substr($presenceName, 0, 1))) ?>
          <?php if ($presenceAvatar): ?><img src="<?= htmlspecialchars($presenceAvatar, ENT_QUOTES) ?>" alt="" referrerpolicy="no-referrer" onload="this.parentNode.firstChild.textContent=''" onerror="this.remove()" /><?php endif; ?>
        </div>
        <span class="pdot<?= $presenceStatus === 'offline' ? ' off' : '' ?>" style="<?= $presenceStatus === 'offline' ? '' : 'background:'.htmlspecialchars($presenceDot) ?>"></span>
      </div>
      <div>
        <div class="pname"><?= htmlspecialchars($presenceName) ?></div>
        <div class="pstatus<?= $presenceLast ? ' last' : '' ?>"><?= htmlspecialchars($presenceText) ?></div>
      </div>
    </div>
    <?php endif; ?>

    <?php if ($links): ?>
    <div class="socials <?= !empty($extra['glow_socials']) ? 'glow-socials' : '' ?>">
      <?php foreach ($links as $L) echo social_btn_html((string)$L['platform'], (string)$L['url']); ?>
    </div>
    <?php endif; ?>

    <?php if ($audioUrl !== ''): ?>
    <div class="player">
      <div class="pic">
        <svg width="30" height="30" viewBox="0 0 24 24" fill="currentColor" stroke="currentColor" stroke-width="2"><path d="M9 18V5l12-2v13" fill="none"/><circle cx="6" cy="18" r="3"/><circle cx="18" cy="16" r="3"/></svg>
      </div>
      <div class="pmeta">
        <div class="ptitle" id="track"><?= htmlspecialchars($audioTitle) ?></div>
        <div class="prow">
          <span class="ptc" id="tc">0:00</span>
          <div class="pseek" id="seek"><div class="pline"><i id="fill"></i></div></div>
          <span class="ptd" id="td">0:00</span>
          <div class="pctrl">
            <button type="button" id="prev" aria-label="Previous"><svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor"><polygon points="19 20 9 12 19 4 19 20"/><line x1="5" y1="19" x2="5" y2="5" stroke="currentColor" stroke-width="2"/></svg></button>
            <button type="button" id="play" aria-label="Play"><svg id="play-ic" width="19" height="19" viewBox="0 0 24 24" fill="currentColor"><polygon points="6 3 20 12 6 21 6 3"/></svg></button>
            <button type="button" id="next" aria-label="Next"><svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor"><polygon points="5 4 15 12 5 20 5 4"/><line x1="19" y1="5" x2="19" y2="19" stroke="currentColor" stroke-width="2"/></svg></button>
          </div>
        </div>
      </div>
    </div>
    <?php endif; ?>
  </div>

  <?php if (!$hideViews): ?>
  <div class="views"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8S1 12 1 12z"/><circle cx="12" cy="12" r="3"/></svg><?= number_format($views) ?></div>
  <?php endif; ?>
</div>

<audio id="audio" <?= $audioUrl ? 'src="'.htmlspecialchars($audioUrl).'" preload="metadata" loop' : 'preload="none"' ?>></audio>

<script>
const CFG = {
  anim: <?= json_encode($anim) ?>,
  cursorFx: <?= json_encode($cursorFx) ?>,
  cursorColor: <?= json_encode($cursorColor) ?>,
  clickSound: <?= json_encode($clickSound) ?>,
  typewriterOn: <?= $typewriterOn ? 'true' : 'false' ?>,
  typewriterTexts: <?= json_encode(array_values($typewriterTexts)) ?>,
  twSpeed: <?= (int)$twSpeed ?>,
  twDelSpeed: <?= (int)$twDelSpeed ?>,
  parallax: <?= $parallax ? 'true' : 'false' ?>,
  animated: <?= $animated ? 'true' : 'false' ?>,
  hasAudio: <?= $audioUrl !== '' ? 'true' : 'false' ?>
};

const audio = document.getElementById('audio');
const stage = document.getElementById('stage');
const wrapEl = document.querySelector('.wrap');
const playerEl = document.querySelector('.player');
let on = false, playing = false, raf = 0, lastSec = -1;
let curVol = 0.7, curMuted = false, lastVol = 0.7;
try {
  const sv = parseFloat(localStorage.getItem('vx_vol'));
  if (isFinite(sv)) curVol = Math.max(0, Math.min(1, sv));
  curMuted = localStorage.getItem('vx_muted') === '1';
  if (curVol > 0) lastVol = curVol;
} catch (e) {}

const ICON_PLAY  = '<polygon points="6 3 20 12 6 21 6 3"/>';
const ICON_PAUSE = '<rect x="14" y="4" width="4" height="16" rx="1"/><rect x="6" y="4" width="4" height="16" rx="1"/>';

function goIn(){
  if(on) return; on = true;
  document.getElementById('enter').classList.add('go');
  stage.classList.add('on');
  spawn();
  if (CFG.animated && !CFG.typewriterOn) setTimeout(typeName, 420);
  if (CFG.typewriterOn && CFG.typewriterTexts.length) setTimeout(runTypewriter, 500);
  if (audio && audio.hasAttribute('src')) {
    applyAudioVol();
    audio.play().catch(()=>{});
  }
  const bgv = document.querySelector('video.bg-upload'); if (bgv) bgv.play().catch(()=>{});
}

function spawn(){
  const box = document.getElementById('parts');
  if (!box) return;
  for (let i = 0; i < 36; i++) {
    const el = document.createElement('i');
    const s = 2 + Math.random() * 3.5;
    el.style.cssText = `left:${Math.random()*100}%;width:${s}px;height:${s}px;animation-duration:${7+Math.random()*12}s;animation-delay:${Math.random()*10}s;opacity:${.2+Math.random()*.55}`;
    box.appendChild(el);
  }
}

function typeName(){
  const el = document.getElementById('nm');
  if (!el) return;
  const full = el.textContent; let i = 0; el.textContent = '';
  (function tick(){ if (i <= full.length) { el.textContent = full.slice(0, i++); setTimeout(tick, 55); } })();
}

function runTypewriter(){
  const el = document.getElementById('tw-text');
  if (!el || !CFG.typewriterTexts.length) return;
  let ti = 0, ci = 0, deleting = false;
  const typeMs = Math.max(20, 120 - CFG.twSpeed);
  const delMs = Math.max(15, 100 - CFG.twDelSpeed);
  function tick() {
    const full = CFG.typewriterTexts[ti] || '';
    if (!deleting) {
      ci++;
      el.textContent = full.slice(0, ci);
      if (ci >= full.length) {
        deleting = true;
        setTimeout(tick, 1400);
        return;
      }
      setTimeout(tick, typeMs);
    } else {
      ci--;
      el.textContent = full.slice(0, Math.max(0, ci));
      if (ci <= 0) {
        deleting = false;
        ti = (ti + 1) % CFG.typewriterTexts.length;
        setTimeout(tick, 400);
        return;
      }
      setTimeout(tick, delMs);
    }
  }
  tick();
}

function fmt(t){ if (!isFinite(t)) return '0:00'; const m = Math.floor(t/60), s = Math.floor(t%60); return m+':'+String(s).padStart(2,'0'); }
const elFill = document.getElementById('fill'), elTc = document.getElementById('tc'), elTd = document.getElementById('td'), playIc = document.getElementById('play-ic');
function paint(){
  if (!audio) return;
  if (elFill && audio.duration) elFill.style.width = (audio.currentTime / audio.duration * 100) + '%';
  const sec = Math.floor(audio.currentTime);
  if (sec !== lastSec) { lastSec = sec; if (elTc) elTc.textContent = fmt(audio.currentTime); }
}
function loop(){ paint(); if (playing) raf = requestAnimationFrame(loop); }
function sync(){
  if (playIc) playIc.innerHTML = playing ? ICON_PAUSE : ICON_PLAY;
  if (playerEl) playerEl.classList.toggle('playing', playing);
}
audio?.addEventListener('play', () => { playing = true; sync(); cancelAnimationFrame(raf); loop(); });
audio?.addEventListener('pause', () => { playing = false; sync(); cancelAnimationFrame(raf); paint(); });
audio?.addEventListener('loadedmetadata', () => { if (elTd) elTd.textContent = fmt(audio.duration); paint(); });

function togglePlay(){
  if (!audio || !audio.hasAttribute('src')) return;
  if (audio.paused) audio.play().catch(()=>{}); else audio.pause();
}
document.getElementById('play')?.addEventListener('click', togglePlay);
['prev','next'].forEach(id => document.getElementById(id)?.addEventListener('click', () => {
  if (!audio?.hasAttribute('src')) return;
  audio.currentTime = 0; paint();
  if (audio.paused) audio.play().catch(()=>{});
}));

const seek = document.getElementById('seek'); let seeking = false;
function seekTo(e){
  if (!audio?.duration) return;
  const r = seek.getBoundingClientRect();
  const p = Math.max(0, Math.min(1, (e.clientX - r.left) / r.width));
  audio.currentTime = p * audio.duration; paint();
}
seek?.addEventListener('pointerdown', e => { seeking = true; seek.setPointerCapture(e.pointerId); seekTo(e); });
seek?.addEventListener('pointermove', e => { if (seeking) seekTo(e); });
seek?.addEventListener('pointerup', () => { seeking = false; });

/* volume */
const volBox = document.getElementById('vol-box');
const volTrack = document.getElementById('vol-track');
const volFill = document.getElementById('vol-fill');
const volThumb = document.getElementById('vol-thumb');
const mute = document.getElementById('mute-btn');
function setVolUI(){
  const muted = curMuted || curVol === 0;
  const pct = muted ? 0 : curVol * 100;
  if (volFill) volFill.style.width = pct + '%';
  if (volThumb) volThumb.style.left = pct + '%';
}
function applyAudioVol(){
  if (audio) { audio.volume = curVol; audio.muted = curMuted || curVol === 0; }
  setVolUI();
  try { localStorage.setItem('vx_vol', String(curVol)); localStorage.setItem('vx_muted', curMuted ? '1' : '0'); } catch(e) {}
}
function applyVolFromEvent(e){
  if (!volTrack) return;
  const r = volTrack.getBoundingClientRect();
  curVol = Math.max(0, Math.min(1, (e.clientX - r.left) / r.width));
  curMuted = curVol === 0;
  if (curVol > 0) lastVol = curVol;
  applyAudioVol();
}
let dragging = false;
volTrack?.addEventListener('pointerdown', e => { dragging = true; volBox?.classList.add('dragging'); volTrack.setPointerCapture(e.pointerId); applyVolFromEvent(e); });
volTrack?.addEventListener('pointermove', e => { if (dragging) applyVolFromEvent(e); });
volTrack?.addEventListener('pointerup', () => { dragging = false; volBox?.classList.remove('dragging'); });
mute?.addEventListener('click', () => {
  if (curMuted || curVol === 0) { curMuted = false; if (curVol === 0) curVol = lastVol || 0.7; }
  else { lastVol = curVol; curMuted = true; }
  applyAudioVol();
});
applyAudioVol();
sync();

/* Cursor effects */
(function cursorFx(){
  const fx = CFG.cursorFx;
  if (!fx || fx === 'none') return;
  const color = CFG.cursorColor || '#832cbf';
  document.documentElement.style.setProperty('--cursor-fx-color', color);
  let last = 0;
  document.addEventListener('mousemove', e => {
    if (!on) return;
    const now = performance.now();
    if (now - last < 24) return;
    last = now;
    const d = document.createElement('div');
    d.className = 'cursor-fx';
    d.style.left = e.clientX + 'px';
    d.style.top = e.clientY + 'px';
    d.style.background = color;
    d.style.boxShadow = '0 0 10px ' + color;
    if (fx === 'snowflakes') { d.textContent = '❄'; d.style.background = 'transparent'; d.style.fontSize = '12px'; d.style.width = 'auto'; d.style.height = 'auto'; }
    if (fx === 'bubbles') { d.style.width = (6 + Math.random()*10) + 'px'; d.style.height = d.style.width; d.style.borderRadius = '50%'; d.style.opacity = '.5'; }
    document.body.appendChild(d);
    requestAnimationFrame(() => {
      d.style.opacity = '0';
      d.style.transform = 'translate(' + (Math.random()*20-10) + 'px,' + (-20 - Math.random()*30) + 'px) scale(0)';
    });
    setTimeout(() => d.remove(), 500);
  });
})();

/* Parallax */
if (CFG.parallax) {
  document.addEventListener('mousemove', e => {
    if (!on || !wrapEl) return;
    const x = (e.clientX / window.innerWidth - 0.5) * 12;
    const y = (e.clientY / window.innerHeight - 0.5) * 10;
    wrapEl.style.transform = 'translate3d(' + x + 'px,' + y + 'px,0)';
  });
}

/* Click sounds (simple oscillators — no external files required) */
(function clickSounds(){
  const kind = CFG.clickSound;
  if (!kind || kind === 'none') return;
  const AC = window.AudioContext || window.webkitAudioContext;
  if (!AC) return;
  let ctx;
  function beep(freq, dur, type) {
    try {
      if (!ctx) ctx = new AC();
      const o = ctx.createOscillator();
      const g = ctx.createGain();
      o.type = type || 'square';
      o.frequency.value = freq;
      g.gain.value = 0.05;
      o.connect(g); g.connect(ctx.destination);
      o.start();
      g.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + dur);
      o.stop(ctx.currentTime + dur);
    } catch (e) {}
  }
  document.addEventListener('click', () => {
    if (!on) return;
    if (kind === 'crisp') beep(1200, 0.04);
    else if (kind === 'pixel') beep(800, 0.06, 'square');
    else if (kind === 'bass') beep(120, 0.1, 'sine');
    else if (kind === 'mouse') beep(600, 0.03, 'triangle');
    else beep(900, 0.04);
  });
})();
</script>
<?php endif; ?>
</body>
</html>
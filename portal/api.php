<?php
// Workonic dashboard API: logins, live data sync, saving and deleting.
declare(strict_types=1);
require __DIR__ . '/config.php';

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');

function out($data, int $code = 200): void { http_response_code($code); echo json_encode($data, JSON_UNESCAPED_UNICODE); exit; }
function fail(string $code, int $http): void { out(['error' => $code], $http); }

// Only same-site JSON requests from the dashboard page (the backup download is a plain link).
if (($_SERVER['HTTP_X_WORKONIC'] ?? '') !== '1' && !(($_GET['a'] ?? '') === 'backup' && $_SERVER['REQUEST_METHOD'] === 'GET')) fail('bad-request', 400);

$https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');
session_name('wk_sess');
session_set_cookie_params(['lifetime' => 0, 'path' => '/', 'secure' => $https, 'httponly' => true, 'samesite' => 'Strict']);
session_start();

try {
  $db = new PDO('sqlite:' . DB_FILE, null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
} catch (Throwable $e) { fail('db-open', 500); }
$db->exec('PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;');
$db->exec('CREATE TABLE IF NOT EXISTS docs (col TEXT NOT NULL, id TEXT NOT NULL, data TEXT, rev INTEGER NOT NULL, deleted INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (col, id))');
$db->exec('CREATE INDEX IF NOT EXISTS docs_rev ON docs(rev)');
$db->exec('CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v INTEGER NOT NULL)');
$db->exec('CREATE TABLE IF NOT EXISTS fails (ip TEXT PRIMARY KEY, n INTEGER NOT NULL, until INTEGER NOT NULL)');

$COLS = ['customers', 'orders', 'claims', 'expenses', 'bank', 'vendor', 'finance', 'logins', 'signins'];
$OWNER_ONLY = ['expenses', 'bank', 'vendor', 'finance'];

function body(): array { $b = json_decode(file_get_contents('php://input') ?: '{}', true); return is_array($b) ? $b : []; }
function nextRev(PDO $db): int {
  $db->exec("INSERT INTO meta (k, v) VALUES ('rev', 0) ON CONFLICT(k) DO NOTHING");
  $db->exec("UPDATE meta SET v = v + 1 WHERE k = 'rev'");
  return (int)$db->query("SELECT v FROM meta WHERE k = 'rev'")->fetchColumn();
}
function getDoc(PDO $db, string $col, string $id): ?array {
  $st = $db->prepare('SELECT data FROM docs WHERE col = ? AND id = ? AND deleted = 0'); $st->execute([$col, $id]);
  $r = $st->fetchColumn(); return $r === false ? null : json_decode($r, true);
}
function putDoc(PDO $db, string $col, string $id, ?array $data): void {
  $rev = nextRev($db);
  $st = $db->prepare('INSERT INTO docs (col, id, data, rev, deleted) VALUES (?, ?, ?, ?, ?) ON CONFLICT(col, id) DO UPDATE SET data = excluded.data, rev = excluded.rev, deleted = excluded.deleted');
  $st->execute([$col, $id, $data === null ? null : json_encode($data, JSON_UNESCAPED_UNICODE), $rev, $data === null ? 1 : 0]);
}
function pbkdf(string $pw, string $salt): string { return hash_pbkdf2('sha256', $pw, $salt, 150000, 64); }
function okId(string $s): bool { return (bool)preg_match('/^[A-Za-z0-9._:-]{1,80}$/', $s) && !preg_match('/^\.+$/', $s); }
function ownerCount(PDO $db): int {
  $n = 0; foreach ($db->query("SELECT data FROM docs WHERE col = 'logins' AND deleted = 0") as $r) { $d = json_decode($r['data'], true); if (($d['role'] ?? '') === 'owner' && ($d['active'] ?? true) !== false) $n++; }
  return $n;
}
function publicLogin(array $d): array { unset($d['hash'], $d['salt']); return $d; }

// The signed-in user, checked against the database on every call (blocked or deleted logins are signed out at once).
function me(PDO $db): ?array {
  $u = $_SESSION['u'] ?? null; if (!$u) return null;
  $L = getDoc($db, 'logins', $u);
  if (!$L || ($L['active'] ?? true) === false || ($L['hash'] ?? '') !== ($_SESSION['h'] ?? '')) { $_SESSION = []; return null; }
  return ['id' => $u, 'name' => $L['name'] ?? $u, 'role' => in_array($L['role'] ?? 'csr', ['owner', 'csr', 'rider'], true) ? $L['role'] : 'csr'];
}
function canRead(array $me, string $col): bool { global $OWNER_ONLY; return $me['role'] === 'owner' || (!in_array($col, $OWNER_ONLY, true) && $col !== 'signins'); }

$a = $_GET['a'] ?? '';
$ip = $_SERVER['REMOTE_ADDR'] ?? '?';

if ($a === 'state') {
  $hasLogins = (int)$db->query("SELECT COUNT(*) FROM docs WHERE col = 'logins' AND deleted = 0")->fetchColumn() > 0;
  out(['me' => me($db), 'setup' => !$hasLogins]);
}

if ($a === 'login' || $a === 'setup') {
  if ($_SERVER['REQUEST_METHOD'] !== 'POST') fail('bad-request', 405);
  $st = $db->prepare('SELECT n, until FROM fails WHERE ip = ?'); $st->execute([$ip]); $f = $st->fetch(PDO::FETCH_ASSOC);
  if ($f && (int)$f['until'] > time()) out(['error' => 'wait', 'wait' => (int)$f['until'] - time()], 429);
  $b = body(); $u = strtolower(trim((string)($b['u'] ?? ''))); $pw = (string)($b['pw'] ?? '');
  $bad = function () use ($db, $ip, $f) {
    $n = ($f['n'] ?? 0) + 1; $until = $n >= 5 ? time() + 60 : 0; if ($n >= 5) $n = 0;
    $db->prepare('INSERT INTO fails (ip, n, until) VALUES (?, ?, ?) ON CONFLICT(ip) DO UPDATE SET n = excluded.n, until = excluded.until')->execute([$ip, $n, $until]);
    usleep(400000); fail('wrong', 401);
  };
  if ($a === 'setup') {
    $hasLogins = (int)$db->query("SELECT COUNT(*) FROM docs WHERE col = 'logins' AND deleted = 0")->fetchColumn() > 0;
    if ($hasLogins) fail('already-set-up', 409);
    if (SETUP_KEY === 'CHANGE-ME-TO-A-LONG-RANDOM-KEY' || strlen(SETUP_KEY) < 12) fail('setup-key-not-set', 403);
    if (!hash_equals(SETUP_KEY, (string)($b['key'] ?? ''))) $bad();
    if (!preg_match('/^[a-z0-9._-]{3,30}$/', $u) || preg_match('/^\.+$/', $u)) fail('bad-username', 400);
    if (strlen($pw) < 6) fail('short-password', 400);
    $salt = bin2hex(random_bytes(16)); $h = pbkdf($pw, $salt);
    putDoc($db, 'logins', $u, ['name' => trim((string)($b['name'] ?? '')) ?: $u, 'role' => 'owner', 'salt' => $salt, 'hash' => $h, 'active' => true, 'at' => (int)(microtime(true) * 1000)]);
  } else {
    $L = getDoc($db, 'logins', $u);
    if (!$L || ($L['active'] ?? true) === false || !hash_equals((string)($L['hash'] ?? ''), pbkdf($pw, (string)($L['salt'] ?? '')))) $bad();
    $h = $L['hash'];
  }
  $db->prepare('DELETE FROM fails WHERE ip = ?')->execute([$ip]);
  session_regenerate_id(true); $_SESSION['u'] = $u; $_SESSION['h'] = $h;
  out(['me' => me($db)]);
}

if ($a === 'logout') { $_SESSION = []; session_destroy(); out(['ok' => true]); }

$me = me($db);
if (!$me) fail('signed-out', 401);

if ($a === 'sync') {
  $since = max(0, (int)($_GET['rev'] ?? 0));
  $want = array_values(array_filter(explode(',', (string)($_GET['cols'] ?? '')), fn($c) => in_array($c, $COLS, true) && canRead($me, $c)));
  $docs = [];
  if ($want) {
    $in = implode(',', array_fill(0, count($want), '?'));
    $st = $db->prepare("SELECT col, id, data, rev, deleted FROM docs WHERE rev > ? AND col IN ($in) ORDER BY rev LIMIT 5000");
    $st->execute(array_merge([$since], $want));
    foreach ($st as $r) {
      $d = $r['deleted'] ? null : json_decode($r['data'], true);
      if ($r['col'] === 'logins' && $d) $d = publicLogin($d);
      $docs[] = ['c' => $r['col'], 'i' => $r['id'], 'd' => $d, 'r' => (int)$r['rev']];
    }
  }
  $rev = (int)($db->query("SELECT v FROM meta WHERE k = 'rev'")->fetchColumn() ?: 0);
  $more = count($docs) === 5000;
  if ($more) $rev = end($docs)['r'];
  out(['me' => $me, 'rev' => $rev, 'docs' => $docs, 'more' => $more]);
}

if ($a === 'set' || $a === 'del') {
  if ($_SERVER['REQUEST_METHOD'] !== 'POST') fail('bad-request', 405);
  $b = body(); $col = (string)($b['c'] ?? ''); $id = (string)($b['i'] ?? '');
  if (!in_array($col, $COLS, true) || !okId($id)) fail('bad-path', 400);
  $owner = $me['role'] === 'owner';
  if ((in_array($col, $OWNER_ONLY, true) || $col === 'logins') && !$owner) fail('permission-denied', 403);
  if ($col === 'signins' && !$owner && $id !== $me['id']) fail('permission-denied', 403);
  $db->beginTransaction();
  if ($a === 'del') {
    if ($col === 'logins') {
      if ($id === $me['id']) { $db->rollBack(); fail('cannot-delete-self', 400); }
    }
    putDoc($db, $col, $id, null);
  } else {
    $data = $b['d'] ?? null;
    if (!is_array($data)) { $db->rollBack(); fail('bad-data', 400); }
    if (strlen(json_encode($data)) > 900000) { $db->rollBack(); fail('too-large', 413); }
    if ($col === 'logins') {
      if (!preg_match('/^[a-z0-9._-]{3,30}$/', $id)) { $db->rollBack(); fail('bad-username', 400); }
      $old = getDoc($db, 'logins', $id);
      // A new password comes as plain text over HTTPS and is scrambled here.
      if (isset($data['pw']) && $data['pw'] !== '') {
        if (strlen((string)$data['pw']) < 6) { $db->rollBack(); fail('short-password', 400); }
        $data['salt'] = bin2hex(random_bytes(16)); $data['hash'] = pbkdf((string)$data['pw'], $data['salt']);
      } elseif ($old) { $data['salt'] = $old['salt'] ?? ''; $data['hash'] = $old['hash'] ?? ''; }
      else { $db->rollBack(); fail('password-needed', 400); }
      unset($data['pw']);
      if (!in_array($data['role'] ?? 'csr', ['owner', 'csr', 'rider'], true)) $data['role'] = 'csr';
      putDoc($db, $col, $id, $data);
      if (ownerCount($db) < 1) { $db->rollBack(); fail('keep-one-owner', 400); }
      if ($id === $me['id'] && isset($b['d']['pw']) && $b['d']['pw'] !== '') $_SESSION['h'] = $data['hash'];
      $db->commit(); out(['ok' => true]);
    }
    putDoc($db, $col, $id, $data);
  }
  $db->commit();
  out(['ok' => true]);
}

if ($a === 'backup') {
  if ($me['role'] !== 'owner') fail('permission-denied', 403);
  $all = [];
  foreach ($db->query('SELECT col, id, data FROM docs WHERE deleted = 0 ORDER BY col, id') as $r) $all[$r['col']][$r['id']] = json_decode($r['data'], true);
  header('Content-Disposition: attachment; filename="workonic-backup-' . date('Y-m-d') . '.json"');
  out(['version' => 1, 'exported' => date('c'), 'data' => $all]);
}

if ($a === 'restore') {
  // Adds or replaces records from a backup file. Existing records not in the file are kept.
  if ($me['role'] !== 'owner') fail('permission-denied', 403);
  if ($_SERVER['REQUEST_METHOD'] !== 'POST') fail('bad-request', 405);
  $b = body(); $data = $b['data'] ?? null; if (!is_array($data)) fail('bad-data', 400);
  $n = 0; $db->beginTransaction();
  foreach ($data as $col => $docs) {
    if (!in_array($col, $COLS, true) || !is_array($docs)) continue;
    foreach ($docs as $id => $d) {
      if (!okId((string)$id) || !is_array($d)) continue;
      if ($col === 'logins') { if (empty($d['hash']) || empty($d['salt'])) continue; if ($id === $me['id']) continue; }
      putDoc($db, $col, (string)$id, $d); $n++;
    }
  }
  if (ownerCount($db) < 1) { $db->rollBack(); fail('keep-one-owner', 400); }
  $db->commit(); out(['ok' => true, 'count' => $n]);
}

fail('unknown', 404);

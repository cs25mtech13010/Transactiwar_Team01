<?php
declare(strict_types=1);

require_once __DIR__ . '/../lib/auth.php';
require_once __DIR__ . '/../lib/util.php';
require_once __DIR__ . '/../config/db.php';

require_login();

$id = (int)($_GET['id'] ?? 0);
if ($id <= 0) { http_response_code(400); echo "Invalid user."; exit; }

$stmt = db()->prepare("
  SELECT u.id, u.username, p.full_name, p.bio, p.profile_image_path
  FROM users u
  JOIN profiles p ON p.user_id = u.id
  WHERE u.id = ?
  LIMIT 1
");
$stmt->execute([$id]);
$u = $stmt->fetch();

if (!$u) { http_response_code(404); echo "User not found."; exit; }

require_once __DIR__ . '/../partials/header.php';
?>
<h2>User Profile</h2>

<div class="card">
  <div><b>Username:</b> <?= e($u['username']) ?></div>
  <div><b>Full name:</b> <?= e((string)($u['full_name'] ?? '')) ?></div>
  <?php if (!empty($u['profile_image_path'])): ?>
    <div><img src="<?= e($u['profile_image_path']) ?>" style="max-width:150px;border-radius:10px"></div>
  <?php endif; ?>
  <div><b>Bio:</b><br><?= nl2br(e((string)($u['bio'] ?? ''))) ?></div>
</div>

<?php if (is_logged_in() && (int)$u['id'] !== (int)current_user_id()): ?>
  <a href="/transfer.php?to=<?= e((string)$u['id']) ?>">Transfer money to this user</a>
<?php endif; ?>

<?php require_once __DIR__ . '/../partials/footer.php'; ?>


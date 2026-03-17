<?php
declare(strict_types=1);

require_once __DIR__ . '/../lib/auth.php';
require_once __DIR__ . '/../lib/csrf.php';
require_once __DIR__ . '/../lib/util.php';
require_once __DIR__ . '/../config/db.php';

require_admin();

function password_meets_policy(string $password): bool {
  $len = strlen($password);
  if ($len < 8 || $len > 20) return false;
  if (preg_match('/[A-Z]/', $password) !== 1) return false;
  if (preg_match('/[a-z]/', $password) !== 1) return false;
  if (preg_match('/[0-9]/', $password) !== 1) return false;
  if (preg_match('/[^A-Za-z0-9]/', $password) !== 1) return false;
  return true;
}

$pdo = db();
$uid = (int)current_user_id();
$error = '';
$ok = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
  csrf_check_or_die();

  $current = (string)($_POST['current_password'] ?? '');
  $new = (string)($_POST['new_password'] ?? '');
  $confirm = (string)($_POST['confirm_password'] ?? '');

  if ($current === '' || $new === '' || $confirm === '') {
    $error = "All fields are required.";
  } elseif ($new !== $confirm) {
    $error = "New password and confirm password do not match.";
  } elseif (!password_meets_policy($new)) {
    $error = "Password must be 8–20 characters and include uppercase, lowercase, a digit, and a special character.";
  } else {
    $stmt = $pdo->prepare("SELECT password_hash FROM users WHERE id = ? LIMIT 1");
    $stmt->execute([$uid]);
    $row = $stmt->fetch();

    if (!$row || !password_verify($current, (string)$row['password_hash'])) {
      $error = "Current password is incorrect.";
    } else {
      $hash = password_hash($new, PASSWORD_BCRYPT);
      $stmt = $pdo->prepare("UPDATE users SET password_hash = ? WHERE id = ?");
      $stmt->execute([$hash, $uid]);

      unset($_SESSION['force_pw_change']);
      $ok = "Password changed successfully.";
    }
  }
}

require_once __DIR__ . '/../partials/header.php';
?>

<h2>Change Admin Password</h2>

<?php if (!empty($_SESSION['force_pw_change'])): ?>
  <div class="card" style="border-color:#f90">
    You must change the default/weak admin password before continuing.
  </div>
<?php endif; ?>

<?php if ($error): ?>
  <div class="card" style="border-color:#c00"><?= e($error) ?></div>
<?php endif; ?>

<?php if ($ok): ?>
  <div class="card" style="border-color:#090"><?= e($ok) ?></div>
<?php endif; ?>

<form method="post">
  <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">

  <label>Current password</label>
  <input type="password" name="current_password" required>

  <label>New password</label>
  <input
    type="password"
    name="new_password"
    required
    minlength="8"
    maxlength="20"
    pattern="(?=.*[A-Z])(?=.*[a-z])(?=.*[0-9])(?=.*[^A-Za-z0-9]).{8,20}"
    title="8–20 chars, must include uppercase, lowercase, digit, and special character."
  >

  <label>Confirm new password</label>
  <input type="password" name="confirm_password" required>

  <button type="submit">Save New Password</button>
</form>

<?php require_once __DIR__ . '/../partials/footer.php'; ?>


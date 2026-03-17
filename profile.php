<?php
declare(strict_types=1);

require_once __DIR__ . '/../lib/auth.php';
require_once __DIR__ . '/../lib/csrf.php';
require_once __DIR__ . '/../lib/util.php';
require_once __DIR__ . '/../config/db.php';

require_login();

$config = require __DIR__ . '/../config/config.php';
$pdo = db();
$uid = (int)current_user_id();

$error = '';
$ok = '';

/* ---------- SAME PASSWORD POLICY AS register.php ---------- */

function password_ok(string $password): bool {
  $len = strlen($password);
  if ($len < 8 || $len > 20) return false;
  if (preg_match('/[A-Z]/', $password) !== 1) return false;
  if (preg_match('/[a-z]/', $password) !== 1) return false;
  if (preg_match('/[0-9]/', $password) !== 1) return false;
  if (preg_match('/[^A-Za-z0-9]/', $password) !== 1) return false;
  return true;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

  csrf_check_or_die();

  $full_name = trim((string)($_POST['full_name'] ?? ''));
  $bio = trim((string)($_POST['bio'] ?? ''));

  $current_password = (string)($_POST['current_password'] ?? '');
  $new_password = (string)($_POST['new_password'] ?? '');
  $confirm_password = (string)($_POST['confirm_password'] ?? '');

  $imgPath = null;

  /* ---------- IMAGE UPLOAD ---------- */

  if (!empty($_FILES['profile_image']['name'])) {

    $f = $_FILES['profile_image'];

    if ($f['error'] !== UPLOAD_ERR_OK) {
      $error = "Upload failed.";
    }

    elseif ($f['size'] > (int)$config['max_upload_bytes']) {
      $error = "File too large (max 2MB).";
    }

    else {

      $tmp = (string)$f['tmp_name'];

      $finfo = new finfo(FILEINFO_MIME_TYPE);
      $mime = $finfo->file($tmp);

      $allowed = [
        'image/jpeg' => 'jpg',
        'image/png'  => 'png',
        'image/webp' => 'webp'
      ];

      if (!isset($allowed[$mime])) {
        $error = "Only JPG/PNG/WEBP allowed.";
      }

      else {

        $ext = $allowed[$mime];
        $name = bin2hex(random_bytes(16)) . "." . $ext;

        if (!is_dir($config['upload_dir'])) {
          mkdir($config['upload_dir'], 0755, true);
        }

        $dest = rtrim((string)$config['upload_dir'], '/') . "/" . $name;

        if (!move_uploaded_file($tmp, $dest)) {
          $error = "Could not save upload.";
        } else {
          $imgPath = "/uploads/" . $name;
        }
      }
    }
  }

  /* ---------- PASSWORD CHANGE ---------- */

  if ($error === '' && ($current_password !== '' || $new_password !== '' || $confirm_password !== '')) {

    $stmt = $pdo->prepare("SELECT password_hash FROM users WHERE id = ?");
    $stmt->execute([$uid]);
    $user = $stmt->fetch();

    if (!$user || !password_verify($current_password, $user['password_hash'])) {
      $error = "Current password incorrect.";
    }

    elseif ($new_password !== $confirm_password) {
      $error = "New passwords do not match.";
    }

    elseif (!password_ok($new_password)) {
      $error = "Password must be 8–20 characters and include uppercase, lowercase, a digit, and a special character.";
    }

    else {

      $hash = password_hash($new_password, PASSWORD_BCRYPT);

      $stmt = $pdo->prepare("UPDATE users SET password_hash = ? WHERE id = ?");
      $stmt->execute([$hash, $uid]);

      $ok = "Password updated successfully.";
    }
  }

  /* ---------- PROFILE UPDATE ---------- */

  if ($error === '') {

    try {

      if ($imgPath !== null) {

        $stmt = $pdo->prepare(
          "UPDATE profiles SET full_name=?, bio=?, profile_image_path=? WHERE user_id=?"
        );

        $stmt->execute([
          $full_name !== '' ? $full_name : null,
          $bio !== '' ? $bio : null,
          $imgPath,
          $uid
        ]);

      }

      else {

        $stmt = $pdo->prepare(
          "UPDATE profiles SET full_name=?, bio=? WHERE user_id=?"
        );

        $stmt->execute([
          $full_name !== '' ? $full_name : null,
          $bio !== '' ? $bio : null,
          $uid
        ]);
      }

      if ($ok === '') {
        $ok = "Profile updated.";
      }

    } catch (Throwable $t) {
      $error = "Could not update profile.";
    }
  }
}

/* ---------- FETCH PROFILE DATA ---------- */

$stmt = $pdo->prepare("
SELECT u.username, u.email, u.balance,
       p.full_name, p.bio, p.profile_image_path
FROM users u
JOIN profiles p ON p.user_id = u.id
WHERE u.id = ?
LIMIT 1
");

$stmt->execute([$uid]);
$data = $stmt->fetch();

require_once __DIR__ . '/../partials/header.php';
?>

<h2>My Profile</h2>

<?php if ($error): ?>
<div class="card" style="border-color:#c00"><?= e($error) ?></div>
<?php endif; ?>

<?php if ($ok): ?>
<div class="card" style="border-color:#090"><?= e($ok) ?></div>
<?php endif; ?>

<div id="viewMode" class="card">

<div><b>Username:</b> <?= e($data['username']) ?> (cannot change)</div>
<div><b>Email:</b> <?= e($data['email']) ?></div>
<div><b>Balance:</b> <?= e((string)$data['balance']) ?></div>

<?php if (!empty($data['profile_image_path'])): ?>
<div style="margin-top:10px">
<img src="<?= e($data['profile_image_path']) ?>"
style="max-width:160px;border-radius:10px;border:1px solid #ddd">
</div>
<?php endif; ?>

<div style="margin-top:10px"><b>Full name:</b> <?= e((string)$data['full_name']) ?></div>

<div style="margin-top:10px">
<b>Bio:</b><br><?= nl2br(e((string)$data['bio'])) ?>
</div>

<div style="margin-top:14px">
<button onclick="enterEditMode()">Edit Profile</button>
</div>

</div>

<div id="editMode" class="card" style="display:none;">

<form method="post" enctype="multipart/form-data">

<input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">

<label>Username</label>
<input value="<?= e($data['username']) ?>" disabled>

<label>Full name</label>
<input name="full_name" value="<?= e((string)$data['full_name']) ?>">

<label>Bio</label>
<textarea name="bio" rows="5"><?= e((string)$data['bio']) ?></textarea>

<label>Profile Image</label>
<input type="file" name="profile_image" accept="image/jpeg,image/png,image/webp">

<hr>

<h3>Change Password</h3>

<label>Current Password</label>
<input type="password" name="current_password">

<label>New Password</label>
<input
  type="password"
  name="new_password"
  minlength="8"
  maxlength="20"
  pattern="(?=.*[A-Z])(?=.*[a-z])(?=.*[0-9])(?=.*[^A-Za-z0-9]).{8,20}"
  title="8–20 chars, must include uppercase, lowercase, digit, and special character."
>

<label>Confirm New Password</label>
<input type="password" name="confirm_password">

<div style="margin-top:12px;display:flex;gap:10px;">
<button type="submit">Save</button>
<button type="button" onclick="exitEditMode()">Cancel</button>
</div>

</form>

</div>

<script>

function enterEditMode(){
document.getElementById('viewMode').style.display='none';
document.getElementById('editMode').style.display='block';
}

function exitEditMode(){
document.getElementById('editMode').style.display='none';
document.getElementById('viewMode').style.display='block';
}

(function(){
const hasError = <?= $error !== '' ? 'true' : 'false' ?>;
if(hasError) enterEditMode();
})();

</script>

<?php require_once __DIR__ . '/../partials/footer.php'; ?>

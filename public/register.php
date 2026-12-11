<?php
declare(strict_types=1);
// ITCS333 A6 — registration page.
require_once __DIR__ . '/../src/users.php';
require_once __DIR__ . '/../src/csrf.php';
session_start();

$error = '';
$username = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = trim((string) ($_POST['username'] ?? ''));
    $password = (string) ($_POST['password'] ?? '');

    if (!csrf_validate($_POST['csrf_token'] ?? null)) {
        http_response_code(403);
        $error = 'Invalid or missing security token. Please try again.';
    } elseif ($username === '' || $password === '') {
        $error = 'Username and password are required.';
    } elseif (strlen($username) > 50) {
        $error = 'Username must be at most 50 characters.';
    } elseif (strlen($password) < 6) {
        $error = 'Password must be at least 6 characters.';
    } elseif (user_find($username) !== null) {
        $error = 'That username is already taken.';
    } elseif (user_create($username, $password)) {
        // user_create() stores password_hash($password) — never the plain text
        header('Location: login.php?registered=1', true, 302);
        exit;
    } else {
        $error = 'Registration failed. Please try again.';
    }
    unset($password); // never echo the password back
}

$token = csrf_token();
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Register</title></head>
<body>
  <h1>Register</h1>
  <?php if ($error !== ''): ?>
    <p style="color:red"><?= htmlspecialchars($error) ?></p>
  <?php endif; ?>
  <form method="post" action="register.php">
    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($token) ?>">
    <label>Username <input name="username" value="<?= htmlspecialchars($username) ?>" required></label><br>
    <label>Password <input type="password" name="password" required></label><br>
    <button type="submit">Register</button>
  </form>
  <p>Already have an account? <a href="login.php">Login</a></p>
</body></html>

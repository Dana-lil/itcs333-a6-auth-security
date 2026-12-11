<?php
declare(strict_types=1);
// ITCS333 A6 — login page.
require_once __DIR__ . '/../src/users.php';
require_once __DIR__ . '/../src/csrf.php';
session_start();

// Already logged in? Go straight to the dashboard.
if (isset($_SESSION['user_id']) && $_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Location: dashboard.php', true, 302);
    exit;
}

$error = '';
$username = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = trim((string) ($_POST['username'] ?? ''));
    $password = (string) ($_POST['password'] ?? '');

    if (!csrf_validate($_POST['csrf_token'] ?? null)) {
        http_response_code(403);
        $error = 'Invalid or missing security token. Please try again.';
    } else {
        $user = ($username !== '') ? user_find($username) : null;

        if ($user !== null && password_verify($password, $user['password_hash'])) {
            // Prevent session fixation: new session id, delete the old session
            session_regenerate_id(true);
            $_SESSION['user_id'] = (int) $user['id'];
            $_SESSION['username'] = $user['username'];
            // Fresh CSRF token for the new authenticated session
            unset($_SESSION['csrf_token']);

            header('Location: dashboard.php', true, 302);
            exit;
        }

        http_response_code(401);
        $error = 'Invalid username or password.'; // generic message
    }
    unset($password); // never echo the password back
}

$token = csrf_token();
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Login</title></head>
<body>
  <h1>Login</h1>
  <?php if (isset($_GET['registered']) && $error === ''): ?>
    <p style="color:green">Registration successful. Please log in.</p>
  <?php endif; ?>
  <?php if ($error !== ''): ?>
    <p style="color:red"><?= htmlspecialchars($error) ?></p>
  <?php endif; ?>
  <form method="post" action="login.php">
    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($token) ?>">
    <label>Username <input name="username" value="<?= htmlspecialchars($username) ?>" required></label><br>
    <label>Password <input type="password" name="password" required></label><br>
    <button type="submit">Login</button>
  </form>
  <p>No account yet? <a href="register.php">Register</a></p>
</body></html>

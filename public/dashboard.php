<?php
declare(strict_types=1);
// ITCS333 A6 — protected dashboard.
session_start();

// Guard: anonymous visitors are sent to the login page (302)
if (empty($_SESSION['user_id'])) {
    header('Location: login.php', true, 302);
    exit;
}

$username = (string) ($_SESSION['username'] ?? 'user');
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Dashboard</title></head>
<body>
  <h1>Dashboard</h1>
  <p>Welcome, <?= htmlspecialchars($username) ?>.</p>
  <p><a href="logout.php">Logout</a></p>
</body></html>

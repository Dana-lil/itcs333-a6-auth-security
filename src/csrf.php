<?php
declare(strict_types=1);

/**
 * ITCS333 A6 — CSRF token helpers.
 * A token is stored in the session and required on state-changing POSTs.
 */

function csrf_token(): string
{
    if (session_status() !== PHP_SESSION_ACTIVE) {
        session_start();
    }
    // Generate a cryptographically random token once per session
    if (empty($_SESSION['csrf_token']) || !is_string($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function csrf_validate(?string $token): bool
{
    if (session_status() !== PHP_SESSION_ACTIVE) {
        session_start();
    }
    $stored = $_SESSION['csrf_token'] ?? null;
    if (!is_string($stored) || $stored === '' || !is_string($token) || $token === '') {
        return false;
    }
    // hash_equals = timing-safe comparison
    return hash_equals($stored, $token);
}

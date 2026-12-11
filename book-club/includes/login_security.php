<?php

declare(strict_types=1);

require_once __DIR__ . '/database.php';

const DUMMY_PASSWORD_HASH = '$2y$10$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC9cF2Hf2Fh1m8m5S2';

function clientIp(): string
{
    // REMOTE_ADDR is used deliberately: forwarded headers are not trusted by default.
    return (string) ($_SERVER['REMOTE_ADDR'] ?? 'unknown');
}

function normalizeLogin(string $login): string
{
    return mb_strtolower(trim($login), 'UTF-8');
}

function loginRateLimitExceeded(PDO $pdo, string $route, string $ip): bool
{
    $now = time();
    $statement = $pdo->prepare(
        'SELECT attempts, window_started_at FROM login_rate_limits WHERE route = :route AND ip_address = :ip FOR UPDATE'
    );
    $pdo->beginTransaction();
    try {
        $statement->execute(['route' => $route, 'ip' => $ip]);
        $row = $statement->fetch();
        if (!$row || $now - strtotime((string) $row['window_started_at']) >= LOGIN_RATE_WINDOW_SECONDS) {
            $upsert = $pdo->prepare(
                'INSERT INTO login_rate_limits (route, ip_address, attempts, window_started_at)
                 VALUES (:route, :ip, 1, UTC_TIMESTAMP())
                 ON DUPLICATE KEY UPDATE attempts = 1, window_started_at = UTC_TIMESTAMP()'
            );
            $upsert->execute(['route' => $route, 'ip' => $ip]);
            $exceeded = false;
        } else {
            $attempts = (int) $row['attempts'] + 1;
            $update = $pdo->prepare(
                'UPDATE login_rate_limits SET attempts = :attempts WHERE route = :route AND ip_address = :ip'
            );
            $update->execute(['attempts' => $attempts, 'route' => $route, 'ip' => $ip]);
            $exceeded = $attempts > LOGIN_RATE_LIMIT;
        }
        $pdo->commit();
    } catch (Throwable $exception) {
        $pdo->rollBack();
        throw $exception;
    }

    if ($exceeded) {
        writeLoginEvent($pdo, 'rate_limit_exceeded', null, $route, $ip, 'blocked');
    }
    return $exceeded;
}

function loginSecurityState(PDO $pdo, int $userId): array
{
    $statement = $pdo->prepare('SELECT * FROM login_security WHERE user_id = :user_id');
    $statement->execute(['user_id' => $userId]);
    $state = $statement->fetch();
    return $state ?: [
        'user_id' => $userId,
        'failed_login_count' => 0,
        'failed_window_started_at' => null,
        'captcha_required_until' => null,
        'locked_until' => null,
        'last_failed_login_at' => null,
    ];
}

function loginIsLocked(array $state): bool
{
    return !empty($state['locked_until']) && strtotime((string) $state['locked_until']) > time();
}

function loginNeedsCaptcha(array $state): bool
{
    return !empty($state['captcha_required_until']) && strtotime((string) $state['captcha_required_until']) > time();
}

function registerFailedLogin(PDO $pdo, int $userId, string $route, string $ip): void
{
    $state = loginSecurityState($pdo, $userId);
    $now = time();
    $windowStarted = !empty($state['failed_window_started_at']) ? strtotime((string) $state['failed_window_started_at']) : 0;
    $count = ($windowStarted && $now - $windowStarted < LOGIN_FAILURE_WINDOW_SECONDS)
        ? (int) $state['failed_login_count'] + 1
        : 1;
    $captchaUntil = $count >= LOGIN_CAPTCHA_AFTER_FAILURES ? 'UTC_TIMESTAMP() + INTERVAL 15 MINUTE' : 'NULL';
    $lockedUntil = $count >= LOGIN_LOCK_AFTER_FAILURES ? 'UTC_TIMESTAMP() + INTERVAL 5 MINUTE' : 'NULL';
    $pdo->prepare(
        'INSERT INTO login_security (user_id, failed_login_count, failed_window_started_at, captcha_required_until, locked_until, last_failed_login_at)
         VALUES (:user_id, :count, UTC_TIMESTAMP(), ' . $captchaUntil . ', ' . $lockedUntil . ', UTC_TIMESTAMP())
         ON DUPLICATE KEY UPDATE failed_login_count = :count_update,
             failed_window_started_at = IF(:reset_window = 1, UTC_TIMESTAMP(), failed_window_started_at),
             captcha_required_until = ' . $captchaUntil . ', locked_until = ' . $lockedUntil . ', last_failed_login_at = UTC_TIMESTAMP()'
    )->execute(['user_id' => $userId, 'count' => $count, 'count_update' => $count, 'reset_window' => ($windowStarted && $now - $windowStarted < LOGIN_FAILURE_WINDOW_SECONDS) ? 0 : 1]);
    writeLoginEvent($pdo, $count >= LOGIN_LOCK_AFTER_FAILURES ? 'login_locked' : 'invalid_credentials', $userId, $route, $ip, 'failure');
}

function resetFailedLogins(PDO $pdo, int $userId): void
{
    $pdo->prepare(
        'INSERT INTO login_security (user_id, failed_login_count) VALUES (:user_id, 0)
         ON DUPLICATE KEY UPDATE failed_login_count = 0, failed_window_started_at = NULL, captcha_required_until = NULL, locked_until = NULL, last_failed_login_at = NULL'
    )->execute(['user_id' => $userId]);
}

function writeLoginEvent(PDO $pdo, string $event, ?int $userId, string $route, string $ip, string $result): void
{
    $pdo->prepare(
        'INSERT INTO login_events (event_type, user_id, route, ip_address, result) VALUES (:event, :user_id, :route, :ip, :result)'
    )->execute(['event' => $event, 'user_id' => $userId, 'route' => $route, 'ip' => $ip, 'result' => $result]);
}

function verifyTurnstile(string $token, string $ip): bool
{
    $secret = turnstileSecretKey();
    if ($secret === '' || $token === '' || !function_exists('curl_init')) {
        return false;
    }
    $curl = curl_init('https://challenges.cloudflare.com/turnstile/v0/siteverify');
    curl_setopt_array($curl, [
        CURLOPT_POST => true,
        CURLOPT_POSTFIELDS => http_build_query(['secret' => $secret, 'response' => $token, 'remoteip' => $ip]),
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => 5,
    ]);
    $response = curl_exec($curl);
    curl_close($curl);
    if (!is_string($response)) {
        return false;
    }
    $payload = json_decode($response, true);
    return is_array($payload) && ($payload['success'] ?? false) === true;
}

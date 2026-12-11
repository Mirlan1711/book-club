<?php

declare(strict_types=1);

require_once dirname(__DIR__, 2) . '/includes/api.php';
require_once dirname(__DIR__, 2) . '/includes/login_security.php';

$pdo = database();
$ip = clientIp();
if (loginRateLimitExceeded($pdo, 'api', $ip)) {
    jsonResponse(['error' => 'Слишком много попыток. Повторите позже.'], 429);
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Allow: POST');
    jsonResponse(['error' => 'Method not allowed.'], 405);
}

$body = readJsonBody();
$login = normalizeLogin((string) ($body['login'] ?? $body['email'] ?? ''));
$password = (string) ($body['password'] ?? '');

if ($login === '' || $password === '') {
    jsonResponse(['error' => 'Login and password are required.'], 400);
}

$statement = $pdo->prepare(
    'SELECT id, username, email, password_hash, created_at FROM users WHERE username = :username OR email = :email LIMIT 1'
);
$statement->execute(['username' => $login, 'email' => $login]);
$user = $statement->fetch();

if ($user) {
    $state = loginSecurityState($pdo, (int) $user['id']);
    if (loginIsLocked($state)) {
        writeLoginEvent($pdo, 'login_locked', (int) $user['id'], 'api', $ip, 'blocked');
        jsonResponse(['error' => 'Invalid credentials.'], 401);
    }
    if (loginNeedsCaptcha($state) && !verifyTurnstile((string) ($body['cf-turnstile-response'] ?? ''), $ip)) {
        writeLoginEvent($pdo, 'captcha_required', (int) $user['id'], 'api', $ip, 'failure');
        jsonResponse(['error' => 'CAPTCHA verification required.'], 401);
    }
}

$passwordOk = password_verify($password, $user['password_hash'] ?? DUMMY_PASSWORD_HASH);
if (!$user || !$passwordOk) {
    if ($user) {
        registerFailedLogin($pdo, (int) $user['id'], 'api', $ip);
    } else {
        password_verify($password, DUMMY_PASSWORD_HASH);
        writeLoginEvent($pdo, 'invalid_credentials', null, 'api', $ip, 'failure');
    }
    jsonResponse(['error' => 'Invalid credentials.'], 401);
}

resetFailedLogins($pdo, (int) $user['id']);
writeLoginEvent($pdo, 'login_success', (int) $user['id'], 'api', $ip, 'success');
$refreshToken = createRefreshToken();
storeRefreshToken($pdo, (int) $user['id'], $refreshToken);
issueRefreshCookie($refreshToken);

jsonResponse([
    'access_token' => createAccessToken($user),
    'token_type' => 'Bearer',
    'expires_in' => ACCESS_TOKEN_TTL,
]);

<?php
require_once __DIR__ . '/includes/auth.php';
require_once __DIR__ . '/includes/login_security.php';
requireGuest();

$error = null;
$login = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $pdo = database();
    $ip = clientIp();
    if (loginRateLimitExceeded($pdo, 'web', $ip)) {
        http_response_code(429);
        $error = 'Слишком много попыток. Повторите позже.';
    } else {
        $login = normalizeLogin((string) ($_POST['login'] ?? ''));
        $password = $_POST['password'] ?? '';
        $statement = $pdo->prepare(
            'SELECT id, password_hash FROM users WHERE username = :username OR email = :email LIMIT 1'
        );
        $statement->execute(['username' => $login, 'email' => $login]);
        $user = $statement->fetch();

        $state = $user ? loginSecurityState($pdo, (int) $user['id']) : null;
        $captchaToken = (string) ($_POST['cf-turnstile-response'] ?? '');
        if ($state && loginIsLocked($state)) {
            writeLoginEvent($pdo, 'login_locked', (int) $user['id'], 'web', $ip, 'blocked');
            $error = 'Неверный логин (или email) либо пароль.';
        } elseif ($state && loginNeedsCaptcha($state) && !verifyTurnstile($captchaToken, $ip)) {
            writeLoginEvent($pdo, 'captcha_required', (int) $user['id'], 'web', $ip, 'failure');
            $error = 'Подтвердите CAPTCHA и повторите попытку.';
        }
        $passwordOk = password_verify($password, $user['password_hash'] ?? DUMMY_PASSWORD_HASH);
        if ($error === null && $passwordOk && $user) {
            resetFailedLogins($pdo, (int) $user['id']);
            writeLoginEvent($pdo, 'login_success', (int) $user['id'], 'web', $ip, 'success');
            session_regenerate_id(true);
            $_SESSION['user_id'] = (int) $user['id'];
            $_SESSION['flash'] = 'Вы успешно вошли в аккаунт.';
            header('Location: dashboard.php');
            exit;
        } elseif ($error === null) {
            if ($user) {
                registerFailedLogin($pdo, (int) $user['id'], 'web', $ip);
            } else {
                password_verify($password, DUMMY_PASSWORD_HASH);
                writeLoginEvent($pdo, 'invalid_credentials', null, 'web', $ip, 'failure');
            }
            $error = 'Неверный логин (или email) либо пароль.';
        }
    }
}

$pageTitle = 'Вход';
require __DIR__ . '/header.php';
?>
<section class="card form-card">
    <h1>Вход</h1>
    <?php if ($error): ?><p class="error"><?= e($error) ?></p><?php endif; ?>
    <form method="post" novalidate>
        <label>Логин или email<input name="login" value="<?= e($login) ?>" required></label>
        <label>Пароль<input type="password" name="password" required></label>
        <div class="cf-turnstile" data-sitekey="<?= e(turnstileSiteKey()) ?>"></div>
        <button class="button" type="submit">Войти</button>
    </form>
    <p>Нет аккаунта? <a href="register.php">Зарегистрируйтесь</a>.</p>
</section>
<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>
<?php require __DIR__ . '/footer.php'; ?>

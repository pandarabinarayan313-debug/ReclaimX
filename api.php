<?php
// Security Headers
header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: strict-origin-when-cross-origin');

// Secure Session Cookie Configuration
$isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
    || (isset($_SERVER['HTTP_X_FORWARDED_PROTO']) && $_SERVER['HTTP_X_FORWARDED_PROTO'] === 'https');

session_set_cookie_params([
    'lifetime' => 86400,
    'path'     => '/',
    'secure'   => $isHttps,
    'httponly' => true,
    'samesite' => 'Lax'
]);
session_start();

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

// Load PHPMailer
use PHPMailer\PHPMailer\PHPMailer;
use PHPMailer\PHPMailer\Exception;

require_once __DIR__ . '/PHPMailer/src/Exception.php';
require_once __DIR__ . '/PHPMailer/src/PHPMailer.php';
require_once __DIR__ . '/PHPMailer/src/SMTP.php';

// Load external config if available (keeps secrets out of GitHub)
if (file_exists(__DIR__ . '/config.php')) {
    require_once __DIR__ . '/config.php';
}

defined('DB_HOST')        || define('DB_HOST', 'localhost');
defined('DB_NAME')        || define('DB_NAME', 'reclaimx');
defined('DB_USER')        || define('DB_USER', 'root');
defined('DB_PASS')        || define('DB_PASS', '');
defined('ADMIN_SECRET')   || define('ADMIN_SECRET', 'CHANGE_THIS_STRONG_ADMIN_CODE');
defined('CAMPUS_DOMAIN')  || define('CAMPUS_DOMAIN', '@college.edu');
defined('SMTP_HOST')      || define('SMTP_HOST', 'smtp.gmail.com');
defined('SMTP_PORT')      || define('SMTP_PORT', 587);
defined('SMTP_USER')      || define('SMTP_USER', 'your-sender-email@gmail.com');
defined('SMTP_PASS')      || define('SMTP_PASS', '');
defined('SMTP_FROM_NAME') || define('SMTP_FROM_NAME', 'ReclaimX Campus Portal');

try {
    $pdo = new PDO(
        "mysql:host=" . DB_HOST . ";dbname=" . DB_NAME . ";charset=utf8mb4",
        DB_USER,
        DB_PASS,
        [
            PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES   => false,
        ]
    );
} catch (PDOException $e) {
    http_response_code(500);
    echo json_encode(['error' => 'Database connection failed.']);
    exit;
}

// Helper Functions
function jsonOut(array $data, int $code = 200): void {
    http_response_code($code);
    echo json_encode($data);
    exit;
}

function getJsonBody(): array {
    $raw = file_get_contents('php://input');
    $decoded = json_decode($raw, true);
    return is_array($decoded) ? $decoded : [];
}

function requireCsrf(): void {
    $headerToken = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';
    if (empty($_SESSION['csrf_token']) || !hash_equals($_SESSION['csrf_token'], $headerToken)) {
        jsonOut(['error' => 'Invalid or missing CSRF security token. Refresh the page and retry.'], 403);
    }
}

function requireLogin(): array {
    if (empty($_SESSION['user']['id'])) {
        jsonOut(['error' => 'Authentication required.'], 401);
    }
    return $_SESSION['user'];
}

function requireAdmin(): array {
    $user = requireLogin();
    if (($user['role'] ?? '') !== 'admin') {
        jsonOut(['error' => 'Administrator privileges required.'], 403);
    }
    return $user;
}

function cleanStr(?string $val, int $maxLen = 255): string {
    $val = trim((string)$val);
    return mb_substr($val, 0, $maxLen, 'UTF-8');
}

function sendOtpEmail(string $toEmail, string $otp, string $purpose): bool {
    if (SMTP_PASS === '' || SMTP_USER === '') {
        return false;
    }

    $mail = new PHPMailer(true);
    try {
        $mail->isSMTP();
        $mail->Host       = SMTP_HOST;
        $mail->SMTPAuth   = true;
        $mail->Username   = SMTP_USER;
        $mail->Password   = SMTP_PASS;
        $mail->SMTPSecure = ((int)SMTP_PORT === 465)
            ? PHPMailer::ENCRYPTION_SMTPS
            : PHPMailer::ENCRYPTION_STARTTLS;
        $mail->Port       = (int)SMTP_PORT;
        $mail->CharSet    = 'UTF-8';

        $mail->setFrom(SMTP_USER, SMTP_FROM_NAME);
        $mail->addAddress($toEmail);

        $isReset   = ($purpose === 'forgot_password');
        $safeOtp   = htmlspecialchars($otp, ENT_QUOTES, 'UTF-8');
        $titleText = $isReset ? 'Password Reset Verification Code' : 'Verify Your Campus Email';

        $mail->isHTML(true);
        $mail->Subject = $isReset
            ? 'Password Reset Verification Code - ReclaimX'
            : 'Account Email Verification Code - ReclaimX';

        $mail->Body = "
            <div style='font-family: Arial, sans-serif; max-width: 480px; margin: auto; padding: 24px; background: #0f172a; color: #f8fafc; border-radius: 12px;'>
                <h2 style='color: #818cf8; margin-top: 0;'>{$titleText}</h2>
                <p style='color: #cbd5e1; font-size: 14px;'>Use the 6-digit verification code below to continue on ReclaimX:</p>
                <div style='background: #1e293b; border: 1px solid #334155; padding: 16px; text-align: center; border-radius: 8px; margin: 20px 0;'>
                    <span style='font-size: 28px; font-weight: bold; letter-spacing: 6px; color: #34d399;'>{$safeOtp}</span>
                </div>
                <p style='color: #94a3b8; font-size: 12px;'>This code expires in 10 minutes. If you did not request this, please ignore this email.</p>
            </div>
        ";
        $mail->AltBody = "Your ReclaimX 6-digit verification code is: {$otp} (expires in 10 minutes).";

        $mail->send();
        return true;
    } catch (Exception $e) {
        return false;
    }
}

$method = $_SERVER['REQUEST_METHOD'];
$action = $_GET['action'] ?? '';

/* ============================================================
   1. AUTHENTICATION & OTP ENDPOINTS
   ============================================================ */
if ($action === 'me' && $method === 'GET') {
    if (!empty($_SESSION['user']['id'])) {
        jsonOut(array_merge($_SESSION['user'], ['csrf_token' => $_SESSION['csrf_token']]));
    }
    jsonOut(['csrf_token' => $_SESSION['csrf_token']]);
}

if ($action === 'verify_admin_code' && $method === 'POST') {
    requireCsrf();
    $body = getJsonBody();
    $code = (string)($body['admin_secret'] ?? '');

    $_SESSION['admin_code_attempts'] = ($_SESSION['admin_code_attempts'] ?? 0) + 1;
    if ($_SESSION['admin_code_attempts'] > 10) {
        jsonOut(['error' => 'Too many failed attempts. Try again later.'], 429);
    }

    if ($code !== '' && hash_equals(ADMIN_SECRET, $code)) {
        $_SESSION['admin_code_attempts'] = 0;
        jsonOut(['success' => true]);
    }
    jsonOut(['error' => 'Invalid Admin Passcode.'], 403);
}

if ($action === 'send_otp' && $method === 'POST') {
    requireCsrf();
    $body        = getJsonBody();
    $email       = strtolower(cleanStr($body['email'] ?? '', 180));
    $purpose     = ($body['purpose'] ?? 'register') === 'forgot_password' ? 'forgot_password' : 'register';
    $adminSecret = (string)($body['admin_secret'] ?? '');
    $isAdminReg  = ($adminSecret !== '' && hash_equals(ADMIN_SECRET, $adminSecret));

    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        jsonOut(['error' => 'Please enter a valid email address.'], 400);
    }

    if ($purpose === 'register' && !$isAdminReg && !str_ends_with($email, strtolower(CAMPUS_DOMAIN))) {
        jsonOut(['error' => 'Email must end with ' . CAMPUS_DOMAIN . ' (or verify Admin Passcode).'], 400);
    }

    // Rate limit: 1 OTP every 45 seconds per session
    $lastSent = $_SESSION['otp_last_sent'] ?? 0;
    if (time() - $lastSent < 45) {
        jsonOut(['error' => 'Please wait 45 seconds before requesting another OTP.'], 429);
    }

    $stmt = $pdo->prepare("SELECT id FROM users WHERE email = ?");
    $stmt->execute([$email]);
    $exists = (bool)$stmt->fetch();

    if ($purpose === 'register' && $exists) {
        jsonOut(['error' => 'An account with this email already exists.'], 409);
    }
    if ($purpose === 'forgot_password' && !$exists) {
        // Generic response prevents email enumeration
        $_SESSION['otp_last_sent'] = time();
        jsonOut(['success' => true, 'message' => 'If that email is registered, an OTP has been sent.']);
    }

    $otp = str_pad((string)random_int(0, 999999), 6, '0', STR_PAD_LEFT);
    $sent = sendOtpEmail($email, $otp, $purpose);

    if (!$sent) {
        jsonOut(['error' => 'Failed to send verification email. Check SMTP configuration in config.php.'], 500);
    }

    $_SESSION['otp_data'] = [
        'email'    => $email,
        'purpose'  => $purpose,
        'hash'     => password_hash($otp, PASSWORD_DEFAULT),
        'expires'  => time() + 600, // 10 minutes
        'attempts' => 0
    ];
    $_SESSION['otp_last_sent'] = time();

    jsonOut(['success' => true, 'message' => 'OTP sent to your email.']);
}

if ($action === 'register' && $method === 'POST') {
    requireCsrf();
    $body        = getJsonBody();
    $name        = cleanStr($body['name'] ?? '', 100);
    $email       = strtolower(cleanStr($body['email'] ?? '', 180));
    $password    = (string)($body['password'] ?? '');
    $otp         = trim((string)($body['otp'] ?? ''));
    $adminSecret = (string)($body['admin_secret'] ?? '');
    $isAdminReg  = ($adminSecret !== '' && hash_equals(ADMIN_SECRET, $adminSecret));

    if ($name === '' || !filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($password) < 8) {
        jsonOut(['error' => 'Name, valid email, and a password of at least 8 characters are required.'], 400);
    }

    if (!$isAdminReg && !str_ends_with($email, strtolower(CAMPUS_DOMAIN))) {
        jsonOut(['error' => 'Registration requires a ' . CAMPUS_DOMAIN . ' email address.'], 400);
    }

    $otpData = $_SESSION['otp_data'] ?? null;
    if (!$otpData || $otpData['purpose'] !== 'register' || $otpData['email'] !== $email || time() > $otpData['expires']) {
        jsonOut(['error' => 'OTP expired or not requested for this email.'], 400);
    }

    if ($otpData['attempts'] >= 5) {
        unset($_SESSION['otp_data']);
        jsonOut(['error' => 'Too many invalid OTP attempts. Request a new OTP.'], 429);
    }

    if (!password_verify($otp, $otpData['hash'])) {
        $_SESSION['otp_data']['attempts']++;
        jsonOut(['error' => 'Invalid 6-digit OTP.'], 400);
    }

    unset($_SESSION['otp_data']);

    $role = $isAdminReg ? 'admin' : 'user';
    $hash = password_hash($password, PASSWORD_DEFAULT);

    try {
        $stmt = $pdo->prepare("INSERT INTO users (name, email, password, role, created_at) VALUES (?, ?, ?, ?, NOW())");
        $stmt->execute([$name, $email, $hash, $role]);
        jsonOut(['success' => true]);
    } catch (PDOException $e) {
        jsonOut(['error' => 'Email is already registered.'], 409);
    }
}

if ($action === 'login' && $method === 'POST') {
    requireCsrf();
    $body     = getJsonBody();
    $email    = strtolower(cleanStr($body['email'] ?? '', 180));
    $password = (string)($body['password'] ?? '');

    $stmt = $pdo->prepare("SELECT id, name, email, password, role FROM users WHERE email = ?");
    $stmt->execute([$email]);
    $user = $stmt->fetch();

    if (!$user || !password_verify($password, $user['password'])) {
        jsonOut(['error' => 'Invalid email or password.'], 401);
    }

    session_regenerate_id(true);
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    $_SESSION['user'] = [
        'id'    => (int)$user['id'],
        'name'  => $user['name'],
        'email' => $user['email'],
        'role'  => $user['role']
    ];

    jsonOut([
        'success'    => true,
        'user'       => $_SESSION['user'],
        'csrf_token' => $_SESSION['csrf_token']
    ]);
}

if ($action === 'reset_password_otp' && $method === 'POST') {
    requireCsrf();
    $body        = getJsonBody();
    $email       = strtolower(cleanStr($body['email'] ?? '', 180));
    $otp         = trim((string)($body['otp'] ?? ''));
    $newPassword = (string)($body['new_password'] ?? '');

    if (strlen($newPassword) < 8) {
        jsonOut(['error' => 'New password must be at least 8 characters.'], 400);
    }

    $otpData = $_SESSION['otp_data'] ?? null;
    if (!$otpData || $otpData['purpose'] !== 'forgot_password' || $otpData['email'] !== $email || time() > $otpData['expires']) {
        jsonOut(['error' => 'OTP expired or not requested for this email.'], 400);
    }

    if ($otpData['attempts'] >= 5) {
        unset($_SESSION['otp_data']);
        jsonOut(['error' => 'Too many invalid OTP attempts. Request a new OTP.'], 429);
    }

    if (!password_verify($otp, $otpData['hash'])) {
        $_SESSION['otp_data']['attempts']++;
        jsonOut(['error' => 'Invalid 6-digit OTP.'], 400);
    }

    unset($_SESSION['otp_data']);
    $hash = password_hash($newPassword, PASSWORD_DEFAULT);
    $stmt = $pdo->prepare("UPDATE users SET password = ? WHERE email = ?");
    $stmt->execute([$hash, $email]);

    jsonOut(['success' => true, 'message' => 'Password updated! You may now log in.']);
}

if ($action === 'logout') {
    $_SESSION = [];
    if (ini_get('session.use_cookies')) {
        $params = session_get_cookie_params();
        setcookie(session_name(), '', time() - 42000, $params['path'], $params['domain'], $params['secure'], $params['httponly']);
    }
    session_destroy();
    jsonOut(['success' => true]);
}

/* ============================================================
   2. ADMIN USER DIRECTORY ENDPOINTS (SERVER-ENFORCED ADMIN)
   ============================================================ */
if ($action === 'users' && $method === 'GET') {
    requireAdmin();
    $stmt = $pdo->query("SELECT id, name, email, role, created_at FROM users ORDER BY id DESC");
    jsonOut($stmt->fetchAll());
}

if ($action === 'update_user_role' && $method === 'PUT') {
    requireCsrf();
    $admin = requireAdmin();
    $body  = getJsonBody();
    $uid   = (int)($body['user_id'] ?? 0);
    $role  = ($body['role'] ?? '') === 'admin' ? 'admin' : 'user';

    if ($uid <= 0 || $uid === (int)$admin['id']) {
        jsonOut(['error' => 'Invalid target user or self-demotion blocked.'], 400);
    }

    $stmt = $pdo->prepare("UPDATE users SET role = ? WHERE id = ?");
    $stmt->execute([$role, $uid]);
    jsonOut(['success' => true]);
}

/* ============================================================
   3. LOST & FOUND ITEMS CRUD (PII MASKED FOR GUESTS + SAFE UPLOADS)
   ============================================================ */
if ($action === '' && $method === 'GET') {
    $isLoggedIn = !empty($_SESSION['user']['id']);
    $stmt = $pdo->query("SELECT * FROM items ORDER BY id DESC");
    $rows = $stmt->fetchAll();

    // Strip PII (reporter_email, reporter_phone) from public unauthenticated feed
    if (!$isLoggedIn) {
        foreach ($rows as &$r) {
            $r['reporter_name']  = 'Campus Member';
            $r['reporter_email'] = '';
            $r['reporter_phone'] = '';
        }
        unset($r);
    }

    jsonOut($rows);
}

if ($action === '' && $method === 'POST') {
    requireCsrf();
    $user = requireLogin();

    $type     = ($_POST['type'] ?? '') === 'found' ? 'found' : 'lost';
    $title    = cleanStr($_POST['title'] ?? '', 150);
    $item     = cleanStr($_POST['item'] ?? '', 80);
    $color    = cleanStr($_POST['color'] ?? '', 60);
    $location = cleanStr($_POST['location'] ?? '', 120);
    $phone    = preg_replace('/[^0-9]/', '', (string)($_POST['reporter_phone'] ?? ''));
    $desc     = cleanStr($_POST['description'] ?? '', 1000);
    $date     = date('Y-m-d');

    if ($title === '' || $item === '' || $color === '' || $location === '') {
        jsonOut(['error' => 'Title, item, color, and location are required.'], 400);
    }

    // Bind reporter identity strictly to authenticated session (prevents spoofing)
    $reporterName  = $user['name'];
    $reporterEmail = $user['email'];
    $imageUrl      = null;

    // Strict Server-Side Image Upload Validation
    if (!empty($_FILES['image']) && $_FILES['image']['error'] === UPLOAD_ERR_OK) {
        $tmpPath  = $_FILES['image']['tmp_name'];
        $fileSize = (int)$_FILES['image']['size'];

        if ($fileSize > 5 * 1024 * 1024) {
            jsonOut(['error' => 'Image exceeds 5MB limit.'], 400);
        }

        $finfo = new finfo(FILEINFO_MIME_TYPE);
        $mime  = $finfo->file($tmpPath);
        $allowedMimes = [
            'image/jpeg' => 'jpg',
            'image/png'  => 'png',
            'image/webp' => 'webp',
            'image/gif'  => 'gif'
        ];

        if (!isset($allowedMimes[$mime]) || @getimagesize($tmpPath) === false) {
            jsonOut(['error' => 'Invalid image file. Only JPG, PNG, WEBP, or GIF images are allowed.'], 400);
        }

        $uploadDir = __DIR__ . '/uploads';
        if (!is_dir($uploadDir)) {
            mkdir($uploadDir, 0755, true);
        }

        $safeFileName = bin2hex(random_bytes(16)) . '.' . $allowedMimes[$mime];
        $destPath     = $uploadDir . '/' . $safeFileName;

        if (!move_uploaded_file($tmpPath, $destPath)) {
            jsonOut(['error' => 'Failed to save uploaded image.'], 500);
        }
        $imageUrl = 'uploads/' . $safeFileName;
    }

    $stmt = $pdo->prepare("
        INSERT INTO items (user_id, type, status, title, item, color, location, date, reporter_name, reporter_email, reporter_phone, description, image_url)
        VALUES (?, ?, 'active', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ");
    $stmt->execute([
        $user['id'], $type, $title, $item, $color, $location, $date,
        $reporterName, $reporterEmail, $phone, $desc, $imageUrl
    ]);

    jsonOut(['success' => true, 'id' => (int)$pdo->lastInsertId()]);
}

if ($action === '' && $method === 'PUT') {
    requireCsrf();
    $user = requireLogin();
    $body = getJsonBody();
    $id   = (int)($body['id'] ?? 0);

    $stmt = $pdo->prepare("SELECT user_id FROM items WHERE id = ?");
    $stmt->execute([$id]);
    $row = $stmt->fetch();
    if (!$row) {
        jsonOut(['error' => 'Item not found.'], 404);
    }

    $isOwner = ((int)$row['user_id'] === (int)$user['id']);
    $isAdmin = (($user['role'] ?? '') === 'admin');
    if (!$isOwner && !$isAdmin) {
        jsonOut(['error' => 'You do not have permission to update this report.'], 403);
    }

    $upd = $pdo->prepare("UPDATE items SET status = 'resolved' WHERE id = ?");
    $upd->execute([$id]);
    jsonOut(['success' => true]);
}

if ($action === '' && $method === 'DELETE') {
    requireCsrf();
    $user = requireLogin();
    $body = getJsonBody();
    $id   = (int)($body['id'] ?? 0);

    $stmt = $pdo->prepare("SELECT user_id, image_url FROM items WHERE id = ?");
    $stmt->execute([$id]);
    $row = $stmt->fetch();
    if (!$row) {
        jsonOut(['error' => 'Item not found.'], 404);
    }

    $isOwner = ((int)$row['user_id'] === (int)$user['id']);
    $isAdmin = (($user['role'] ?? '') === 'admin');
    if (!$isOwner && !$isAdmin) {
        jsonOut(['error' => 'You do not have permission to delete this report.'], 403);
    }

    // Remove associated uploaded image safely
    if (!empty($row['image_url']) && preg_match('#^uploads/[a-f0-9]{32}\.(jpg|png|webp|gif)$#', $row['image_url'])) {
        $fullPath = __DIR__ . '/' . $row['image_url'];
        if (is_file($fullPath)) {
            @unlink($fullPath);
        }
    }

    $del = $pdo->prepare("DELETE FROM items WHERE id = ?");
    $del->execute([$id]);
    jsonOut(['success' => true]);
}

jsonOut(['error' => 'Unsupported endpoint or method.'], 405);
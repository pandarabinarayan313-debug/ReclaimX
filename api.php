<?php
declare(strict_types=1);

date_default_timezone_set('UTC');

session_set_cookie_params([
    'lifetime' => 86400 * 7,
    'path'     => '/',
    'httponly' => true,
    'samesite' => 'Lax',
]);
session_start();

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');

require_once __DIR__ . '/config.php';

try {
    $pdo = new PDO(
        'mysql:host=' . DB_HOST . ';dbname=' . DB_NAME . ';charset=utf8mb4',
        DB_USER,
        DB_PASS,
        [
            PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES   => false,
        ]
    );
    $pdo->exec("SET time_zone = '+00:00'");
} catch (Throwable $e) {
    http_response_code(500);
    echo json_encode(['error' => 'Database connection failed.']);
    exit;
}

/* ============================================================
   SECURITY & HELPER FUNCTIONS
   ============================================================ */
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

function respond(array $data, int $code = 200): void {
    http_response_code($code);
    echo json_encode($data);
    exit;
}

function getJsonBody(): array {
    $raw = file_get_contents('php://input');
    if (!$raw) return [];
    $decoded = json_decode($raw, true);
    return is_array($decoded) ? $decoded : [];
}

function verifyCsrf(): void {
    $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
    if ($method === 'GET') return;
    $token = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';
    if (!$token || !hash_equals($_SESSION['csrf_token'], $token)) {
        respond(['error' => 'Invalid or expired security token. Refresh the page.'], 403);
    }
}

function currentUser(): ?array {
    return $_SESSION['user'] ?? null;
}

function requireLogin(): array {
    $u = currentUser();
    if (!$u) respond(['error' => 'Authentication required.'], 401);
    return $u;
}

function requireAdmin(): array {
    $u = requireLogin();
    if (($u['role'] ?? '') !== 'admin') respond(['error' => 'Administrator privileges required.'], 403);
    return $u;
}

function getClientIp(): string {
    if (!empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
        $parts = explode(',', $_SERVER['HTTP_X_FORWARDED_FOR']);
        return substr(trim($parts[0]), 0, 45);
    }
    return substr($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0', 0, 45);
}

/* ============================================================
   IMAGE STORAGE & 7-DAY CLAIMED PURGE HELPERS
   ============================================================ */
function deleteItemImage(?string $imageUrl): void {
    if (!$imageUrl) return;
    $clean = ltrim(trim($imageUrl), '/');
    if (!preg_match('#^uploads/[a-zA-Z0-9_\-./]+$#', $clean) || str_contains($clean, '..')) {
        return;
    }
    $fullPath = __DIR__ . '/' . $clean;
    if (is_file($fullPath)) {
        @unlink($fullPath);
    }
}

function cleanupClaimedImages(PDO $pdo): void {
    $stmt = $pdo->query("
        SELECT id, image_url
        FROM items
        WHERE status = 'resolved'
          AND image_url IS NOT NULL
          AND image_url <> ''
          AND resolved_at IS NOT NULL
          AND resolved_at <= (NOW() - INTERVAL 7 DAY)
    ");
    $expired = $stmt->fetchAll();
    if (!$expired) return;

    $upd = $pdo->prepare("UPDATE items SET image_url = NULL WHERE id = ?");
    foreach ($expired as $row) {
        deleteItemImage($row['image_url']);
        $upd->execute([$row['id']]);
    }
}

function saveUploadedImage(array $file): ?string {
    if (($file['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) return null;
    if (($file['size'] ?? 0) > 8 * 1024 * 1024) {
        respond(['error' => 'Image exceeds 8MB limit.'], 400);
    }

    $finfo = new finfo(FILEINFO_MIME_TYPE);
    $mime  = $finfo->file($file['tmp_name']);
    $allowed = [
        'image/webp' => 'webp',
        'image/jpeg' => 'jpg',
        'image/png'  => 'png',
        'image/gif'  => 'gif',
    ];
    if (!isset($allowed[$mime])) {
        respond(['error' => 'Unsupported image format.'], 400);
    }

    $uploadDir = __DIR__ . '/uploads';
    if (!is_dir($uploadDir)) {
        mkdir($uploadDir, 0755, true);
    }

    $filename = bin2hex(random_bytes(16)) . '.' . $allowed[$mime];
    $dest     = $uploadDir . '/' . $filename;
    if (!move_uploaded_file($file['tmp_name'], $dest)) {
        respond(['error' => 'Failed to save uploaded image.'], 500);
    }
    return 'uploads/' . $filename;
}

/* ============================================================
   SMTP EMAIL DELIVERY (OTP & CLAIM NOTIFICATIONS)
   ============================================================ */
function smtpReadResponse($socket): string {
    $response = '';
    while (($line = fgets($socket, 515)) !== false) {
        $response .= $line;
        if (isset($line[3]) && $line[3] === ' ') {
            break;
        }
    }
    return $response;
}

function smtpSendCommand($socket, string $cmd, array $expectedCodes): bool {
    fwrite($socket, $cmd . "\r\n");
    $resp = smtpReadResponse($socket);
    $code = (int)substr($resp, 0, 3);
    return in_array($code, $expectedCodes, true);
}

function sendNotificationMail(string $to, string $subject, string $bodyText): bool {
    if (!filter_var($to, FILTER_VALIDATE_EMAIL)) {
        return false;
    }

    $fromEmail = defined('SMTP_USER') && SMTP_USER !== '' ? SMTP_USER : ('noreply' . CAMPUS_DOMAIN);
    $fromName  = defined('SMTP_FROM_NAME') ? SMTP_FROM_NAME : 'ReclaimX Campus Portal';

    // Fallback to native mail() if SMTP credentials are not configured yet
    if (!defined('SMTP_HOST') || !defined('SMTP_PASS') || SMTP_PASS === '' || SMTP_PASS === 'xxxx xxxx xxxx xxxx') {
        $headers = "From: {$fromName} <{$fromEmail}>\r\nContent-Type: text/plain; charset=UTF-8\r\n";
        return @mail($to, $subject, $bodyText, $headers);
    }

    $host   = (string)SMTP_HOST;
    $port   = defined('SMTP_PORT') ? (int)SMTP_PORT : 587;
    $user   = (string)SMTP_USER;
    $pass   = (string)SMTP_PASS;
    $remote = ($port === 465) ? "ssl://{$host}:{$port}" : "tcp://{$host}:{$port}";

    $socket = @stream_socket_client($remote, $errno, $errstr, 15);
    if (!$socket) {
        return false;
    }

    stream_set_timeout($socket, 15);
    $greeting = smtpReadResponse($socket);
    if ((int)substr($greeting, 0, 3) !== 220) {
        fclose($socket);
        return false;
    }

    $ehloHost = $_SERVER['SERVER_NAME'] ?? 'localhost';
    if (!smtpSendCommand($socket, "EHLO {$ehloHost}", [250])) {
        fclose($socket);
        return false;
    }

    if ($port === 587) {
        if (!smtpSendCommand($socket, 'STARTTLS', [220])) {
            fclose($socket);
            return false;
        }
        if (!stream_socket_enable_crypto($socket, true, STREAM_CRYPTO_METHOD_TLS_CLIENT)) {
            fclose($socket);
            return false;
        }
        if (!smtpSendCommand($socket, "EHLO {$ehloHost}", [250])) {
            fclose($socket);
            return false;
        }
    }

    if (
        !smtpSendCommand($socket, 'AUTH LOGIN', [334]) ||
        !smtpSendCommand($socket, base64_encode($user), [334]) ||
        !smtpSendCommand($socket, base64_encode($pass), [235]) ||
        !smtpSendCommand($socket, "MAIL FROM:<{$fromEmail}>", [250]) ||
        !smtpSendCommand($socket, "RCPT TO:<{$to}>", [250, 251]) ||
        !smtpSendCommand($socket, 'DATA', [354])
    ) {
        fclose($socket);
        return false;
    }

    $encodedSubject = '=?UTF-8?B?' . base64_encode($subject) . '?=';
    $message  = "From: \"{$fromName}\" <{$fromEmail}>\r\n";
    $message .= "To: <{$to}>\r\n";
    $message .= "Subject: {$encodedSubject}\r\n";
    $message .= "MIME-Version: 1.0\r\n";
    $message .= "Content-Type: text/plain; charset=UTF-8\r\n";
    $message .= "Content-Transfer-Encoding: 8bit\r\n\r\n";
    $message .= str_replace("\n.", "\n..", $bodyText) . "\r\n.";

    $sent = smtpSendCommand($socket, $message, [250]);
    smtpSendCommand($socket, 'QUIT', [221]);
    fclose($socket);

    return $sent;
}

function sendOtpMail(string $to, string $otp, string $purpose): bool {
    $subject = ($purpose === 'forgot_password')
        ? 'ReclaimX Password Reset OTP'
        : 'ReclaimX Account Verification OTP';
    $bodyText = "Your ReclaimX 6-digit verification code is: {$otp}\r\n\r\nThis code expires in 10 minutes.";
    return sendNotificationMail($to, $subject, $bodyText);
}

/* ============================================================
   ROUTING
   ============================================================ */
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$action = $_GET['action'] ?? '';

if ($method !== 'GET') {
    verifyCsrf();
}

/* ---------------- AUTH & SESSION ---------------- */
if ($action === 'me' && $method === 'GET') {
    $u = currentUser();
    if ($u) {
        $u['csrf_token'] = $_SESSION['csrf_token'];
        respond($u);
    }
    respond(['csrf_token' => $_SESSION['csrf_token']]);
}

if ($action === 'verify_admin_code' && $method === 'POST') {
    $body = getJsonBody();
    $code = trim((string)($body['admin_secret'] ?? ''));
    if ($code !== '' && hash_equals(ADMIN_SECRET, $code)) {
        $_SESSION['admin_code_verified'] = true;
        respond(['success' => true]);
    }
    $_SESSION['admin_code_verified'] = false;
    respond(['error' => 'Invalid Admin Passcode.'], 403);
}

if ($action === 'send_otp' && $method === 'POST') {
    $body    = getJsonBody();
    $email   = strtolower(trim((string)($body['email'] ?? '')));
    $purpose = (string)($body['purpose'] ?? 'register');
    $secret  = trim((string)($body['admin_secret'] ?? ''));

    $lastSent = (int)($_SESSION['otp_last_sent'][$purpose] ?? 0);
    $elapsed  = time() - $lastSent;
    if ($lastSent > 0 && $elapsed < 90) {
        $wait = 90 - $elapsed;
        respond(['error' => "Please wait {$wait} seconds before requesting another OTP.", 'retry_after' => $wait], 429);
    }

    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        respond(['error' => 'Invalid email address.'], 400);
    }

    $isAdminReg = ($secret !== '' && hash_equals(ADMIN_SECRET, $secret)) || !empty($_SESSION['admin_code_verified']);
    if ($purpose === 'register' && !$isAdminReg && !str_ends_with($email, strtolower(CAMPUS_DOMAIN))) {
        respond(['error' => 'Registration requires a ' . CAMPUS_DOMAIN . ' email unless Admin Passcode is verified.'], 400);
    }

    if ($purpose === 'forgot_password') {
        $chk = $pdo->prepare("SELECT id FROM users WHERE email = ?");
        $chk->execute([$email]);
        if (!$chk->fetch()) {
            respond(['error' => 'No account found with that email address.'], 404);
        }
    }

    $otp = str_pad((string)random_int(0, 999999), 6, '0', STR_PAD_LEFT);
    $_SESSION['otp_data'] = [
        'email'   => $email,
        'purpose' => $purpose,
        'code'    => $otp,
        'expires' => time() + 600,
    ];

    if (!sendOtpMail($email, $otp, $purpose)) {
        respond(['error' => 'Failed to send OTP email. Check SMTP settings in config.php.'], 500);
    }

    $_SESSION['otp_last_sent'][$purpose] = time();
    respond(['success' => true, 'message' => 'OTP sent.']);
}

if ($action === 'register' && $method === 'POST') {
    $body     = getJsonBody();
    $name     = trim((string)($body['name'] ?? ''));
    $email    = strtolower(trim((string)($body['email'] ?? '')));
    $password = (string)($body['password'] ?? '');
    $otp      = trim((string)($body['otp'] ?? ''));
    $secret   = trim((string)($body['admin_secret'] ?? ''));

    if ($name === '' || !filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($password) < 6) {
        respond(['error' => 'Name, valid email, and password (min 6 chars) are required.'], 400);
    }

    $isAdminReg = ($secret !== '' && hash_equals(ADMIN_SECRET, $secret)) || !empty($_SESSION['admin_code_verified']);
    if (!$isAdminReg && !str_ends_with($email, strtolower(CAMPUS_DOMAIN))) {
        respond(['error' => 'Must use a ' . CAMPUS_DOMAIN . ' email address.'], 400);
    }

    $otpData = $_SESSION['otp_data'] ?? null;
    if (!$otpData || $otpData['email'] !== $email || $otpData['purpose'] !== 'register' || time() > $otpData['expires'] || !hash_equals($otpData['code'], $otp)) {
        respond(['error' => 'Invalid or expired verification OTP.'], 400);
    }

    $exists = $pdo->prepare("SELECT id FROM users WHERE email = ?");
    $exists->execute([$email]);
    if ($exists->fetch()) {
        respond(['error' => 'An account with this email already exists.'], 409);
    }

    $role = $isAdminReg ? 'admin' : 'user';
    $hash = password_hash($password, PASSWORD_DEFAULT);
    $ins  = $pdo->prepare("INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)");
    $ins->execute([$name, $email, $hash, $role]);

    unset($_SESSION['otp_data'], $_SESSION['admin_code_verified']);
    respond(['success' => true]);
}

if ($action === 'login' && $method === 'POST') {
    $body     = getJsonBody();
    $email    = strtolower(trim((string)($body['email'] ?? '')));
    $password = (string)($body['password'] ?? '');

    $stmt = $pdo->prepare("SELECT id, name, email, password, role FROM users WHERE email = ?");
    $stmt->execute([$email]);
    $user = $stmt->fetch();

    if (!$user || !password_verify($password, $user['password'])) {
        respond(['error' => 'Invalid email or password.'], 401);
    }

    session_regenerate_id(true);
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    $_SESSION['user'] = [
        'id'    => (int)$user['id'],
        'name'  => $user['name'],
        'email' => $user['email'],
        'role'  => $user['role'],
    ];

    respond([
        'success'    => true,
        'user'       => $_SESSION['user'],
        'csrf_token' => $_SESSION['csrf_token'],
    ]);
}

if ($action === 'reset_password_otp' && $method === 'POST') {
    $body        = getJsonBody();
    $email       = strtolower(trim((string)($body['email'] ?? '')));
    $otp         = trim((string)($body['otp'] ?? ''));
    $newPassword = (string)($body['new_password'] ?? '');

    if (strlen($newPassword) < 6) {
        respond(['error' => 'New password must be at least 6 characters.'], 400);
    }

    $otpData = $_SESSION['otp_data'] ?? null;
    if (!$otpData || $otpData['email'] !== $email || $otpData['purpose'] !== 'forgot_password' || time() > $otpData['expires'] || !hash_equals($otpData['code'], $otp)) {
        respond(['error' => 'Invalid or expired verification OTP.'], 400);
    }

    $hash = password_hash($newPassword, PASSWORD_DEFAULT);
    $upd  = $pdo->prepare("UPDATE users SET password = ? WHERE email = ?");
    $upd->execute([$hash, $email]);

    unset($_SESSION['otp_data']);
    respond(['success' => true, 'message' => 'Password reset successfully! Please log in.']);
}

if ($action === 'logout' && $method === 'POST') {
    $_SESSION = [];
    session_destroy();
    respond(['success' => true]);
}

/* ---------------- ADMIN USER & AUDIT MANAGEMENT ---------------- */
if ($action === 'users' && $method === 'GET') {
    requireAdmin();
    $stmt = $pdo->query("SELECT id, name, email, role, created_at FROM users ORDER BY id ASC");
    respond($stmt->fetchAll());
}

if ($action === 'update_user_role' && $method === 'PUT') {
    $admin   = requireAdmin();
    $body    = getJsonBody();
    $userId  = (int)($body['user_id'] ?? 0);
    $newRole = (string)($body['role'] ?? '');

    if ($userId <= 0 || !in_array($newRole, ['user', 'admin'], true)) {
        respond(['error' => 'Invalid user or role.'], 400);
    }
    if ($userId === (int)$admin['id']) {
        respond(['error' => 'Cannot modify your own role.'], 400);
    }

    $upd = $pdo->prepare("UPDATE users SET role = ? WHERE id = ?");
    $upd->execute([$newRole, $userId]);
    respond(['success' => true]);
}

if ($action === 'audit_claims' && $method === 'GET') {
    requireAdmin();
    $stmt = $pdo->query("
        SELECT
            c.id,
            c.item_id,
            i.title AS item_title,
            i.type AS item_type,
            c.claimant_id,
            u.name AS claimant_name,
            u.email AS claimant_email,
            c.answer,
            c.status,
            c.handover_pin,
            c.ip_address,
            c.created_at,
            (SELECT COUNT(*) FROM claims c2 WHERE c2.claimant_id = c.claimant_id AND c2.status = 'rejected') AS rejected_count
        FROM claims c
        JOIN items i ON i.id = c.item_id
        JOIN users u ON u.id = c.claimant_id
        ORDER BY c.created_at DESC, c.id DESC
        LIMIT 200
    ");
    respond($stmt->fetchAll());
}

/* ---------------- BLIND VERIFICATION & HANDOVER PIN WORKFLOW ---------------- */
if ($action === 'submit_claim' && $method === 'POST') {
    $user   = requireLogin();
    $body   = getJsonBody();
    $itemId = (int)($body['item_id'] ?? 0);
    $answer = trim((string)($body['answer'] ?? ''));

    if ($itemId <= 0 || $answer === '') {
        respond(['error' => 'Please enter your verification details to claim this item.'], 400);
    }

    $stmt = $pdo->prepare("SELECT id, title, type, status, user_id, reporter_name, reporter_email FROM items WHERE id = ?");
    $stmt->execute([$itemId]);
    $item = $stmt->fetch();

    if (!$item) respond(['error' => 'Item not found.'], 404);
    if ($item['status'] === 'resolved') respond(['error' => 'This item has already been claimed.'], 400);
    if ($item['type'] !== 'found') respond(['error' => 'Claims can only be submitted on Found reports.'], 400);

    $isOwner = ((int)$item['user_id'] === (int)$user['id'])
        || (strcasecmp((string)$item['reporter_email'], (string)$user['email']) === 0);
    if ($isOwner) {
        respond(['error' => 'You cannot submit a claim on your own report.'], 400);
    }

    // Prevent duplicate active claim from the same user on the same item
    $dup = $pdo->prepare("SELECT id, status FROM claims WHERE item_id = ? AND claimant_id = ? AND status IN ('pending', 'approved')");
    $dup->execute([$itemId, $user['id']]);
    if ($dup->fetch()) {
        respond(['error' => 'You already have an active claim on this item.'], 409);
    }

    $ins = $pdo->prepare("
        INSERT INTO claims (item_id, claimant_id, answer, status, ip_address)
        VALUES (?, ?, ?, 'pending', ?)
    ");
    $ins->execute([$itemId, $user['id'], $answer, getClientIp()]);

    // Notify the finder via SMTP email
    if (!empty($item['reporter_email'])) {
        $finderName = $item['reporter_name'] ?: 'Finder';
        $subject    = "ReclaimX: New Ownership Claim on \"{$item['title']}\"";
        $bodyText   = "Hello {$finderName},\r\n\r\n"
                    . "{$user['name']} ({$user['email']}) submitted an ownership verification claim for your found report:\r\n"
                    . "Item: {$item['title']}\r\n"
                    . "Submitted Verification Answer: \"{$answer}\"\r\n\r\n"
                    . "Please log in to the ReclaimX Campus Portal to review their answer and approve or reject the claim.";
        @sendNotificationMail((string)$item['reporter_email'], $subject, $bodyText);
    }

    respond(['success' => true, 'message' => 'Claim submitted! The finder has been notified to review your answer.']);
}

if ($action === 'review_claim' && $method === 'PUT') {
    $user     = requireLogin();
    $body     = getJsonBody();
    $claimId  = (int)($body['claim_id'] ?? 0);
    $decision = (string)($body['decision'] ?? '');

    if ($claimId <= 0 || !in_array($decision, ['approved', 'rejected'], true)) {
        respond(['error' => 'Invalid claim review request.'], 400);
    }

    $stmt = $pdo->prepare("
        SELECT
            c.id,
            c.item_id,
            c.status,
            u.name AS claimant_name,
            u.email AS claimant_email,
            i.title AS item_title,
            i.location AS item_location,
            i.user_id,
            i.reporter_name,
            i.reporter_email,
            i.reporter_phone,
            i.status AS item_status
        FROM claims c
        JOIN items i ON i.id = c.item_id
        JOIN users u ON u.id = c.claimant_id
        WHERE c.id = ?
    ");
    $stmt->execute([$claimId]);
    $row = $stmt->fetch();

    if (!$row) respond(['error' => 'Claim not found.'], 404);

    $isOwner = ((int)$row['user_id'] === (int)$user['id'])
        || (strcasecmp((string)$row['reporter_email'], (string)$user['email']) === 0);
    $isAdmin = ($user['role'] === 'admin');

    if (!$isOwner && !$isAdmin) {
        respond(['error' => 'Only the finder or an admin can review this claim.'], 403);
    }

    if ($decision === 'approved') {
        $pin = str_pad((string)random_int(0, 9999), 4, '0', STR_PAD_LEFT);
        $pdo->beginTransaction();
        try {
            // Reject any other pending claims on this item
            $rejOthers = $pdo->prepare("UPDATE claims SET status = 'rejected' WHERE item_id = ? AND id <> ? AND status = 'pending'");
            $rejOthers->execute([$row['item_id'], $claimId]);

            $app = $pdo->prepare("UPDATE claims SET status = 'approved', handover_pin = ? WHERE id = ?");
            $app->execute([$pin, $claimId]);

            $pdo->commit();
        } catch (Throwable $e) {
            $pdo->rollBack();
            respond(['error' => 'Failed to approve claim.'], 500);
        }

        // Email claimant with 4-digit Handover PIN & finder contact info
        if (!empty($row['claimant_email'])) {
            $finderContact = ($row['reporter_name'] ?: 'Finder')
                . (!empty($row['reporter_email']) ? " ({$row['reporter_email']})" : '')
                . (!empty($row['reporter_phone']) ? " | Phone: {$row['reporter_phone']}" : '');
            $subject  = "ReclaimX: Your Claim for \"{$row['item_title']}\" was Approved!";
            $bodyText = "Hello {$row['claimant_name']},\r\n\r\n"
                      . "Great news! Your ownership verification claim for \"{$row['item_title']}\" (Location: {$row['item_location']}) has been approved.\r\n\r\n"
                      . "Your 4-Digit Handover PIN: {$pin}\r\n"
                      . "Finder Contact Details: {$finderContact}\r\n\r\n"
                      . "Please coordinate pickup on campus and share this 4-digit PIN with the finder to complete the handover.";
            @sendNotificationMail((string)$row['claimant_email'], $subject, $bodyText);
        }

        respond(['success' => true, 'message' => 'Claim approved! Ask the claimant for their 4-digit Handover PIN during pickup.']);
    } else {
        $rej = $pdo->prepare("UPDATE claims SET status = 'rejected', handover_pin = NULL WHERE id = ?");
        $rej->execute([$claimId]);

        if (!empty($row['claimant_email'])) {
            $subject  = "ReclaimX: Update on Your Claim for \"{$row['item_title']}\"";
            $bodyText = "Hello {$row['claimant_name']},\r\n\r\n"
                      . "Your ownership verification claim for \"{$row['item_title']}\" was not approved by the finder.\r\n"
                      . "If you believe this is your item, you may log in to ReclaimX and submit a new claim with more specific identifying details.";
            @sendNotificationMail((string)$row['claimant_email'], $subject, $bodyText);
        }

        respond(['success' => true, 'message' => 'Claim rejected.']);
    }
}

if ($action === 'verify_handover' && $method === 'PUT') {
    $user    = requireLogin();
    $body    = getJsonBody();
    $claimId = (int)($body['claim_id'] ?? 0);
    $pin     = trim((string)($body['pin'] ?? ''));

    if ($claimId <= 0 || !preg_match('/^\d{4}$/', $pin)) {
        respond(['error' => 'Please enter a valid 4-digit Handover PIN.'], 400);
    }

    $stmt = $pdo->prepare("
        SELECT c.id, c.item_id, c.status, c.handover_pin, i.user_id, i.reporter_email
        FROM claims c
        JOIN items i ON i.id = c.item_id
        WHERE c.id = ?
    ");
    $stmt->execute([$claimId]);
    $row = $stmt->fetch();

    if (!$row) respond(['error' => 'Approved claim not found.'], 404);

    $isOwner = ((int)$row['user_id'] === (int)$user['id'])
        || (strcasecmp((string)$row['reporter_email'], (string)$user['email']) === 0);
    $isAdmin = ($user['role'] === 'admin');

    if (!$isOwner && !$isAdmin) {
        respond(['error' => 'Only the finder or an admin can verify handover.'], 403);
    }
    if ($row['status'] !== 'approved' || !$row['handover_pin']) {
        respond(['error' => 'This claim is not awaiting handover PIN verification.'], 400);
    }
    if (!hash_equals((string)$row['handover_pin'], $pin)) {
        respond(['error' => 'Incorrect 4-digit Handover PIN. Please verify with the claimant.'], 400);
    }

    $pdo->beginTransaction();
    try {
        $upd = $pdo->prepare("UPDATE items SET status = 'resolved', resolved_at = COALESCE(resolved_at, NOW()) WHERE id = ?");
        $upd->execute([$row['item_id']]);

        // Auto-close any remaining pending claims on this item so none are left orphaned
        $closeClaims = $pdo->prepare("UPDATE claims SET status = 'rejected' WHERE item_id = ? AND status = 'pending'");
        $closeClaims->execute([$row['item_id']]);

        $pdo->commit();
    } catch (Throwable $e) {
        $pdo->rollBack();
        respond(['error' => 'Failed to complete handover verification.'], 500);
    }

    respond(['success' => true, 'message' => 'Handover verified! Item marked as Claimed.']);
}

/* ---------------- ITEMS CRUD + 7-DAY IMAGE PURGE ---------------- */
if ($action === '' && $method === 'GET') {
    // Automatically purge images of items claimed more than 7 days ago
    cleanupClaimedImages($pdo);

    $user    = currentUser();
    $userId  = $user ? (int)$user['id'] : 0;
    $userEm  = $user ? strtolower((string)$user['email']) : '';
    $isAdmin = $user && (($user['role'] ?? '') === 'admin');

    // Keep active items at the top and claimed (resolved) items pinned to the bottom
    $stmt = $pdo->query("
        SELECT * FROM items
        ORDER BY (status = 'resolved') ASC, created_at DESC, id DESC
    ");
    $rows = $stmt->fetchAll();

    // Load claims visible to the current logged-in user (as finder, claimant, or admin)
    $claimsByItem = [];
    if ($user) {
        $cStmt = $pdo->query("
            SELECT
                c.id,
                c.item_id,
                c.claimant_id,
                u.name AS claimant_name,
                u.email AS claimant_email,
                c.answer,
                c.status,
                c.handover_pin,
                c.created_at
            FROM claims c
            JOIN users u ON u.id = c.claimant_id
            ORDER BY c.created_at DESC, c.id DESC
        ");
        foreach ($cStmt->fetchAll() as $c) {
            $claimsByItem[(int)$c['item_id']][] = $c;
        }
    }

    foreach ($rows as &$item) {
        $itemId  = (int)$item['id'];
        $isOwner = $user && (
            ((int)$item['user_id'] === $userId)
            || ($userEm !== '' && strtolower((string)$item['reporter_email']) === $userEm)
        );

        // Hide contact PII from unauthenticated visitors
        if (!$user) {
            $item['reporter_name']  = null;
            $item['reporter_email'] = null;
            $item['reporter_phone'] = null;
        }

        // Never return image_url for resolved/claimed items
        if ($item['status'] === 'resolved') {
            $item['image_url'] = null;
        }

        // Return secret_question to logged-in users so claimants see the prompt to answer,
        // while keeping it hidden from logged-out visitors.
        $hasQuestion = !empty(trim((string)($item['secret_question'] ?? '')));
        $item['has_secret_question'] = $hasQuestion;
        if (!$user) {
            unset($item['secret_question']);
        }

        // Attach scoped claims for this item
        $item['claims'] = [];
        if ($user && isset($claimsByItem[$itemId])) {
            foreach ($claimsByItem[$itemId] as $c) {
                $isClaimant = ((int)$c['claimant_id'] === $userId);
                if ($isOwner || $isAdmin) {
                    // Finder sees claimant details & answer, NOT the handover_pin (claimant gives it in person)
                    $finderCopy = $c;
                    if (!$isAdmin) {
                        unset($finderCopy['handover_pin']);
                    }
                    $item['claims'][] = $finderCopy;
                } elseif ($isClaimant) {
                    // Claimant sees their own claim status & 4-digit handover PIN once approved
                    $item['claims'][] = $c;
                }
            }
        }
    }
    unset($item);

    respond($rows);
}

if ($action === '' && $method === 'POST') {
    $user           = requireLogin();
    $type           = (string)($_POST['type'] ?? 'lost');
    $title          = trim((string)($_POST['title'] ?? ''));
    $itemCat        = trim((string)($_POST['item'] ?? ''));
    $color          = trim((string)($_POST['color'] ?? ''));
    $location       = trim((string)($_POST['location'] ?? ''));
    $date           = trim((string)($_POST['date'] ?? date('Y-m-d')));
    $reporterName   = trim((string)($user['name'] ?? ($_POST['reporter_name'] ?? '')));
    $reporterEmail  = trim((string)($user['email'] ?? ($_POST['reporter_email'] ?? '')));
    $reporterPhone  = preg_replace('/[^0-9]/', '', (string)($_POST['reporter_phone'] ?? ''));
    $description    = trim((string)($_POST['description'] ?? ''));
    $secretQuestion = ($type === 'found') ? trim((string)($_POST['secret_question'] ?? '')) : '';

    if (!in_array($type, ['lost', 'found'], true) || $title === '' || $itemCat === '' || $color === '' || $location === '') {
        respond(['error' => 'Title, item, color, and location are required.'], 400);
    }

    $imageUrl = null;
    if (!empty($_FILES['image'])) {
        $imageUrl = saveUploadedImage($_FILES['image']);
    }

    $ins = $pdo->prepare("
        INSERT INTO items
            (user_id, type, title, item, color, location, date, reporter_name, reporter_email, reporter_phone, description, secret_question, image_url, status)
        VALUES
            (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active')
    ");
    $ins->execute([
        $user['id'],
        $type,
        $title,
        $itemCat,
        $color,
        $location,
        $date,
        $reporterName,
        $reporterEmail,
        $reporterPhone,
        $description,
        $secretQuestion !== '' ? $secretQuestion : null,
        $imageUrl,
    ]);

    respond(['success' => true, 'id' => (int)$pdo->lastInsertId()], 201);
}

if ($action === '' && $method === 'PUT') {
    $user = requireLogin();
    $body = getJsonBody();
    $id   = (int)($body['id'] ?? 0);

    if ($id <= 0) respond(['error' => 'Invalid item ID.'], 400);

    $stmt = $pdo->prepare("SELECT id, type, user_id, reporter_email FROM items WHERE id = ?");
    $stmt->execute([$id]);
    $item = $stmt->fetch();

    if (!$item) respond(['error' => 'Item not found.'], 404);

    $isOwner = ((int)$item['user_id'] === (int)$user['id'])
        || (strcasecmp((string)$item['reporter_email'], (string)$user['email']) === 0);
    $isAdmin = ($user['role'] === 'admin');

    if (!$isOwner && !$isAdmin) {
        respond(['error' => 'You do not have permission to mark this item as claimed.'], 403);
    }

    // Found items must go through Claim Approval + 4-digit Handover PIN verification unless overridden by an admin
    if ($item['type'] === 'found' && !$isAdmin) {
        respond(['error' => 'Found items must be resolved by approving a claim and verifying the 4-digit Handover PIN.'], 400);
    }

    $pdo->beginTransaction();
    try {
        $upd = $pdo->prepare("UPDATE items SET status = 'resolved', resolved_at = COALESCE(resolved_at, NOW()) WHERE id = ?");
        $upd->execute([$id]);

        // Close out any leftover pending claims on this item
        $closeClaims = $pdo->prepare("UPDATE claims SET status = 'rejected' WHERE item_id = ? AND status = 'pending'");
        $closeClaims->execute([$id]);

        $pdo->commit();
    } catch (Throwable $e) {
        $pdo->rollBack();
        respond(['error' => 'Failed to update item status.'], 500);
    }

    respond(['success' => true]);
}

if ($action === '' && $method === 'DELETE') {
    $user = requireLogin();
    $body = getJsonBody();
    $id   = (int)($body['id'] ?? 0);

    if ($id <= 0) respond(['error' => 'Invalid item ID.'], 400);

    $stmt = $pdo->prepare("SELECT id, user_id, reporter_email, image_url FROM items WHERE id = ?");
    $stmt->execute([$id]);
    $item = $stmt->fetch();

    if (!$item) respond(['error' => 'Item not found.'], 404);

    $isOwner = ((int)$item['user_id'] === (int)$user['id'])
        || (strcasecmp((string)$item['reporter_email'], (string)$user['email']) === 0);
    $isAdmin = ($user['role'] === 'admin');

    if (!$isOwner && !$isAdmin) {
        respond(['error' => 'You do not have permission to delete this report.'], 403);
    }

    // Permanently delete associated image file from uploads/
    if (!empty($item['image_url'])) {
        deleteItemImage($item['image_url']);
    }

    $del = $pdo->prepare("DELETE FROM items WHERE id = ?");
    $del->execute([$id]);

    respond(['success' => true]);
}

respond(['error' => 'Endpoint not found.'], 404);
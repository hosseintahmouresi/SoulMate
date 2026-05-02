<?php
/**
 * SoulMate Messenger - Configuration File
 * تنظیمات دیتابیس و ثابت‌های پروژه
 */

// جلوگیری از نمایش خطاها در خروجی (در پروداکشن غیرفعال شود)
error_reporting(E_ALL);
ini_set('display_errors', 0);

// تنظیمات دیتابیس - این مقادیر را با اطلاعات هاست خود جایگزین کنید
define('DB_HOST', 'localhost');
define('DB_NAME', 'نام_دیتابیس_شما'); // نام دیتابیس خود را اینجا وارد کنید
define('DB_USER', 'نام_کاربری_دیتابیس'); // یوزرنیم دیتابیس
define('DB_PASS', 'رمز_دیتابیس'); // پسورد دیتابیس
define('DB_CHARSET', 'utf8mb4');

// تنظیمات امنیتی
define('SITE_URL', 'https://yourdomain.com/soulmate'); // آدرس سایت خود را وارد کنید
define('SESSION_LIFETIME', 86400); // 24 ساعت
define('MAX_LOGIN_ATTEMPTS', 5);
define('LOCKOUT_TIME', 60); // 1 دقیقه

// تنظیمات آپلود فایل
define('UPLOAD_DIR', __DIR__ . '/assets/uploads/');
define('MAX_FILE_SIZE_IMAGE', 5 * 1024 * 1024); // 5MB
define('MAX_FILE_SIZE_VIDEO', 50 * 1024 * 1024); // 50MB
define('MAX_FILE_SIZE_AUDIO', 50 * 1024 * 1024); // 50MB
define('ALLOWED_IMAGE_TYPES', ['image/jpeg', 'image/png', 'image/gif', 'image/webp']);
define('ALLOWED_VIDEO_TYPES', ['video/mp4', 'video/webm', 'video/ogg']);
define('ALLOWED_AUDIO_TYPES', ['audio/mpeg', 'audio/ogg', 'audio/wav']);

// ایجاد اتصال به دیتابیس
function getDBConnection() {
    try {
        $dsn = "mysql:host=" . DB_HOST . ";dbname=" . DB_NAME . ";charset=" . DB_CHARSET;
        $options = [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
        ];
        return new PDO($dsn, DB_USER, DB_PASS, $options);
    } catch (PDOException $e) {
        error_log("Database connection failed: " . $e->getMessage());
        http_response_code(500);
        echo json_encode(['error' => 'اتصال به پایگاه داده برقرار نشد']);
        exit;
    }
}

// شروع سشن امن
function startSecureSession() {
    if (session_status() === PHP_SESSION_NONE) {
        ini_set('session.cookie_httponly', 1);
        ini_set('session.use_strict_mode', 1);
        ini_set('session.cookie_secure', 1); // فقط در HTTPS
        ini_set('session.cookie_samesite', 'Strict');
        session_start();
    }
    
    // بررسی انقضای سشن
    if (isset($_SESSION['expires_at']) && time() > $_SESSION['expires_at']) {
        session_destroy();
        return false;
    }
    
    // تمدید سشن
    if (isset($_SESSION['user_id'])) {
        $_SESSION['expires_at'] = time() + SESSION_LIFETIME;
    }
    
    return true;
}

// تولید توکن CSRF
function generateCSRFToken() {
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

// بررسی توکن CSRF
function verifyCSRFToken($token) {
    return isset($_SESSION['csrf_token']) && hash_equals($_SESSION['csrf_token'], $token);
}

// بررسی Rate Limiting
function checkRateLimit($identifier, $maxAttempts = MAX_LOGIN_ATTEMPTS, $lockoutTime = LOCKOUT_TIME) {
    $db = getDBConnection();
    $stmt = $db->prepare("SELECT attempts, last_attempt FROM login_attempts WHERE identifier = ?");
    $stmt->execute([$identifier]);
    $result = $stmt->fetch();
    
    if ($result) {
        $attempts = $result['attempts'];
        $lastAttempt = strtotime($result['last_attempt']);
        
        if ($attempts >= $maxAttempts && (time() - $lastAttempt) < $lockoutTime) {
            return false; // قفل است
        }
        
        // ریست کردن اگر زمان گذشته
        if ((time() - $lastAttempt) > $lockoutTime) {
            $stmt = $db->prepare("UPDATE login_attempts SET attempts = 0 WHERE identifier = ?");
            $stmt->execute([$identifier]);
            return true;
        }
    }
    
    return true;
}

// ثبت تلاش ناموفق
function recordFailedAttempt($identifier) {
    $db = getDBConnection();
    $stmt = $db->prepare("
        INSERT INTO login_attempts (identifier, attempts, last_attempt) 
        VALUES (?, 1, NOW())
        ON DUPLICATE KEY UPDATE 
        attempts = attempts + 1, 
        last_attempt = NOW()
    ");
    $stmt->execute([$identifier]);
}

// پاک‌سازی ورودی‌ها برای جلوگیری از XSS
function sanitizeInput($input) {
    if (is_array($input)) {
        return array_map('sanitizeInput', $input);
    }
    return htmlspecialchars(trim($input), ENT_QUOTES, 'UTF-8');
}

// بررسی اینکه آیا کاربر لاگین است
function isLoggedIn() {
    return isset($_SESSION['user_id']) && isset($_SESSION['username']);
}

// دریافت اطلاعات کاربر فعلی
function getCurrentUser() {
    if (!isLoggedIn()) {
        return null;
    }
    
    $db = getDBConnection();
    $stmt = $db->prepare("SELECT id, username, full_name, avatar_url, public_key FROM sm_users WHERE id = ?");
    $stmt->execute([$_SESSION['user_id']]);
    return $stmt->fetch();
}

// ایجاد پوشه آپلود اگر وجود ندارد
if (!file_exists(UPLOAD_DIR)) {
    mkdir(UPLOAD_DIR, 0755, true);
}

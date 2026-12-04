# 🛡️ ReclaimX — Cloud Campus Belongings Portal

ReclaimX is a full-stack campus lost-and-found web portal designed to help students and administrators report, track, and reunite misplaced belongings in real time.

## ✨ Key Features

* **OTP Email Verification (PHPMailer + External SMTP):** Secures account registration and password resets using hashed, 10-minute expiring 6-digit one-time passcodes with attempt lockouts and request cooldowns.

* **Campus Domain & Admin Passcode Access Control:** Restricts standard student accounts to institutional email addresses (`@college.edu`), while allowing authorized administrators to unlock personal email registration via a timing-safe Admin Passcode check.

* **Role-Based Access Control (RBAC) & PII Privacy:**

  * **Guests:** Browse live lost/found items and public details while reporter emails and phone numbers remain masked.

  * **Registered Users:** File lost/found reports with client-side image compression, track personal submissions, and mark own items as claimed.

  * **System Admins:** Promote/demote users in the Admin Directory, moderate all posts, resolve matched pairs, and export filtered records to CSV.

* **Smart Attribute Cross-Matcher & Similar Reports:** Automatically calculates weighted similarity scores across **Item Type (40%)**, **Color (30%)**, **Location (30%)**, and **Shared Keywords (+20%)** to surface high-confidence lost-and-found matches.

* **Natural Search, QR Sharing & Dual Themes:** Search using everyday phrases or `key:value` filters, generate shareable QR codes for any item, switch between Grid/List views, and toggle between **Majestic Gold** and **Imperial Indigo** themes.

* **Interactive Media & Lightbox:** Drag-and-drop image uploads (`JPG`, `PNG`, `WEBP`, `GIF`) with automatic compression and a full-screen zoom/rotate lightbox viewer.

## 🛠️ Tech Stack

* **Frontend:** HTML5, Custom CSS3 (CSS Variables + Responsive Grid/Flexbox), Vanilla JavaScript (ES6+ Fetch API), Lucide Icons, QRCode.js

* **Backend:** PHP 8+ (RESTful JSON API with `HttpOnly`/`SameSite` sessions and CSRF token protection)

* **Database:** MySQL / MariaDB (`PDO` with native prepared statements)

* **Email Delivery:** PHPMailer (External SMTP over TLS/SSL)

## 📂 Project Structure

```text
reclaimx/
├── index.html              # Single-page responsive frontend UI & client logic
├── api.php                 # Hardened REST API (Auth, OTP, RBAC, Items CRUD, Upload validation)
├── config.example.php      # Safe template for DB, Admin Secret, and SMTP constants
├── config.php              # Real DB, Admin Secret, and SMTP credentials (ignored in Git)
├── schema.sql              # MySQL database schema & initial tables
├── PHPMailer/              # PHPMailer library files for external SMTP delivery
├── uploads/                # User-uploaded item images (ignored in Git)
│   ├── .htaccess           # Disables PHP/script execution inside uploads/
│   └── .gitkeep            # Preserves directory structure in Git
└── .gitignore              # Excludes config.php, uploaded photos, and IDE files
```

## 🚀 Local Setup (XAMPP)

1. **Clone the repository** into your XAMPP `htdocs` folder:

   ```bash
   cd C:\xampp\htdocs
   git clone https://github.com/pandarabinarayan313-debug/ReclaimX.git reclaimx
   ```

2. **Start Services:** Open the **XAMPP Control Panel** and start **Apache** and **MySQL**.

3. **Import the Database:**

   * Open `http://localhost/phpmyadmin/`

   * Create a database (e.g., `reclaimx`) and import `schema.sql` to create the `users` and `items` tables.

4. **Configure `config.php`:**
   Copy `config.example.php` to `config.php` and fill in your local database and SMTP credentials:

   ```php
   <?php
   define('DB_HOST', 'localhost');
   define('DB_NAME', 'reclaimx');
   define('DB_USER', 'root');
   define('DB_PASS', '');

   define('ADMIN_SECRET', 'your-secret-admin-code');
   define('CAMPUS_DOMAIN', '@college.edu');

   define('SMTP_HOST', 'smtp.gmail.com');
   define('SMTP_PORT', 587);
   define('SMTP_USER', 'your-sender-email@gmail.com');
   define('SMTP_PASS', 'your-16-char-app-password');
   define('SMTP_FROM_NAME', 'ReclaimX Campus Portal');
   ```

5. **Launch the App:** Visit `http://localhost/reclaimx/` in your browser.

## 🌐 Production Deployment (InfinityFree)

1. Create a MySQL database in your InfinityFree control panel and import `schema.sql` via phpMyAdmin.

2. Create `config.php` locally with your InfinityFree MySQL credentials, a strong `ADMIN_SECRET`, and your external SMTP credentials.

3. Upload `index.html`, `api.php`, `config.php`, the `PHPMailer/` folder, and `uploads/.htaccess` into your site's `htdocs/` directory.

## 🔒 Security & Git Hygiene

* **SQL Injection Protection:** All database queries use `PDO` with `ATTR_EMULATE_PREPARES => false` and parameterized statements.

* **XSS & CSP Hardening:** User-submitted values are HTML-escaped before DOM insertion, image URLs are sanitized, and a Content Security Policy restricts external script/resource origins.

* **CSRF & Session Security:** State-changing requests (`POST`, `PUT`, `DELETE`) require a session-bound `X-CSRF-Token` header alongside `HttpOnly` and `SameSite=Lax` cookies.

* **Upload Defense-in-Depth:** Uploaded files are verified via `finfo_file()` MIME inspection and `getimagesize()`, renamed with cryptographically random filenames, and locked down against execution via `uploads/.htaccess`.

* **Secret Isolation:** `config.php` is listed in `.gitignore` so production database, admin, and SMTP credentials never reach GitHub.

## 👥 Credits

Developed by **Team InfernoX**
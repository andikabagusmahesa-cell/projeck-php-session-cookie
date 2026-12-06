<?php
/*
 TUGAS PERTEMUAN 8 - SESSION DAN COOKIE
 Nama : I Made Andika Bagus Mahesa
 NIM  : 250030539
 Materi: Session, Cookie, Keamanan Session, dan RBAC

 Aplikasi satu file untuk latihan. Jalankan melalui XAMPP/Laragon:
 simpan sebagai index.php di folder htdocs, lalu buka http://localhost/nama-folder/
 Akun demo: admin/admin123, editor/editor123, viewer/viewer123.
 Catatan: akun dan data demo disimpan sementara untuk praktik, bukan sistem produksi.
*/

declare(strict_types=1);

$isHttps = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
ini_set('session.use_strict_mode', '1');
ini_set('session.use_only_cookies', '1');
session_set_cookie_params([
    'lifetime' => 0,
    'path' => '/',
    'secure' => $isHttps,
    'httponly' => true,
    'samesite' => 'Lax'
]);
session_start();

function h($value): string {
    return htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8');
}
function go(string $query = ''): never {
    header('Location: index.php' . ($query !== '' ? '?' . $query : ''));
    exit;
}
function flash(string $message): void {
    $_SESSION['flash'] = $message;
}
function requireLogin(): void {
    if (empty($_SESSION['login'])) {
        flash('Silakan login terlebih dahulu untuk membuka halaman tersebut.');
        go('page=login');
    }
}
function requireRole(array $allowed): void {
    requireLogin();
    if (!in_array($_SESSION['role'] ?? '', $allowed, true)) {
        http_response_code(403);
        exit('<h1>403 - Akses ditolak</h1><p>Role akun Anda tidak memiliki izin membuka halaman ini.</p><p><a href="index.php">Kembali</a></p>');
    }
}

/* Logout lengkap: hapus data session, cookie session, dan session di server. */
if (isset($_GET['logout'])) {
    $_SESSION = [];
    if (ini_get('session.use_cookies')) {
        $p = session_get_cookie_params();
        setcookie(session_name(), '', [
            'expires' => time() - 42000,
            'path' => $p['path'],
            'domain' => $p['domain'],
            'secure' => $p['secure'],
            'httponly' => $p['httponly'],
            'samesite' => 'Lax'
        ]);
    }
    session_destroy();
    header('Location: index.php?page=login&msg=logout');
    exit;
}

/* Pengecekan fingerprint sederhana dan idle timeout 2 menit. */
if (!empty($_SESSION['login'])) {
    $currentAgent = hash('sha256', $_SERVER['HTTP_USER_AGENT'] ?? '');
    if (!hash_equals((string)($_SESSION['agent_hash'] ?? ''), $currentAgent)) {
        $_SESSION = [];
        session_destroy();
        header('Location: index.php?page=login&msg=agent');
        exit;
    }
    if (isset($_SESSION['last_activity']) && time() - (int)$_SESSION['last_activity'] > 120) {
        $_SESSION = [];
        session_destroy();
        header('Location: index.php?page=login&msg=expired');
        exit;
    }
    $_SESSION['last_activity'] = time();
}

/* Akun demo. Pada aplikasi nyata, data akun harus berasal dari database.
   Password contoh di sini menggunakan hash, lalu diverifikasi dengan password_verify(). */
$users = [
    'admin'  => ['hash' => password_hash('admin123', PASSWORD_DEFAULT), 'role' => 'admin'],
    'editor' => ['hash' => password_hash('editor123', PASSWORD_DEFAULT), 'role' => 'editor'],
    'viewer' => ['hash' => password_hash('viewer123', PASSWORD_DEFAULT), 'role' => 'viewer'],
];

$page = (string)($_GET['page'] ?? 'home');
$allowedPages = ['home', 'login', 'admin', 'editor', 'crud', 'cart', 'cookie', 'theory', 'audit'];
if (!in_array($page, $allowedPages, true)) $page = 'home';

/* Proses login + regenerate ID untuk mencegah session fixation. */
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['do_login'])) {
    $username = trim((string)($_POST['username'] ?? ''));
    $password = (string)($_POST['password'] ?? '');
    if (isset($users[$username]) && password_verify($password, $users[$username]['hash'])) {
        session_regenerate_id(true);
        $_SESSION['login'] = true;
        $_SESSION['username'] = $username;
        $_SESSION['role'] = $users[$username]['role'];
        $_SESSION['agent_hash'] = hash('sha256', $_SERVER['HTTP_USER_AGENT'] ?? '');
        $_SESSION['login_time'] = time();
        $_SESSION['last_activity'] = time();
        $_SESSION['visit_counter'] = $_SESSION['visit_counter'] ?? 0;
        $count = (int)($_COOKIE['login_count'] ?? 0) + 1;
        setcookie('login_count', (string)$count, [
            'expires' => time() + 30 * 24 * 3600,
            'path' => '/',
            'secure' => $isHttps,
            'httponly' => true,
            'samesite' => 'Lax'
        ]);
        flash('Login berhasil. Session ID telah diperbarui.');
        go('page=home');
    }
    flash('Login gagal. Username atau password tidak sesuai.');
    go('page=login');
}

/* Counter session dan tombol reset. */
if (isset($_GET['count_visit'])) {
    $_SESSION['visit_counter'] = (int)($_SESSION['visit_counter'] ?? 0) + 1;
    go('page=home');
}
if (isset($_GET['reset_counter'])) {
    $_SESSION['visit_counter'] = 0;
    go('page=home');
}

/* Operasi keranjang: id produk dan jumlah disimpan dalam $_SESSION['cart']. */
$products = [
    'P01' => ['name' => 'Buku PHP', 'price' => 50000],
    'P02' => ['name' => 'Mouse', 'price' => 75000],
    'P03' => ['name' => 'Keyboard', 'price' => 120000]
];
if (isset($_GET['add_cart'])) {
    $id = (string)$_GET['add_cart'];
    if (isset($products[$id])) {
        $_SESSION['cart'][$id] = (int)($_SESSION['cart'][$id] ?? 0) + 1;
        flash('Produk ditambahkan ke keranjang.');
    }
    go('page=cart');
}
if (isset($_GET['clear_cart'])) {
    unset($_SESSION['cart']);
    go('page=cart');
}

/* Cookie tema: disimpan 30 hari dan dapat dihapus dengan reset. */
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['save_theme'])) {
    $theme = (($_POST['theme'] ?? 'light') === 'dark') ? 'dark' : 'light';
    setcookie('theme', $theme, [
        'expires' => time() + 30 * 24 * 3600, 'path' => '/',
        'secure' => $isHttps, 'httponly' => true, 'samesite' => 'Lax'
    ]);
    go('page=cookie');
}
if (isset($_GET['reset_theme'])) {
    setcookie('theme', '', [
        'expires' => time() - 3600, 'path' => '/',
        'secure' => $isHttps, 'httponly' => true, 'samesite' => 'Lax'
    ]);
    go('page=cookie');
}

/* Cookie nama pengunjung dan banner persetujuan. */
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['save_name'])) {
    $visitor = trim((string)($_POST['visitor_name'] ?? ''));
    setcookie('visitor_name', $visitor, [
        'expires' => time() + 30 * 24 * 3600, 'path' => '/',
        'secure' => $isHttps, 'httponly' => true, 'samesite' => 'Lax'
    ]);
    go('page=cookie');
}
if (isset($_GET['consent'])) {
    setcookie('consent', 'yes', [
        'expires' => time() + 365 * 24 * 3600, 'path' => '/',
        'secure' => $isHttps, 'httponly' => true, 'samesite' => 'Lax'
    ]);
    go('page=cookie');
}

/* CRUD sederhana untuk latihan tugas mandiri. Data disimpan di session. */
if (!isset($_SESSION['items'])) {
    $_SESSION['items'] = [
        1 => ['name' => 'Contoh data pertama', 'description' => 'Data awal untuk demonstrasi CRUD.']
    ];
}
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['save_item'])) {
    requireRole(['admin', 'editor']);
    $id = (int)($_POST['item_id'] ?? 0);
    $name = trim((string)($_POST['item_name'] ?? ''));
    $description = trim((string)($_POST['item_description'] ?? ''));
    if ($name !== '') {
        if ($id > 0 && isset($_SESSION['items'][$id])) {
            $_SESSION['items'][$id] = ['name' => $name, 'description' => $description];
            flash('Data berhasil diperbarui.');
        } else {
            $newId = empty($_SESSION['items']) ? 1 : max(array_keys($_SESSION['items'])) + 1;
            $_SESSION['items'][$newId] = ['name' => $name, 'description' => $description];
            flash('Data berhasil ditambahkan.');
        }
    } else {
        flash('Nama data tidak boleh kosong.');
    }
    go('page=crud');
}
if (isset($_GET['delete_item'])) {
    requireRole(['admin']);
    unset($_SESSION['items'][(int)$_GET['delete_item']]);
    flash('Data berhasil dihapus.');
    go('page=crud');
}

/* Flash message hanya ditampilkan sekali lalu dihapus. */
$flashMessage = (string)($_SESSION['flash'] ?? '');
unset($_SESSION['flash']);

$theme = (($_COOKIE['theme'] ?? 'light') === 'dark') ? 'dark' : 'light';
$isLogin = !empty($_SESSION['login']);
$role = (string)($_SESSION['role'] ?? '');
$visitorName = (string)($_COOKIE['visitor_name'] ?? '');
$loginCount = (int)($_COOKIE['login_count'] ?? 0);

if ($page === 'admin') requireRole(['admin']);
if ($page === 'editor') requireRole(['admin', 'editor']);
if ($page === 'crud') requireLogin();

$cartTotal = 0;
$cartRows = $_SESSION['cart'] ?? [];
foreach ($cartRows as $id => $qty) {
    if (isset($products[$id])) $cartTotal += $products[$id]['price'] * (int)$qty;
}
?>
<!doctype html>
<html lang="id">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Tugas Pertemuan 8 - Session dan Cookie</title>
<style>
*{box-sizing:border-box}body{font-family:Arial,sans-serif;margin:0;background:#f2f4f7;color:#20242b;line-height:1.55}
main{max-width:980px;margin:24px auto;padding:16px}.hero,.card{background:#fff;border-radius:12px;padding:20px;margin:14px 0;box-shadow:0 2px 8px #0000000d}
h1,h2,h3{line-height:1.25}.hero h1{margin:0 0 8px}.muted,small{color:#687080}.nav{display:flex;flex-wrap:wrap;gap:8px;margin-top:14px}
a.btn,button{display:inline-block;border:0;border-radius:7px;padding:9px 13px;background:#2457c5;color:#fff;text-decoration:none;cursor:pointer;font-size:14px}
a.secondary{background:#5c6575}a.danger{background:#b83232}input,select,textarea{width:100%;max-width:500px;padding:10px;border:1px solid #c7ccd4;border-radius:7px;margin:5px 0 12px}
label{font-weight:600}table{width:100%;border-collapse:collapse;margin:10px 0}th,td{border:1px solid #ccd1d9;padding:9px;text-align:left;vertical-align:top}
.notice{padding:12px;background:#fff3cd;border-radius:8px;margin:12px 0}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f1f3f6;padding:12px;border-radius:8px}
.dark{background:#20242b;color:#eee}.dark .hero,.dark .card{background:#303640;color:#eee}.dark input,.dark textarea,.dark select{background:#242a33;color:#fff;border-color:#697386}.dark pre{background:#222831;color:#eee}.dark .muted,.dark small{color:#c3c8d1}
</style>
</head>
<body class="<?=h($theme)?>">
<main>
<header class="hero">
<p class="muted">STIKOM Bali · Tugas Pertemuan 8</p>
<h1>Session dan Cookie pada PHP</h1>
<p><strong>Nama:</strong> I Made Andika Bagus Mahesa<br><strong>NIM:</strong> 250030539</p>
<nav class="nav">
<a class="btn" href="index.php">Beranda</a>
<a class="btn secondary" href="index.php?page=cart">Keranjang</a>
<a class="btn secondary" href="index.php?page=cookie">Cookie</a>
<a class="btn secondary" href="index.php?page=theory">Jawaban Latihan</a>
<a class="btn secondary" href="index.php?page=audit">Audit Keamanan</a>
<?php if ($isLogin): ?>
<a class="btn secondary" href="index.php?page=crud">Aplikasi CRUD</a>
<?php if ($role === 'admin'): ?><a class="btn secondary" href="index.php?page=admin">Admin</a><?php endif; ?>
<?php if (in_array($role, ['admin','editor'], true)): ?><a class="btn secondary" href="index.php?page=editor">Editor</a><?php endif; ?>
<a class="btn danger" href="index.php?logout=1">Logout</a>
<?php else: ?><a class="btn" href="index.php?page=login">Login</a><?php endif; ?>
</nav>
</header>

<?php if ($flashMessage !== ''): ?><div class="notice"><?=h($flashMessage)?></div><?php endif; ?>

<?php if ($page === 'login'): ?>
<section class="card">
<h2>Login Pengguna</h2>
<p>Gunakan salah satu akun demo berikut untuk mencoba perbedaan role.</p>
<table><tr><th>Username</th><th>Password</th><th>Role</th></tr>
<tr><td>admin</td><td>admin123</td><td>Admin</td></tr>
<tr><td>editor</td><td>editor123</td><td>Editor</td></tr>
<tr><td>viewer</td><td>viewer123</td><td>Viewer</td></tr></table>
<form method="post">
<label>Username</label><input name="username" required>
<label>Password</label><input type="password" name="password" required>
<button name="do_login" value="1">Login</button>
</form>
<?php if (($_GET['msg'] ?? '') === 'expired'): ?><p class="notice">Sesi Anda berakhir karena tidak ada aktivitas selama 2 menit.</p><?php endif; ?>
<?php if (($_GET['msg'] ?? '') === 'logout'): ?><p class="notice">Anda berhasil logout.</p><?php endif; ?>
<?php if (($_GET['msg'] ?? '') === 'agent'): ?><p class="notice">Sesi dihentikan karena User-Agent berubah.</p><?php endif; ?>
</section>

<?php elseif ($page === 'home'): ?>
<section class="card">
<h2>Beranda</h2>
<?php if ($isLogin): ?>
<p>Selamat datang, <strong><?=h($_SESSION['username'])?></strong>. Role Anda adalah <strong><?=h($role)?></strong>.</p>
<p>Waktu login: <?=date('d-m-Y H:i:s', (int)$_SESSION['login_time'])?>. Batas idle timeout: 2 menit.</p>
<?php else: ?><p>Anda belum login. Silakan login untuk mencoba proteksi halaman dan aplikasi CRUD.</p><?php endif; ?>
<p>Jumlah login yang tercatat pada cookie browser ini: <strong><?=$loginCount?></strong> kali. Nilai cookie dapat diubah pengguna sehingga tidak cocok untuk data penting.</p>
</section>
<section class="card">
<h2>Latihan 2 - Counter Session</h2>
<p>Anda mengunjungi bagian counter ini <strong><?=(int)($_SESSION['visit_counter'] ?? 0)?></strong> kali.</p>
<a class="btn" href="index.php?count_visit=1">Tambah kunjungan</a>
<a class="btn secondary" href="index.php?reset_counter=1">Reset counter</a>
</section>
<section class="card">
<h2>Contoh proteksi halaman berdasarkan role</h2>
<div class="grid">
<div><h3>Admin</h3><p>Admin dapat membuka halaman admin, editor, dan beranda.</p></div>
<div><h3>Editor</h3><p>Editor dapat membuka halaman editor dan beranda, tetapi tidak dapat membuka halaman admin.</p></div>
<div><h3>Viewer</h3><p>Viewer hanya dapat melihat beranda dan data CRUD.</p></div>
</div>
</section>

<?php elseif ($page === 'admin'): ?>
<section class="card"><h2>Halaman Admin</h2><p>Halaman ini hanya dapat dibuka oleh role admin.</p><p>Admin memiliki izin mengelola data termasuk menghapus data pada aplikasi CRUD.</p></section>

<?php elseif ($page === 'editor'): ?>
<section class="card"><h2>Halaman Editor</h2><p>Halaman ini dapat dibuka oleh role admin dan editor. Viewer tidak memiliki akses.</p></section>

<?php elseif ($page === 'crud'): ?>
<section class="card">
<h2>Aplikasi CRUD Sederhana</h2>
<p>Pengguna yang sudah login dapat melihat data. Admin dan editor dapat menambah serta mengubah data. Hanya admin yang dapat menghapus data.</p>
<?php if (in_array($role, ['admin','editor'], true)): ?>
<h3>Tambah Data</h3>
<form method="post">
<label>Nama data</label><input name="item_name" required>
<label>Keterangan</label><textarea name="item_description" rows="3"></textarea>
<button name="save_item" value="1">Simpan data</button>
</form>
<?php endif; ?>
<table><tr><th>ID</th><th>Nama</th><th>Keterangan</th><th>Aksi</th></tr>
<?php foreach ($_SESSION['items'] as $id => $item): ?>
<tr><td><?= (int)$id ?></td><td><?=h($item['name'])?></td><td><?=h($item['description'])?></td><td>
<?php if ($role === 'admin'): ?><a class="btn danger" href="index.php?page=crud&delete_item=<?=(int)$id?>" onclick="return confirm('Hapus data ini?')">Hapus</a><?php else: ?>Lihat saja / tidak ada izin hapus<?php endif; ?>
</td></tr>
<?php endforeach; ?></table>
<p class="muted">Catatan: data CRUD contoh disimpan di session agar latihan dapat berjalan dalam satu file. Data akan hilang ketika session berakhir.</p>
</section>

<?php elseif ($page === 'cart'): ?>
<section class="card">
<h2>Latihan 2 - Keranjang Belanja</h2>
<p>Produk dan jumlahnya disimpan dalam array <code>$_SESSION['cart']</code>.</p>
<?php foreach ($products as $id => $product): ?>
<p><strong><?=h($product['name'])?></strong> — Rp<?=number_format($product['price'],0,',','.')?> <a class="btn" href="index.php?add_cart=<?=h($id)?>">Tambah ke keranjang</a></p>
<?php endforeach; ?>
<table><tr><th>Produk</th><th>Jumlah</th><th>Subtotal</th></tr>
<?php foreach ($cartRows as $id => $qty): if (!isset($products[$id])) continue; ?>
<tr><td><?=h($products[$id]['name'])?></td><td><?=(int)$qty?></td><td>Rp<?=number_format($products[$id]['price']*(int)$qty,0,',','.')?></td></tr>
<?php endforeach; ?>
<tr><th colspan="2">Total</th><th>Rp<?=number_format($cartTotal,0,',','.')?></th></tr></table>
<a class="btn danger" href="index.php?clear_cart=1">Kosongkan keranjang</a>
</section>

<?php elseif ($page === 'cookie'): ?>
<section class="card">
<h2>Latihan 3 - Pilihan Tema</h2>
<p>Tema tersimpan saat ini: <strong><?=h($theme)?></strong>. Cookie berlaku 30 hari.</p>
<form method="post"><label>Pilih tema</label><select name="theme"><option value="light">Terang</option><option value="dark">Gelap</option></select><button name="save_theme" value="1">Simpan tema</button></form>
<a class="btn secondary" href="index.php?reset_theme=1">Reset / hapus cookie tema</a>
</section>
<section class="card">
<h2>Latihan 3 - Sapaan Pengunjung</h2>
<?php if ($visitorName !== ''): ?><p>Selamat datang kembali, <strong><?=h($visitorName)?></strong>.</p><?php else: ?><p>Belum ada nama pengunjung yang disimpan.</p><?php endif; ?>
<form method="post"><label>Nama pengunjung</label><input name="visitor_name" value="<?=h($visitorName)?>" required><button name="save_name" value="1">Simpan nama di cookie</button></form>
<p class="muted">Nama ditampilkan menggunakan htmlspecialchars() agar tidak langsung mengeksekusi input HTML.</p>
</section>
<section class="card">
<h2>Latihan 3 - Banner Persetujuan</h2>
<?php if (($_COOKIE['consent'] ?? '') !== 'yes'): ?>
<p class="notice">Website ini menggunakan cookie untuk menyimpan preferensi latihan.</p><a class="btn" href="index.php?consent=1">Setuju</a>
<?php else: ?><p>Persetujuan sudah tersimpan pada cookie selama satu tahun.</p><?php endif; ?>
</section>

<?php elseif ($page === 'theory'): ?>
<section class="card">
<h2>Jawaban Latihan 1 - Konsep Session</h2>
<h3>A. Menemukan cookie session</h3>
<p>Cookie session PHP umumnya bernama <strong>PHPSESSID</strong>. Nilainya berupa ID unik yang dibuat server dan digunakan browser untuk menghubungkan request dengan data session di server. Expires biasanya tertulis <em>Session</em> jika cookie diatur berakhir saat browser ditutup.</p>
<p><strong>Cara pengamatan:</strong> jalankan aplikasi di localhost, login, buka Developer Tools browser, pilih Application/Storage lalu Cookies, pilih alamat localhost, kemudian catat nama, nilai, dan Expires yang benar-benar tampil. Nilai PHPSESSID berbeda pada setiap sesi, sehingga harus dicatat dari hasil percobaan sendiri.</p>
<h3>B. Klasifikasi penyimpanan data</h3>
<table><tr><th>Data</th><th>Penyimpanan terbaik</th><th>Alasan</th></tr>
<tr><td>Tema gelap</td><td>Cookie</td><td>Preferensi sederhana dapat diingat pada kunjungan berikutnya.</td></tr>
<tr><td>Isi keranjang</td><td>Session untuk tamu; database untuk akun yang login</td><td>Session cocok untuk keranjang sementara, sedangkan database membuat keranjang akun dapat tersimpan lintas perangkat.</td></tr>
<tr><td>Password</td><td>Database dalam bentuk hash</td><td>Password tidak boleh disimpan sebagai teks biasa di cookie atau session.</td></tr>
<tr><td>Jumlah kunjungan</td><td>Session untuk hitungan sementara; database untuk catatan permanen</td><td>Pemilihan tergantung apakah hitungan hanya untuk satu sesi atau harus tersimpan lama.</td></tr>
<tr><td>Role user</td><td>Database dan disalin ke session setelah login</td><td>Role harus diverifikasi di server dan tidak boleh dipercaya jika disimpan di cookie biasa.</td></tr></table>
<h3>C. Keranjang tamu dan keranjang setelah login</h3>
<p>Keranjang tamu sering disimpan dalam session. Jika cookie session berakhir saat browser ditutup, browser tidak lagi mengirim ID session yang sama sehingga keranjang sementara tidak dapat ditemukan. Setelah login, isi keranjang dapat dikaitkan dengan akun dan disimpan di database. Dengan begitu, keranjang dapat dimuat kembali setelah pengguna login.</p>
</section>
<section class="card">
<h2>Jawaban Latihan 2 - Session Dasar</h2>
<ol><li><strong>Counter kunjungan:</strong> jumlah kunjungan disimpan di <code>$_SESSION['visit_counter']</code>, ditambah setiap tombol tambah ditekan, dan dapat dikembalikan ke nol dengan tombol reset.</li><li><strong>Keranjang belanja:</strong> ID produk dan jumlah disimpan dalam array <code>$_SESSION['cart']</code>. Halaman keranjang menampilkan nama produk, jumlah, subtotal, dan total harga.</li><li><strong>Flash message:</strong> pesan login gagal disimpan ke <code>$_SESSION['flash']</code>. Pesan dibaca untuk ditampilkan satu kali, kemudian dihapus menggunakan <code>unset()</code>.</li></ol>
</section>
<section class="card">
<h2>Jawaban Latihan 3 - Operasi Cookie</h2>
<ol><li><strong>Pilihan tema:</strong> pilihan terang/gelap disimpan dengan <code>setcookie()</code> selama 30 hari, dibaca melalui <code>$_COOKIE</code>, dan tombol reset menghapus cookie dengan waktu kedaluwarsa di masa lalu.</li><li><strong>Sapaan pengunjung:</strong> nama disimpan pada cookie. Saat pengunjung kembali, halaman menampilkan sapaan dengan <code>htmlspecialchars()</code> agar input ditampilkan sebagai teks aman.</li><li><strong>Banner persetujuan:</strong> banner muncul jika cookie <code>consent</code> belum ada. Setelah tombol Setuju ditekan, cookie disimpan selama satu tahun dan banner tidak ditampilkan lagi.</li></ol>
</section>
<section class="card">
<h2>Jawaban Latihan 4 - Eksperimen dan Timeout</h2>
<h3>A. Manipulasi PHPSESSID</h3>
<p>Jika nilai PHPSESSID diubah menjadi nilai yang tidak dikenal server, aplikasi tidak dapat menemukan data session sebelumnya dan pengguna akan dianggap belum login atau mendapat session baru. Jika cookie dihapus, browser tidak lagi mengirim ID session lama sehingga status login pada session tersebut tidak dapat dilanjutkan. Hasil pengamatan dapat berbeda sesuai konfigurasi browser dan server.</p>
<h3>B. Idle timeout 2 menit</h3>
<p>Aplikasi menyimpan waktu aktivitas terakhir pada <code>$_SESSION['last_activity']</code>. Setiap request memperbarui waktunya. Jika selisih waktu lebih dari 120 detik, session dihapus dan pengguna diarahkan ke halaman login dengan pesan “Sesi Anda berakhir”.</p>
<h3>C. Fingerprint sederhana</h3>
<p>Hash User-Agent browser disimpan ketika login dan dibandingkan pada setiap request. Jika berbeda, session dihentikan. Kelemahannya: User-Agent bukan identitas perangkat yang kuat, dapat dipalsukan, dapat berubah setelah pembaruan browser, dan pengguna yang sama bisa keluar paksa jika nilai tersebut berubah. Karena itu fingerprint ini hanya contoh pembelajaran, bukan pengganti autentikasi yang kuat.</p>
</section>

<?php elseif ($page === 'audit'): ?>
<section class="card">
<h2>Latihan 5 - Audit Keamanan</h2>
<p>Potongan kode pada materi memiliki beberapa celah keamanan berikut.</p>
<table><tr><th>No.</th><th>Celah keamanan</th><th>Ancaman</th><th>Perbaikan</th></tr>
<tr><td>1</td><td>Username dan password ditulis langsung di kode, password plaintext.</td><td>Kredensial mudah diketahui jika kode bocor dan sulit dikelola.</td><td>Simpan hash password di database menggunakan password_hash(), lalu periksa dengan password_verify().</td></tr>
<tr><td>2</td><td>Tidak ada session_regenerate_id(true) setelah login.</td><td>Session fixation; penyerang dapat mencoba memakai ID session yang sudah diketahui.</td><td>Perbarui ID session setelah autentikasi berhasil.</td></tr>
<tr><td>3</td><td>Role disimpan dalam cookie.</td><td>Pengguna dapat mengubah cookie menjadi role admin dan mencoba menaikkan hak akses.</td><td>Simpan role di session sisi server dan periksa role pada setiap halaman.</td></tr>
<tr><td>4</td><td>Cookie tidak memakai HttpOnly dan Secure serta berlaku satu tahun.</td><td>Cookie lebih mudah dibaca JavaScript jika terkena XSS, dapat dikirim tanpa HTTPS, dan masa berlaku terlalu lama.</td><td>Gunakan HttpOnly, Secure pada HTTPS, SameSite, dan masa berlaku seperlunya.</td></tr>
<tr><td>5</td><td>Nilai GET nama langsung ditampilkan.</td><td>Penyerang dapat menyisipkan script (XSS) yang berjalan pada browser pengguna.</td><td>Gunakan htmlspecialchars($_GET['nama'] ?? '', ENT_QUOTES, 'UTF-8').</td></tr>
<tr><td>6</td><td>Input POST digunakan tanpa pemeriksaan keberadaan dan validasi.</td><td>Dapat memunculkan notice/error dan input tidak sesuai dapat diproses.</td><td>Gunakan operator ??, validasi, dan pemeriksaan tipe input.</td></tr></table>
<h3>Contoh perbaikan inti</h3>
<pre>&lt;?php
session_start();

$username = trim($_POST['user'] ?? '');
$password = $_POST['pass'] ?? '';

// Contoh: $user diambil dari database menggunakan prepared statement.
if ($user && password_verify($password, $user['password_hash'])) {
    session_regenerate_id(true);
    $_SESSION['login'] = true;
    $_SESSION['username'] = $user['username'];
    $_SESSION['role'] = $user['role'];
}

echo 'Halo ' . htmlspecialchars($_GET['nama'] ?? '', ENT_QUOTES, 'UTF-8');
?&gt;</pre>
<p>Role harus dicek di server untuk setiap halaman. Jangan menjadikan cookie sebagai sumber keputusan hak akses.</p>
</section>
<?php endif; ?>

<section class="card">
<h2>Kesimpulan</h2>
<p>Session digunakan untuk menyimpan data sementara di server, seperti status login, role, counter, dan keranjang belanja. Cookie disimpan di browser dan cocok untuk preferensi sederhana. Keamanan aplikasi perlu memperbarui session ID setelah login, membatasi waktu tidak aktif, menghapus session dan cookie saat logout, memakai atribut cookie yang sesuai, memvalidasi input, serta memeriksa role di server pada setiap halaman.</p>
</section>
<footer class="card"><small>Dokumentasi latihan Pertemuan 8. Aplikasi ini dibuat sebagai contoh pembelajaran satu file. Untuk penggunaan nyata, gunakan database, HTTPS, konfigurasi server yang aman, CSRF protection, dan pengelolaan akun yang benar.</small></footer>
</main>
</body>
</html>

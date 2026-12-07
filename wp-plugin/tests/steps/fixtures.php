<?php
$W = getenv('WORK') ?: __DIR__;
// rows with awkward content, and site files
$db = mysqli_connect('localhost', 'root', '', 'wp', 0, $GLOBALS['W'] . '/mysql.sock'); mysqli_set_charset($db, 'utf8mb4');
mt_srand(7);
for ($i = 1; $i <= 3000; $i++) {
	$content = str_repeat("Line $i with 'quotes', \"double\", back\\slash, tab\t, newline\n and émoji 🎉 ", mt_rand(1, $i % 97 === 0 ? 3000 : 20));
	$blob = mt_rand(0, 5) ? random_bytes(mt_rand(1, 300)) : "";
	$st = mysqli_prepare($db, 'INSERT INTO wp_posts (post_title, post_content, post_blob, post_date) VALUES (?, ?, ?, ?)');
	$title = $i % 10 ? "Post $i" : null; $date = $i % 7 ? '2026-01-02 03:04:05' : null;
	mysqli_stmt_bind_param($st, 'ssss', $title, $content, $blob, $date); mysqli_stmt_execute($st);
}
for ($i = 1; $i <= 1200; $i++) mysqli_query($db, "INSERT INTO wp_nopk VALUES ($i, 'row $i')");
for ($i = 1; $i <= 40; $i++) for ($j = 1; $j <= 30; $j++) mysqli_query($db, "INSERT INTO wp_compo VALUES ($i, $j, 'v$i-$j')");
for ($i = 1; $i <= 50; $i++) { mysqli_query($db, "INSERT INTO wp_parent VALUES ($i)"); mysqli_query($db, "INSERT INTO wp_child VALUES ($i, $i)"); }
// files
$site = $GLOBALS['W'] . '/site';
$w = function ($rel, $data) use ($site) { @mkdir(dirname("$site/$rel"), 0777, true); file_put_contents("$site/$rel", $data); };
$w('index.php', '<?php // front');
$w('wp-config.php', '<?php // config');
for ($i = 0; $i < 400; $i++) $w(sprintf('wp-content/uploads/2026/%02d/image-%d.jpg', $i % 12 + 1, $i), random_bytes(mt_rand(100, 4000)));
for ($i = 0; $i < 300; $i++) $w("wp-content/themes/t/part-$i.php", str_repeat("<?php echo $i; ?>\n", 50));
$w('wp-content/uploads/big-video.mp4', random_bytes(450000));           // bigger than a volume
$w('wp-content/uploads/name with spaces & ünïcode.txt', 'odd name');
$w('wp-content/plugins/acme/main.php', '<?php // version 1');
$w('wp-content/plugins/acme/readme.txt', 'acme');
$w('wp-content/cache/page.html', 'skip me');
$w('wp-content/wpch-backups/old.zip', 'skip me too');

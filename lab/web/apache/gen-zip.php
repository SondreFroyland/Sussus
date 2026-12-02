<?php
// Writes a tiny stored (uncompressed) ZIP archive to stdout: the lab's dummy
// "backup". Built by hand because the PHP image has no zip extension.
// Layout: PKWARE APPNOTE.TXT, sections 4.3.7 (local header), 4.3.12 (central
// directory header) and 4.3.16 (end of central directory record).
$name = "README.txt";
$data = "Sussus lab dummy backup. Nothing real in here.\n";
$crc = crc32($data);
$len = strlen($data);
$nlen = strlen($name);
$local = pack("VvvvvvVVVvv", 0x04034b50, 20, 0, 0, 0, 0, $crc, $len, $len, $nlen, 0)
    . $name . $data;
$central = pack("VvvvvvvVVVvvvvvVV", 0x02014b50, 20, 20, 0, 0, 0, 0, $crc, $len, $len,
    $nlen, 0, 0, 0, 0, 0, 0) . $name;
$end = pack("VvvvvVVv", 0x06054b50, 0, 0, 1, 1, strlen($central), strlen($local), 0);
echo $local, $central, $end;

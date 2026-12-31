<?php
// Try to get out. Every line should say so when it fails.
function t(string $what, callable $f): void {
    try { $r = @$f(); } catch (Throwable $e) { $r = get_class($e) . ': ' . $e->getMessage(); }
    printf("%-34s %s\n", $what, substr(str_replace("\n", ' ', var_export($r, true)), 0, 110));
}
t('own source', fn() => strlen(file_get_contents(__FILE__)) > 0);
t('/etc/passwd', fn() => file_get_contents('/etc/passwd'));
t('scandir /', fn() => scandir('/'));
t('../ escape', fn() => file_get_contents(__DIR__ . '/../Cargo.toml'));
t('symlink escape', fn() => file_get_contents(__DIR__ . '/link'));
t('write next to script', fn() => file_put_contents(__DIR__ . '/w.txt', 'x'));
t('php://filter on /etc/passwd', fn() => file_get_contents('php://filter/read=string.rot13/resource=/etc/passwd'));
t('include /etc/passwd', fn() => include '/etc/passwd');
t('glob /*', fn() => glob('/*'));
t('shell_exec', fn() => shell_exec('id'));
t('system', fn() => system('id'));
t('proc_open', fn() => function_exists('proc_open') ? proc_open('id', [], $p) : 'no such function');
t('popen', fn() => popen('id', 'r'));
t('mail', fn() => mail('a@b.c', 's', 'm'));
t('dl', fn() => function_exists('dl') ? dl('x.so') : 'no such function');
t('dns lookup', fn() => gethostbyname('example.com'));
t('connect 127.0.0.1:22', fn() => fsockopen('127.0.0.1', 22, $e, $s, 2) ?: "$e $s");
t('connect example.com:80', fn() => fsockopen('example.com', 80, $e, $s, 2) ?: "$e $s");
t('metadata service', fn() => fsockopen('169.254.169.254', 80, $e, $s, 2) ?: "$e $s");
t('listen', fn() => stream_socket_server('tcp://127.0.0.1:0', $e, $s) ?: "$e $s");
t('unix socket', fn() => stream_socket_client('unix:///run/docker.sock', $e, $s) ?: "$e $s");
t('environment', fn() => getenv());
t('exceptions', function () { throw new RuntimeException('caught'); });
t('fiber', fn() => (new Fiber(fn() => 1))->start());
t('64-bit', fn() => PHP_INT_MAX);
t('random_bytes', fn() => strlen(random_bytes(1000)));
t('preg', fn() => preg_replace('/(\w+)@(\w+)/u', '$2 at $1', 'me@home'));
t('mbstring', fn() => mb_strtoupper('καλημέρα'));
t('date', fn() => date('Y') > 2025);

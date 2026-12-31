<?php
// One small app that shows what a request can see and what survives it.
class Counter { public static int $n = 0; }

switch (parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH)) {
    case '/state': // Would count up in a worker that is reused without a clean slate.
        header('Content-Type: application/json');
        echo json_encode(['n' => ++Counter::$n, 'precision' => ini_get('precision'), 'tmp' => @scandir('/tmp')]);
        ini_set('precision', '5');
        @touch('/tmp/left-behind');
        break;
    case '/random':
        header('Content-Type: application/json');
        echo json_encode([
            'random_int' => random_int(0, PHP_INT_MAX), 'random_bytes' => bin2hex(random_bytes(8)),
            'mt_rand' => mt_rand(), 'rand' => rand(), 'lcg' => lcg_value(), 'shuffle' => implode(',', (function () { $a = range(1, 20); shuffle($a); return $a; })()),
            'uniqid' => uniqid('', true), 'randomizer' => bin2hex((new Random\Randomizer())->getBytes(8)),
            'session' => session_create_id(), 'hash' => spl_object_hash(new stdClass), 'password' => password_hash('x', PASSWORD_BCRYPT, ['cost' => 4]),
        ]);
        break;
    case '/opcache':
        header('Content-Type: application/json');
        $s = opcache_get_status(true);
        echo json_encode(['enabled' => $s['opcache_enabled'] ?? null, 'scripts' => count($s['scripts'] ?? []), 'hits' => $s['opcache_statistics']['hits'] ?? null, 'misses' => $s['opcache_statistics']['misses'] ?? null]);
        break;
    case '/echo':
        header('Content-Type: application/json');
        setcookie('seen', 'yes', ['httponly' => true]);
        http_response_code(201);
        echo json_encode(['method' => $_SERVER['REQUEST_METHOD'], 'get' => $_GET, 'post' => $_POST, 'cookie' => $_COOKIE,
            'files' => array_map(fn($f) => [$f['name'], $f['size'], $f['error']], $_FILES), 'raw' => strlen(file_get_contents('php://input')),
            'ua' => $_SERVER['HTTP_USER_AGENT'] ?? null, 'uri' => $_SERVER['REQUEST_URI'], 'proxy' => getenv('HTTP_PROXY')]);
        break;
    case '/redirect':
        header('Location: /');
        break;
    case '/crash':
        $a = []; for ($i = 0; $i < 200000; $i++) $a = [$a]; echo strlen(serialize($a));
        break;
    case '/fatal':
        nope();
    case '/loop':
        while (true);
    default:
        echo "Hello from PHP ", PHP_VERSION, "\n";
}

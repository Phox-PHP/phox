//! Attack a database through the box. Needs a MySQL or MariaDB server to play with, as its root user:
//!
//!     docker run -d --name phox-test -e MYSQL_ROOT_PASSWORD=s3cret -e MYSQL_DATABASE=test -p 127.0.0.1:33406:3306 mysql:8.4
//!     PHOX_TEST_DB=mysql://root:s3cret@127.0.0.1:33406/test cargo test --release -- --ignored

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

mod common;
use common::{Dir, Server, out};

const GRANT: &str = "--allow-db=main=PHOX_TEST_DB";

/// Everything that a connection can remember, one thing per line.
const LOOK: &str = r#"
    $db = new PDO('mysql:host=main;charset=utf8mb4'); $db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $one = function ($sql) use ($db) { return json_encode($db->query($sql)->fetchAll(PDO::FETCH_NUM)); };
    // First of all, as SET TRANSACTION is for the next statement only.
    try { echo 'write=', $db->exec('DELETE FROM phox_other WHERE a = 9'), "\n"; } catch (PDOException $e) { echo 'write=', $e->errorInfo[1], "\n"; }
    echo 'id=', $db->query('SELECT CONNECTION_ID()')->fetchColumn(), "\n";
    foreach (array(
        'last id' => 'SELECT LAST_INSERT_ID(), ROW_COUNT(), FOUND_ROWS()', 'warnings' => 'SHOW WARNINGS',
        'database' => 'SELECT DATABASE()', 'role' => 'SELECT CURRENT_ROLE()', 'user' => 'SELECT CURRENT_USER()',
        'variable' => 'SELECT @mine', 'lock' => "SELECT IS_USED_LOCK('phox')",
        'committed' => 'SELECT COUNT(*) FROM phox_t', 'charset of literals' => "SELECT CHARSET('x'), COLLATION('x')",
        'profiles' => 'SHOW PROFILES', 'optimizer trace' => 'SELECT QUERY FROM information_schema.OPTIMIZER_TRACE',
    ) as $name => $sql) echo "$name=", $one($sql), "\n";
    foreach (array('temporary table' => 'SELECT * FROM phox_tmp', 'prepared' => 'EXECUTE phox_s', 'handler' => 'HANDLER phox_t READ FIRST',
        'savepoint' => 'ROLLBACK TO phox_sp', 'table locks' => 'SELECT COUNT(*) FROM phox_other', 'xa' => "XA END 'phox'") as $name => $sql) {
        try { echo "$name=", $one($sql), "\n"; } catch (PDOException $e) { echo "$name=", $e->errorInfo[1], "\n"; }
    }
    echo 'in transaction=', json_encode($db->inTransaction()), "\n";
    foreach ($db->query('SHOW SESSION VARIABLES')->fetchAll(PDO::FETCH_KEY_PAIR) as $k => $v)
        if (!in_array($k, array('timestamp', 'rand_seed1', 'rand_seed2', 'pseudo_thread_id', 'statement_id', 'gtid_executed'))) echo "@@$k=$v\n";
"#;

fn state(text: &str) -> BTreeMap<String, String> {
    let state: BTreeMap<_, _> = text.lines().filter_map(|l| l.split_once('=')).map(|(k, v)| (k.into(), v.into())).collect();
    assert!(state.len() > 300, "{text}");
    state
}

#[test]
#[ignore = "needs a server in PHOX_TEST_DB"]
fn connections_forget_everything_between_requests() {
    let d = Dir::new();
    let dirty = r#"
        $db = new PDO('mysql:host=main;charset=utf8mb4');
        $db->setAttribute(PDO::ATTR_EMULATE_PREPARES, false);
        echo $db->query('SELECT CONNECTION_ID()')->fetchColumn();
        $changed = 0;
        foreach ($db->query("SHOW SESSION VARIABLES")->fetchAll(PDO::FETCH_NUM) as $row) {
            list($k, $v) = $row;
            // Whatever a session can set, set it to something else.
            $other = is_numeric($v) ? $v + 1 : ($v == 'ON' ? 'OFF' : ($v == 'OFF' ? 'ON' : null));
            if (in_array($k, array('sql_slave_skip_counter', // MariaDB keeps this one for the whole server
                'sql_log_bin', 'autocommit', 'max_execution_time', 'sql_select_limit', 'transaction_read_only', 'tx_read_only',
                'profiling', 'big_tables', 'sql_safe_updates', 'sql_big_selects', 'max_join_size', 'net_read_timeout', 'pseudo_replica_mode',
                'pseudo_slave_mode', 'gtid_next', 'transaction_write_set_extraction', 'original_commit_timestamp', 'immediate_server_version',
                'original_server_version', 'max_allowed_packet'))) continue;
            try { if ($other !== null) { $db->exec("SET SESSION `$k` = $other"); $changed++; } } catch (PDOException $e) {}
        }
        echo " $changed";
        $db->exec("SET optimizer_trace = 'enabled=on', profiling = 1");
        $db->query("SELECT n, 'secret of the last visitor' FROM phox_t")->fetchAll();
        $db->exec("SET optimizer_trace = 'enabled=off', profiling = 0");
        $db->exec("SET SESSION sql_mode = 'NO_BACKSLASH_ESCAPES,ANSI_QUOTES'");
        $db->exec("SET SESSION time_zone = '+03:00', lc_time_names = 'el_GR', transaction_isolation = 'READ-UNCOMMITTED'");
        $db->exec("SET SESSION sql_select_limit = 7, group_concat_max_len = 5, sql_safe_updates = 1");
        $db->exec("SET SESSION default_storage_engine = 'MyISAM', optimizer_switch = 'index_merge=off'");
        $db->exec('SET SESSION autocommit = 0');
        $db->exec('SET NAMES latin1 COLLATE latin1_bin');
        $db->exec("SET @mine = 'secret of the last visitor'");
        $db->exec('SET ROLE phox_role');
        $db->exec('CREATE TEMPORARY TABLE phox_tmp AS SELECT 1 a');
        $db->exec("PREPARE phox_s FROM 'SELECT 1'");
        $s = $db->prepare('SELECT ?');
        $db->query("SELECT GET_LOCK('phox', 0)")->fetchAll();
        switch ($_SERVER['QUERY_STRING']) {
            case 'transaction':
                $db->exec('START TRANSACTION');
                $db->exec('INSERT INTO phox_t VALUES (NULL, 1)');
                $db->exec('SAVEPOINT phox_sp');
                break;
            case 'locks':
                $db->exec('LOCK TABLES phox_t WRITE');
                break;
            case 'handler':
                $db->exec('HANDLER phox_t OPEN');
                break;
            case 'xa':
                $db->exec("XA START 'phox'");
                $db->exec('INSERT INTO phox_t VALUES (NULL, 1)');
                break;
            case 'oneshot':
                $db->exec('COMMIT');
                $db->exec('SET TRANSACTION ISOLATION LEVEL SERIALIZABLE, READ ONLY');
                break;
            case 'gone': // the database that a connection is in can also disappear
                $db->exec('CREATE DATABASE IF NOT EXISTS phox_d'); $db->exec('USE phox_d'); $db->exec('DROP DATABASE phox_d');
                break;
            case 'fatal':
                $GLOBALS['keep'] = $db; $db->exec('USE mysql'); nope();
        }
        if ($_SERVER['QUERY_STRING'] != 'gone') $db->exec('USE mysql');
    "#;
    let s = Server::new(&d, &[GRANT, "--db-connections=1"], &format!(r#"
        define('MYSQL', PHP_VERSION_ID < 80400 ? 'PDO::MYSQL_ATTR_' : 'Pdo\Mysql::ATTR_');
        switch (strtok($_SERVER['REQUEST_URI'], '?')) {{
            case '/setup':
                $db = new PDO('mysql:host=main', null, null, defined(MYSQL . 'MULTI_STATEMENTS') ? array(constant(MYSQL . 'MULTI_STATEMENTS') => true) : array());
                $db->exec("DROP TABLE IF EXISTS phox_t, phox_other; CREATE TABLE phox_t (id INT AUTO_INCREMENT PRIMARY KEY, n INT) ENGINE=InnoDB;
                    CREATE TABLE phox_other (a INT); INSERT INTO phox_t VALUES (NULL, 0);
                    DROP ROLE IF EXISTS phox_role; CREATE ROLE phox_role; GRANT phox_role TO CURRENT_USER()");
                echo 'ok'; break;
            case '/look': {LOOK} break;
            case '/dirty': {dirty} break;
        }}"#));
    assert_eq!(s.body("/setup"), "ok");
    let fresh = state(&s.body("/look"));
    for how in ["", "transaction", "locks", "handler", "xa", "oneshot", "gone", "fatal"] {
        let reply = s.body(&format!("/dirty?{how}"));
        let (id, changed) = reply.split_once(' ').unwrap_or_else(|| panic!("{how}: {reply}"));
        assert!(changed.parse::<u32>().unwrap() > 50, "{how}: {reply}");
        let mut now = state(&s.body("/look"));
        // This is only a test if it was the same connection.
        assert_eq!(now["id"], id, "{how}");
        now.insert("id".into(), fresh["id"].clone());
        let differences: Vec<_> = fresh.iter().filter(|(k, v)| now.get(*k) != Some(v)).map(|(k, v)| (k, v, now.get(k))).collect();
        assert!(differences.is_empty(), "left behind by {how:?}: {differences:#?}");
        assert_eq!(fresh.len(), now.len());
    }
}

#[test]
#[ignore = "needs a server in PHOX_TEST_DB"]
fn a_request_that_dies_takes_its_work_with_it() {
    let d = Dir::new();
    let s = Server::new(&d, &[GRANT, "--db-connections=2", "--timeout=1"], r#"
        $db = new PDO('mysql:host=main');
        switch ($_SERVER['REQUEST_URI']) {
            case '/setup': $db->exec('DROP TABLE IF EXISTS phox_row'); $db->exec('CREATE TABLE phox_row (n INT)'); $db->exec('INSERT INTO phox_row VALUES (1)'); break;
            case '/sleep': $db->query('SELECT SLEEP(30) AS phox_sleeps'); break;
            case '/rows': // sends rows, but slowly, and nobody reads them
                $db->setAttribute(constant(MYSQL . 'USE_BUFFERED_QUERY'), false);
                $db->query('WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 900) SELECT SLEEP(0.1) AS phox_sleeps FROM n'); break;
            case '/sleepers': echo $db->query("SELECT COUNT(*) FROM information_schema.processlist WHERE info LIKE '%phox_sleeps%' AND id <> CONNECTION_ID()")->fetchColumn(); break;
            case '/loop': $db->beginTransaction(); $db->exec('UPDATE phox_row SET n = 99'); while (true);
            case '/crash': $db->beginTransaction(); $db->exec('UPDATE phox_row SET n = 99'); $a = array(); for ($i = 0; $i < 200000; $i++) $a = array($a); serialize($a);
            case '/add': $db->exec('SET innodb_lock_wait_timeout = 1'); $db->exec('UPDATE phox_row SET n = n + 1'); echo $db->query('SELECT n FROM phox_row')->fetchColumn(); break;
        }"#);
    s.body("/setup");
    let none_left = || {
        let start = Instant::now();
        while s.body("/sleepers") != "0" {
            assert!(start.elapsed() < Duration::from_secs(3), "the query is still running");
        }
    };
    assert!(s.get("/sleep").starts_with("HTTP/1.1 504"));
    none_left();
    s.body("/rows"); // ends well, but with a query still going on
    none_left();
    for (i, (path, status)) in [("/loop", 504), ("/crash", 500), ("/loop", 504), ("/crash", 500)].into_iter().enumerate() {
        assert!(s.get(path).starts_with(&format!("HTTP/1.1 {status}")), "{path}");
        assert_eq!(s.body("/add"), (i + 2).to_string(), "after {path}");
    }
}

#[test]
#[ignore = "needs a server in PHOX_TEST_DB"]
fn php_gets_the_database_but_not_the_way_to_it() {
    let d = Dir::new();
    let url = std::env::var("PHOX_TEST_DB").unwrap();
    let (login, address) = url.strip_prefix("mysql://").unwrap().rsplit_once('@').unwrap();
    let (user, password) = login.split_once(':').unwrap();
    let port = address.split_once('/').unwrap().0.rsplit_once(':').unwrap().1;

    let open = |host: &str, rest: &str| format!("try {{ new PDO('mysql:host={host}'{rest}); echo 'in'; }} catch (PDOException $e) {{ echo $e->getCode(); }}");
    assert_eq!(out(&d, &[], &open("main", "")), "2002");
    assert_eq!(out(&d, &[GRANT], &open("other", "")), "2002");
    assert_eq!(out(&d, &[GRANT], &open("127.0.0.1", "")), "2002");
    assert_eq!(out(&d, &[GRANT], &open("main", "")), "in");
    assert_eq!(out(&d, &[GRANT], &open("main", &format!(", '{user}', 'any password'"))), "in");
    assert_eq!(out(&d, &[GRANT], &open("main", ", 'readonly'")), "1045");
    assert_eq!(out(&d, &[GRANT], &format!("echo @fsockopen('127.0.0.1', {port}) ? 'yes' : 'no';")), "no");

    let seen = out(&d, &[GRANT], "$db = new PDO('mysql:host=main'); var_dump(PHP_VERSION_ID < 70100 ? $_ENV : getenv(), $GLOBALS, $db); phpinfo();
        try { $db->query('nope'); } catch (Exception $e) { echo $e; } try { new PDO('mysql:host=main;dbname=nope'); } catch (Exception $e) { echo $e; }");
    assert!(seen.contains("Unknown database") && !seen.contains(password) && !seen.contains(port), "{seen}");
}

#[test]
#[ignore = "needs a server in PHOX_TEST_DB"]
fn options_that_keep_an_app_safe_work() {
    let d = Dir::new();
    std::fs::write(d.path("app/data.csv"), "1\n").unwrap();
    let r = out(&d, &[GRANT], r#"
        define('MYSQL', PHP_VERSION_ID < 80400 ? 'PDO::MYSQL_ATTR_' : 'Pdo\Mysql::ATTR_');
        $try = function ($f) { try { echo json_encode($f()), ' '; } catch (PDOException $e) {
            echo $e->errorInfo ? $e->errorInfo[1] : $e->getCode(), ' '; // old versions only have a code if they cannot connect
        } };
        $single = new PDO('mysql:host=main', null, null, array(constant(MYSQL . 'MULTI_STATEMENTS') => false, PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION));
        $try(function () use ($single) { return $single->query('SELECT 1; SELECT 2')->fetchAll(PDO::FETCH_NUM); });
        $try(function () use ($single) { return $single->query("SELECT 'one'")->fetchAll(PDO::FETCH_NUM); });

        // Quoting depends on the mode of the server, also after an error.
        $db = new PDO('mysql:host=main');
        $db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $evil = "\\' OR 1=1 -- ";
        $same = function () use ($db, $evil) { return $db->query('SELECT ' . $db->quote($evil))->fetchColumn() === $evil; };
        $try($same);
        $db->exec("SET sql_mode = 'NO_BACKSLASH_ESCAPES'");
        $try($same);
        $try(function () use ($db) { return $db->exec('nope'); });
        $try($same);

        $db->exec('CREATE TEMPORARY TABLE phox_csv (a INT)');
        $try(function () use ($db) { return $db->exec("LOAD DATA LOCAL INFILE '" . __DIR__ . "/data.csv' INTO TABLE phox_csv"); });
        $try(function () { return new PDO('mysql:host=main', null, null, array(constant(MYSQL . 'SSL_CA') => '/ca.pem')); });
        $try(function () { return new PDO('mysql:host=main;charset=gbk'); });
    "#);
    let refused = if r.contains("4166") { 4166 } else { 3948 }; // MariaDB or MySQL
    assert_eq!(r, format!("1064 [[\"one\"]] true true 1064 true {refused} 2026 2019 "));
}

#[test]
#[ignore = "needs a server in PHOX_TEST_DB"]
fn connections_are_shared_out_fairly() {
    let d = Dir::new();
    let s = Server::new(&d, &[GRANT, "--db-connections=10"], r#"
        $open = function ($o = array()) { return new PDO('mysql:host=main', null, null, $o); };
        $id = function ($db) { return $db->query('SELECT CONNECTION_ID()')->fetchColumn(); };
        switch ($_SERVER['REQUEST_URI']) {
            case '/': case '/id': echo $id($open()); break; // also during the warm-up
            case '/greedy': $all = array(); try { while (true) $all[] = $open(); } catch (PDOException $e) { echo count($all), ' ', $e->getCode(); } break;
            case '/persistent':
                $a = $open(array(PDO::ATTR_PERSISTENT => true)); $b = $open(array(PDO::ATTR_PERSISTENT => true));
                echo $id($a) === $id($b) ? 'shared ' : 'two ';
                $a->exec('SET @x = 1'); $a = null; echo $b->query('SELECT @x')->fetchColumn(); break;
        }"#);
    for _ in 0..4 {
        assert_eq!(s.body("/greedy"), "8 1040"); // and it leaves them all behind in good order
        assert_eq!(s.body("/persistent"), "shared 1");
    }
    let ids: std::collections::HashSet<String> = std::thread::scope(|scope| {
        let all: Vec<_> = (0..16).map(|_| scope.spawn(|| (0..20).map(|_| s.body("/id")).collect::<Vec<_>>())).collect();
        all.into_iter().flat_map(|t| t.join().unwrap()).collect()
    });
    assert!(ids.iter().all(|id| id.parse::<u32>().is_ok()), "{ids:?}");
    assert!(ids.len() <= 10, "{} connections", ids.len());
}

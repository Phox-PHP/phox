//! The part of MySQL's client protocol that PDO needs, for MySQL 5.7 and MariaDB 10.2 and up.
//!
//! Names follow https://dev.mysql.com/doc/dev/mysql-server/latest/PAGE_PROTOCOL.html
#![forbid(unsafe_code)]

use std::io;

use rsa::pkcs8::DecodePublicKey;
use sha1::{Digest, Sha1};
use sha2::Sha256;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::sandbox::db::{Cell, Column, Effect, Outcome, Page, Prepared, Status, Value};

/// The largest packet to accept, and so the most memory one row can take.
const MAX_PACKET: usize = 64 << 20;
/// A longer payload is sent in several packets.
const MAX_CHUNK: usize = 0xff_ffff;
/// A page ends after about this much.
const PAGE_CELLS: usize = 4096;
const PAGE_TEXT: usize = 64 << 10;

const FOUND_ROWS: u32 = 1 << 1;
const LONG_FLAG: u32 = 1 << 2;
const CONNECT_WITH_DB: u32 = 1 << 3;
const PROTOCOL_41: u32 = 1 << 9;
const TRANSACTIONS: u32 = 1 << 13;
const SECURE_CONNECTION: u32 = 1 << 15;
const MULTI_STATEMENTS: u32 = 1 << 16;
const MULTI_RESULTS: u32 = 1 << 17;
const PS_MULTI_RESULTS: u32 = 1 << 18;
const PLUGIN_AUTH: u32 = 1 << 19;
const DEPRECATE_EOF: u32 = 1 << 24;
// CLIENT_LOCAL_FILES is missing on purpose. With it, a server could ask for our files.

const IN_TRANS: u16 = 1 << 0;
const MORE_RESULTS: u16 = 1 << 3;
const NO_BACKSLASH_ESCAPES: u16 = 1 << 9;

const UNSIGNED: u16 = 1 << 5;
const ZEROFILL: u16 = 1 << 6;

#[derive(Debug)]
pub enum Error {
    /// The server said no. The connection is fine.
    Server { code: u16, sqlstate: String, message: Vec<u8> },
    /// The connection is not usable any more.
    Io(io::Error),
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

type Result<T, E = Error> = std::result::Result<T, E>;

fn bad(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("unexpected answer from the database: {what}"))
}

/// How to log in. No Debug, as it holds a password.
pub struct Login {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: String,
}

/// What a connection was set up for.
#[derive(Clone, PartialEq)]
pub struct Session {
    pub database: Option<Vec<u8>>,
    pub charset: Option<Charset>,
    pub found_rows: bool,
    pub multi_statements: bool,
}

/// A character set by the id of its default collation, the same one PHP picks.
#[derive(Clone, Copy, PartialEq)]
pub struct Charset(u8);

impl Charset {
    /// big5, cp932, gb18030, gbk and sjis are left out. Their characters can end in a byte that
    /// is also a backslash, and that makes escaping text a trap.
    pub fn named(name: &[u8]) -> Option<Self> {
        Some(Self(match name.to_ascii_lowercase().as_slice() {
            b"utf8mb4" => 45,
            b"utf8" | b"utf8mb3" => 33,
            b"ascii" => 11,
            b"binary" => 63,
            b"latin1" => 8,
            b"latin2" => 9,
            b"latin5" => 30,
            b"latin7" => 41,
            b"cp1250" => 26,
            b"cp1251" => 51,
            b"cp1256" => 57,
            b"cp1257" => 59,
            b"greek" => 25,
            b"hebrew" => 16,
            b"koi8r" => 7,
            b"koi8u" => 22,
            _ => return None,
        }))
    }
}

/// What the server will still send.
enum Pending {
    Nothing,
    Rows { binary: bool, kinds: Vec<Kind> },
    Results { binary: bool },
}

#[derive(Clone, Copy)]
struct Kind {
    id: u8,
    flags: u16,
    length: u32,
    decimals: u8,
}

pub struct Conn {
    stream: BufReader<TcpStream>,
    packet: Vec<u8>,
    seq: u8,
    nonce: Vec<u8>,
    plugin: Vec<u8>,
    /// The character set that the server prefers.
    charset: u8,
    pub id: u32,
    pub version: String,
    status: u16,
    warnings: u16,
    pending: Pending,
    /// Waiting for an answer. Stays set if the wait was cancelled or the connection broke.
    busy: bool,
}

impl Conn {
    pub async fn connect(login: &Login, session: &Session) -> Result<Self> {
        let stream = TcpStream::connect((login.host.as_str(), login.port)).await?;
        stream.set_nodelay(true)?;
        let mut c = Conn {
            stream: BufReader::with_capacity(16 << 10, stream),
            packet: Vec::new(),
            seq: 0,
            nonce: Vec::new(),
            plugin: Vec::new(),
            charset: 0,
            id: 0,
            version: String::new(),
            status: 0,
            warnings: 0,
            pending: Pending::Nothing,
            busy: true,
        };

        c.receive().await?;
        let mut p = Parser(&c.packet);
        if p.u8()? != 10 {
            return Err(bad("unknown protocol version").into());
        }
        c.version = String::from_utf8_lossy(p.until_nul()?).into_owned();
        c.id = p.u32()?;
        c.nonce = p.bytes(8)?.to_vec();
        p.bytes(1)?;
        let low = p.u16()?;
        c.charset = p.u8()?;
        p.u16()?;
        let offered = u32::from(p.u16()?) << 16 | u32::from(low);
        let nonce_len = usize::from(p.u8()?);
        p.bytes(10)?;
        c.nonce.extend(p.bytes(nonce_len.saturating_sub(8).max(13))?);
        c.nonce.truncate(20);
        c.plugin = p.until_nul()?.to_vec();

        let needed = PROTOCOL_41 | SECURE_CONNECTION | PLUGIN_AUTH | DEPRECATE_EOF;
        if offered & needed != needed {
            return Err(io::Error::other("the database is too old, this needs MySQL 5.7 or MariaDB 10.2").into());
        }
        let mut flags = needed | LONG_FLAG | TRANSACTIONS | MULTI_RESULTS | PS_MULTI_RESULTS;
        for (on, flag) in [
            (session.found_rows, FOUND_ROWS),
            (session.multi_statements, MULTI_STATEMENTS),
            (session.database.is_some(), CONNECT_WITH_DB),
        ] {
            flags |= if on { flag } else { 0 };
        }
        let mut hello = flags.to_le_bytes().to_vec();
        hello.extend((MAX_PACKET as u32).to_le_bytes());
        hello.push(c.charset_for(session) as u8);
        hello.extend([0; 23]);
        c.add_login(&mut hello, login, session)?;
        hello.extend(&c.plugin);
        hello.push(0);
        c.send(&hello).await?;
        c.authenticate(login).await?;
        c.busy = false;
        Ok(c)
    }

    /// Log in again on the same connection. That ends transactions, frees locks and forgets
    /// temporary tables, prepared statements and variables.
    pub async fn renew(&mut self, login: &Login, session: &Session) -> Result<()> {
        // What it does not forget, as seen in MySQL 8.4 and MariaDB 11.8: active roles (the login
        // adds the default ones), and the text of past queries in the trace or the profiles.
        let forget: &[&str] = if self.version.contains("MariaDB") {
            // Only a profiled statement applies the new size.
            &["SET ROLE NONE", "SET profiling = 1", "SET profiling_history_size = 0", "SET profiling = 0"]
        } else if self.version.starts_with("5.7") {
            &["SET optimizer_trace_offset = DEFAULT"]
        } else {
            &["SET ROLE NONE", "SET optimizer_trace_offset = DEFAULT"]
        };
        for sql in forget {
            self.query(sql.as_bytes()).await?;
        }
        self.begin()?;
        let mut hello = vec![0x11];
        self.add_login(&mut hello, login, session)?;
        if session.database.is_none() {
            hello.push(0);
        }
        hello.extend(self.charset_for(session).to_le_bytes());
        hello.extend(&self.plugin);
        hello.push(0);
        let result = match self.send(&hello).await {
            Ok(()) => self.authenticate(login).await,
            e => e,
        };
        if self.packet.capacity() > PAGE_TEXT {
            self.packet = Vec::new();
        }
        self.end(result)
    }

    pub async fn query(&mut self, sql: &[u8]) -> Result<Outcome> {
        self.begin()?;
        let result = match self.command(3, sql).await {
            Ok(()) => self.outcome(false).await,
            Err(e) => Err(e),
        };
        self.end(result)
    }

    pub async fn prepare(&mut self, sql: &[u8]) -> Result<Prepared> {
        self.begin()?;
        let result = self.prepare_answer(sql).await;
        self.end(result)
    }

    async fn prepare_answer(&mut self, sql: &[u8]) -> Result<Prepared> {
        self.command(0x16, sql).await?;
        self.receive().await?;
        let mut p = Parser(&self.packet);
        p.u8()?;
        let (id, columns, params) = (p.u32()?, p.u16()?, p.u16()?);
        for _ in 0..u32::from(columns) + u32::from(params) {
            self.receive().await?; // the outcome of execute() describes them again
        }
        Ok(Prepared { id, params })
    }

    pub async fn execute(&mut self, statement: u32, params: &[Value]) -> Result<Outcome> {
        self.begin()?;
        let mut body = statement.to_le_bytes().to_vec();
        body.push(0); // no cursor
        body.extend(1u32.to_le_bytes());
        if !params.is_empty() {
            let mut nulls = vec![0u8; params.len().div_ceil(8)];
            let mut types = Vec::with_capacity(params.len() * 2);
            let mut values = Vec::new();
            for (i, value) in params.iter().enumerate() {
                types.push(match value {
                    Value::Null => {
                        nulls[i / 8] |= 1 << (i % 8);
                        6
                    }
                    Value::Int(n) => {
                        values.extend(n.to_le_bytes());
                        8
                    }
                    Value::Float(n) => {
                        values.extend(n.to_le_bytes());
                        5
                    }
                    Value::Text(s) => {
                        add_text(&mut values, s);
                        0xfd
                    }
                });
                types.push(0);
            }
            body.extend(nulls);
            body.push(1); // types follow
            body.extend(types);
            body.extend(values);
        }
        let result = match self.command(0x17, &body).await {
            Ok(()) => self.outcome(true).await,
            Err(e) => Err(e),
        };
        self.end(result)
    }

    pub async fn close_statement(&mut self, statement: u32) -> Result<()> {
        self.begin()?;
        let result = self.command(0x19, &statement.to_le_bytes()).await; // there is no answer
        self.end(result)
    }

    pub async fn kill(&mut self, connection: u32) -> Result<()> {
        self.query(format!("KILL {connection}").as_bytes()).await.map(drop)
    }

    pub async fn info(&mut self) -> Result<Vec<u8>> {
        self.begin()?;
        let result = match self.command(9, &[]).await {
            Ok(()) => self.receive().await,
            e => e,
        };
        self.end(result)?;
        Ok(std::mem::take(&mut self.packet))
    }

    pub async fn fetch(&mut self, native: bool) -> Result<Page> {
        let mut page = Page { cells: Vec::new(), text: Vec::new(), last: false };
        let (binary, kinds) = match std::mem::replace(&mut self.pending, Pending::Nothing) {
            Pending::Rows { binary, kinds } => (binary, kinds),
            other => {
                self.pending = other;
                page.last = true;
                return Ok(page);
            }
        };
        self.busy = true;
        let result = self.rows(&mut page, &kinds, binary, native).await;
        if matches!(result, Ok(())) && !page.last {
            self.pending = Pending::Rows { binary, kinds };
        }
        self.end(result)?;
        Ok(page)
    }

    async fn rows(&mut self, page: &mut Page, kinds: &[Kind], binary: bool, native: bool) -> Result<()> {
        while page.cells.len() < PAGE_CELLS && page.text.len() < PAGE_TEXT {
            self.receive().await?;
            if self.at_last_row() {
                self.effect(binary)?;
                page.last = true;
                break;
            }
            if binary { binary_row(&self.packet, kinds, page)? } else { text_row(&self.packet, kinds, native, page)? }
        }
        Ok(())
    }

    pub async fn skip(&mut self) -> Result<()> {
        let Pending::Rows { binary, .. } = self.pending else { return Ok(()) };
        self.pending = Pending::Nothing;
        self.busy = true;
        let result = loop {
            match self.receive().await {
                Ok(()) if self.at_last_row() => break self.effect(binary).map(drop),
                Ok(()) => {}
                Err(e) => break Err(e),
            }
        };
        self.end(result)
    }

    pub async fn next_result(&mut self) -> Result<Option<Outcome>> {
        let Pending::Results { binary } = self.pending else {
            return if self.is_idle() { Ok(None) } else { Err(self.out_of_sync()) };
        };
        self.busy = true;
        let result = self.outcome(binary).await;
        self.end(result).map(Some)
    }

    pub fn quote(&self, text: &[u8]) -> Vec<u8> {
        quote(text, self.status & NO_BACKSLASH_ESCAPES == 0)
    }

    pub fn status(&self) -> Status {
        Status { in_transaction: self.status & IN_TRANS != 0, warnings: self.warnings }
    }

    /// Whether the server waits for a command.
    pub fn is_idle(&self) -> bool {
        !self.busy && matches!(self.pending, Pending::Nothing)
    }

    /// Whether it also still listens. It says something only when it hangs up.
    pub fn is_alive(&self) -> bool {
        let quiet = |r: io::Result<usize>| r.is_err_and(|e| e.kind() == io::ErrorKind::WouldBlock);
        self.is_idle() && self.stream.buffer().is_empty() && quiet(self.stream.get_ref().try_read(&mut [0]))
    }

    /* ---- the protocol ---- */

    fn begin(&mut self) -> Result<()> {
        if !self.is_idle() {
            return Err(self.out_of_sync());
        }
        self.busy = true;
        self.seq = 0;
        Ok(())
    }

    /// An answer came, be it good or bad, unless the connection broke.
    fn end<T>(&mut self, result: Result<T>) -> Result<T> {
        self.busy = matches!(result, Err(Error::Io(_)));
        result
    }

    fn out_of_sync(&self) -> Error {
        if self.busy {
            return Error::Io(io::ErrorKind::NotConnected.into());
        }
        Error::Server {
            code: 2014,
            sqlstate: "HY000".into(),
            message: b"Commands out of sync; you can't run this command now".to_vec(),
        }
    }

    async fn command(&mut self, command: u8, body: &[u8]) -> Result<()> {
        let mut payload = Vec::with_capacity(body.len() + 1);
        payload.push(command);
        payload.extend(body);
        self.send(&payload).await
    }

    async fn send(&mut self, payload: &[u8]) -> Result<()> {
        let mut rest = payload;
        loop {
            let (chunk, tail) = rest.split_at(rest.len().min(MAX_CHUNK));
            let mut packet = Vec::with_capacity(chunk.len() + 4);
            packet.extend((chunk.len() as u32 | u32::from(self.seq) << 24).to_le_bytes());
            packet.extend(chunk);
            self.stream.write_all(&packet).await?;
            self.seq = self.seq.wrapping_add(1);
            if chunk.len() < MAX_CHUNK {
                return Ok(());
            }
            rest = tail;
        }
    }

    /// Read a packet into `self.packet`. One that reports an error becomes an error.
    async fn receive(&mut self) -> Result<()> {
        self.packet.clear();
        loop {
            let header = self.stream.read_u32_le().await?;
            let (len, seq) = (header as usize & MAX_CHUNK, (header >> 24) as u8);
            if seq != self.seq {
                return Err(bad("packets out of order").into());
            }
            self.seq = seq.wrapping_add(1);
            let start = self.packet.len();
            if start + len > MAX_PACKET {
                return Err(io::Error::other("the database sent a packet over 64 MiB").into());
            }
            self.packet.resize(start + len, 0);
            self.stream.read_exact(&mut self.packet[start..]).await?;
            if len < MAX_CHUNK {
                break;
            }
        }
        match self.packet.first() {
            None => Err(bad("empty packet").into()),
            Some(0xff) => {
                // The statement ended, and the results after it will not come. `status` stays:
                // this packet does not have it, and quote() depends on it.
                self.pending = Pending::Nothing;
                let mut p = Parser(&self.packet[1..]);
                let code = p.u16()?;
                let has_state = p.0.first() == Some(&b'#');
                let state = if has_state { &p.bytes(6)?[1..] } else { b"HY000" };
                let sqlstate = String::from_utf8_lossy(state).into_owned();
                Err(Error::Server { code, sqlstate, message: p.0.to_vec() })
            }
            Some(_) => Ok(()),
        }
    }

    fn at_last_row(&self) -> bool {
        self.packet[0] == 0xfe && self.packet.len() < MAX_CHUNK
    }

    /// An OK packet: the end of a statement or of its rows.
    fn effect(&mut self, binary: bool) -> Result<Effect> {
        let mut p = Parser(&self.packet[1..]);
        let effect = Effect { affected: p.length()?, insert_id: p.length()? };
        self.status = p.u16()?;
        self.warnings = p.u16()?;
        self.pending =
            if self.status & MORE_RESULTS != 0 { Pending::Results { binary } } else { Pending::Nothing };
        Ok(effect)
    }

    async fn outcome(&mut self, binary: bool) -> Result<Outcome> {
        self.pending = Pending::Nothing;
        self.receive().await?;
        if self.packet[0] == 0 {
            return self.effect(binary).map(Outcome::Done);
        }
        let count = Parser(&self.packet).length()?;
        if count > 4096 {
            return Err(bad("too many columns").into());
        }
        let (mut columns, mut kinds) = (Vec::new(), Vec::new());
        for _ in 0..count {
            self.receive().await?;
            let mut p = Parser(&self.packet);
            p.text()?; // catalog
            p.text()?; // schema
            let table = p.text()?.to_vec();
            p.text()?;
            let name = p.text()?.to_vec();
            p.text()?;
            p.length()?;
            p.u16()?;
            let (length, kind, flags, decimals) = (p.u32()?, p.u8()?, p.u16()?, p.u8()?);
            columns.push(Column { name, table, kind, flags, length, decimals });
            kinds.push(Kind { id: kind, flags, length, decimals });
        }
        self.pending = Pending::Rows { binary, kinds };
        Ok(Outcome::Rows(columns))
    }

    /* ---- logging in ---- */

    fn charset_for(&self, session: &Session) -> u16 {
        let server = if self.charset == 0 { 45 } else { self.charset };
        session.charset.map_or(server, |c| c.0).into()
    }

    /// The fields that both ways to log in share.
    fn add_login(&self, packet: &mut Vec<u8>, login: &Login, session: &Session) -> Result<()> {
        let proof = scramble(&self.plugin, login.password.as_bytes(), &self.nonce).unwrap_or_default();
        add_c_string(packet, login.user.as_bytes())?;
        packet.push(proof.len() as u8);
        packet.extend(proof);
        match &session.database {
            Some(name) => add_c_string(packet, name),
            None => Ok(()),
        }
    }

    async fn authenticate(&mut self, login: &Login) -> Result<()> {
        let password = login.password.as_bytes();
        for _ in 0..8 {
            self.receive().await?;
            match self.packet[..] {
                [0, ..] => return self.effect(false).map(drop),
                // Another method, please.
                [0xfe, ..] => {
                    let mut p = Parser(&self.packet[1..]);
                    self.plugin = p.until_nul()?.to_vec();
                    self.nonce = p.0.strip_suffix(&[0]).unwrap_or(p.0).to_vec();
                    let Some(proof) = scramble(&self.plugin, password, &self.nonce) else {
                        let name = String::from_utf8_lossy(&self.plugin);
                        return Err(io::Error::other(format!("cannot log in to the database with {name}")).into());
                    };
                    self.send(&proof).await?;
                }
                [1, 3, ..] => {} // the server knows this password already
                // It does not, and wants it encrypted with its key.
                [1, 4, ..] => {
                    self.send(&[2]).await?;
                    self.receive().await?;
                    let secret = encrypt(password, &self.nonce, &self.packet[1..])?;
                    self.send(&secret).await?;
                }
                _ => return Err(bad("while logging in").into()),
            }
        }
        Err(bad("the login does not end").into())
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        if !self.busy {
            let _ = self.stream.get_ref().try_write(&[1, 0, 0, 0, 1]); // COM_QUIT
        }
    }
}

fn scramble(plugin: &[u8], password: &[u8], nonce: &[u8]) -> Option<Vec<u8>> {
    fn xor<D: Digest>(password: &[u8], nonce: &[u8], nonce_first: bool) -> Vec<u8> {
        let once = D::digest(password);
        let twice = D::digest(&once);
        let parts: [&[u8]; 2] = if nonce_first { [nonce, &twice] } else { [&twice, nonce] };
        once.iter().zip(D::digest(parts.concat())).map(|(a, b)| a ^ b).collect()
    }
    Some(match plugin {
        b"mysql_native_password" | b"caching_sha2_password" if password.is_empty() => Vec::new(),
        b"mysql_native_password" => xor::<Sha1>(password, nonce, true),
        b"caching_sha2_password" => xor::<Sha256>(password, nonce, false),
        _ => return None,
    })
}

fn encrypt(password: &[u8], nonce: &[u8], key: &[u8]) -> Result<Vec<u8>> {
    let pem = std::str::from_utf8(key).map_err(|_| bad("not a public key"))?;
    let key = rsa::PublicKey::from_public_key_pem(pem).map_err(|_| bad("not a public key"))?;
    let hidden: Vec<u8> =
        password.iter().chain(&[0]).zip(nonce.iter().cycle()).map(|(a, b)| a ^ b).collect();
    let secret = key.encrypt(&mut rand::rng(), rsa::Oaep::<Sha1>::new(), &hidden);
    secret.map_err(|_| bad("unusable public key").into())
}

fn add_c_string(packet: &mut Vec<u8>, s: &[u8]) -> Result<()> {
    if s.contains(&0) {
        return Err(Error::Server { code: 1049, sqlstate: "42000".into(), message: b"Unknown database".to_vec() });
    }
    packet.extend(s);
    packet.push(0);
    Ok(())
}

fn add_text(packet: &mut Vec<u8>, s: &[u8]) {
    let n = s.len() as u64;
    match n {
        0..=250 => packet.push(n as u8),
        251..=0xffff => {
            packet.push(0xfc);
            packet.extend(&n.to_le_bytes()[..2]);
        }
        0x1_0000..=0xff_ffff => {
            packet.push(0xfd);
            packet.extend(&n.to_le_bytes()[..3]);
        }
        _ => {
            packet.push(0xfe);
            packet.extend(n.to_le_bytes());
        }
    }
    packet.extend(s);
}

fn quote(text: &[u8], backslashes: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() + text.len() / 8 + 2);
    out.push(b'\'');
    for &b in text {
        if !backslashes {
            out.extend(if b == b'\'' { &b"''"[..] } else { std::slice::from_ref(&b) });
            continue;
        }
        let escaped = match b {
            0 => b'0',
            b'\n' => b'n',
            b'\r' => b'r',
            0x1a => b'Z',
            b'\\' | b'\'' | b'"' => b,
            _ => {
                out.push(b);
                continue;
            }
        };
        out.extend([b'\\', escaped]);
    }
    out.push(b'\'');
    out
}

/* ---- rows ---- */

fn push_text(page: &mut Page, text: &[u8]) -> Cell {
    page.text.extend(text);
    Cell::Text(text.len() as u32)
}

/// PHP has no unsigned integers. What does not fit stays text.
fn push_unsigned(page: &mut Page, n: u64) -> Cell {
    i64::try_from(n).map_or_else(|_| push_text(page, n.to_string().as_bytes()), Cell::Int)
}

fn bit(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0, |n, &b| n << 8 | u64::from(b))
}

fn text_row(packet: &[u8], kinds: &[Kind], native: bool, page: &mut Page) -> io::Result<()> {
    let mut p = Parser(packet);
    for kind in kinds {
        let cell = match p.text_or_null()? {
            None => Cell::Null,
            Some(s) => {
                let word = || std::str::from_utf8(s).ok();
                let number = match kind.id {
                    1 | 2 | 3 | 8 | 9 | 13 if native && kind.flags & ZEROFILL == 0 => {
                        word().and_then(|s| s.parse().ok()).map(Cell::Int)
                    }
                    4 | 5 if native => word().and_then(|s| s.parse().ok()).map(Cell::Float),
                    16 if native => Some(push_unsigned(page, bit(s))),
                    16 => Some(push_text(page, bit(s).to_string().as_bytes())),
                    _ => None,
                };
                number.unwrap_or_else(|| push_text(page, s))
            }
        };
        page.cells.push(cell);
    }
    Ok(())
}

fn binary_row(packet: &[u8], kinds: &[Kind], page: &mut Page) -> io::Result<()> {
    let mut p = Parser(packet);
    p.u8()?;
    let nulls = p.bytes((kinds.len() + 9) / 8)?;
    for (i, kind) in kinds.iter().enumerate() {
        let is_null = nulls[(i + 2) / 8] >> ((i + 2) % 8) & 1 == 1;
        let cell = if is_null { Cell::Null } else { binary_cell(&mut p, kind, page)? };
        page.cells.push(cell);
    }
    Ok(())
}

fn binary_cell(p: &mut Parser, kind: &Kind, page: &mut Page) -> io::Result<Cell> {
    let signed: i64 = match kind.id {
        1 => p.u8()? as i8 as i64,
        2 | 13 => p.u16()? as i16 as i64,
        3 | 9 => p.u32()? as i32 as i64,
        8 => p.u64()? as i64,
        4 => {
            // 0.1f is 0.10000000149011612 as a double. Show what the column shows instead.
            let n = f64::from(f32::from_bits(p.u32()?));
            let text = if kind.decimals >= 31 { format!("{n:.5e}") } else { format!("{n:.*}", kind.decimals.into()) };
            return Ok(Cell::Float(text.parse().unwrap_or(n)));
        }
        5 => return Ok(Cell::Float(f64::from_bits(p.u64()?))),
        6 => return Ok(Cell::Null),
        7 | 10..=12 => {
            let text = date_or_time(p, kind)?;
            return Ok(push_text(page, text.as_bytes()));
        }
        16 => {
            let n = bit(p.text()?);
            return Ok(push_unsigned(page, n));
        }
        _ => {
            let text = p.text()?;
            return Ok(push_text(page, text));
        }
    };
    if kind.flags & UNSIGNED == 0 {
        return Ok(Cell::Int(signed));
    }
    let bits = match kind.id {
        1 => 8,
        2 | 13 => 16,
        3 | 9 => 32,
        _ => 64,
    };
    let n = signed as u64 & (u64::MAX >> (64 - bits));
    if kind.flags & ZEROFILL != 0 {
        let text = format!("{n:0width$}", width = kind.length.min(255) as usize);
        return Ok(push_text(page, text.as_bytes()));
    }
    Ok(push_unsigned(page, n))
}

/// As the text protocol writes them.
fn date_or_time(p: &mut Parser, kind: &Kind) -> io::Result<String> {
    let len = p.u8()?.into();
    // Zeros at the end are not sent.
    let mut bytes = [0u8; 12];
    bytes.get_mut(..len).ok_or_else(|| bad("malformed date"))?.copy_from_slice(p.bytes(len)?);
    let mut p = Parser(&bytes);
    let mut text;
    if kind.id == 11 {
        let sign = if p.u8()? != 0 { "-" } else { "" };
        let hours = u64::from(p.u32()?) * 24 + u64::from(p.u8()?);
        text = format!("{sign}{hours:02}:{:02}:{:02}", p.u8()?, p.u8()?);
    } else {
        text = format!("{:04}-{:02}-{:02}", p.u16()?, p.u8()?, p.u8()?);
        if kind.id == 10 {
            return Ok(text);
        }
        text += &format!(" {:02}:{:02}:{:02}", p.u8()?, p.u8()?, p.u8()?);
    }
    let micros = p.u32()?;
    if let 1..=6 = kind.decimals {
        text += &format!(".{:0width$}", micros / 10u32.pow(6 - u32::from(kind.decimals)), width = kind.decimals.into());
    }
    Ok(text)
}

/// Reads a packet from front to back. The server is not trusted, so every read is checked.
struct Parser<'a>(&'a [u8]);

impl<'a> Parser<'a> {
    fn bytes(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n).ok_or_else(|| bad("packet too short"))?;
        self.0 = tail;
        Ok(head)
    }
    fn array<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        Ok(self.bytes(N)?.try_into().unwrap())
    }
    fn u8(&mut self) -> io::Result<u8> {
        Ok(self.array::<1>()?[0])
    }
    fn u16(&mut self) -> io::Result<u16> {
        Ok(u16::from_le_bytes(self.array()?))
    }
    fn u32(&mut self) -> io::Result<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    fn u64(&mut self) -> io::Result<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    fn until_nul(&mut self) -> io::Result<&'a [u8]> {
        let end = self.0.iter().position(|&b| b == 0).ok_or_else(|| bad("packet too short"))?;
        let s = self.bytes(end)?;
        self.u8()?;
        Ok(s)
    }
    fn length_or_null(&mut self) -> io::Result<Option<u64>> {
        Ok(Some(match self.u8()? {
            0xfb => return Ok(None),
            0xfc => self.u16()?.into(),
            0xfd => self.u16()? as u64 | (self.u8()? as u64) << 16,
            0xfe => self.u64()?,
            0xff => return Err(bad("malformed length")),
            n => n.into(),
        }))
    }
    fn length(&mut self) -> io::Result<u64> {
        self.length_or_null()?.ok_or_else(|| bad("malformed length"))
    }
    fn text_or_null(&mut self) -> io::Result<Option<&'a [u8]>> {
        let Some(n) = self.length_or_null()? else { return Ok(None) };
        self.bytes(usize::try_from(n).unwrap_or(usize::MAX)).map(Some)
    }
    fn text(&mut self) -> io::Result<&'a [u8]> {
        self.text_or_null()?.ok_or_else(|| bad("missing text"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting_follows_the_mode_of_the_server() {
        assert_eq!(quote(b"a'b\\c\n\0\x1a\"", true), b"'a\\'b\\\\c\\n\\0\\Z\\\"'");
        // A backslash is an ordinary character here, and must not seem to escape a quote.
        assert_eq!(quote(b"a\\' OR 1", false), b"'a\\'' OR 1'");
    }

    fn page(row: &[u8], kind: Kind, binary: bool, native: bool) -> Page {
        let mut page = Page { cells: vec![], text: vec![], last: false };
        if binary { binary_row(row, &[kind], &mut page) } else { text_row(row, &[kind], native, &mut page) }.unwrap();
        page
    }

    #[test]
    fn values_come_out_as_php_expects_them() {
        let kind = |id, flags, decimals| Kind { id, flags, length: 5, decimals };
        let int = |p: Page| if let Cell::Int(n) = p.cells[0] { n } else { panic!("not an int: {:?}", p.text) };
        let float = |p: Page| if let Cell::Float(n) = p.cells[0] { n } else { panic!("not a float") };
        let text = |p: Page| String::from_utf8(p.text).unwrap();

        assert_eq!(int(page(b"\x03-12", kind(3, 0, 0), false, true)), -12);
        assert_eq!(text(page(b"\x03-12", kind(3, 0, 0), false, false)), "-12");
        assert_eq!(text(page(b"\x0300a", kind(253, 0, 0), false, true)), "00a");
        assert_eq!(text(page(b"\x1418446744073709551615", kind(8, UNSIGNED, 0), false, true)), "18446744073709551615");
        assert_eq!(float(page(b"\x031.5", kind(5, 0, 1), false, true)), 1.5);

        assert_eq!(int(page(&[0, 0, 0xff], kind(1, 0, 0), true, true)), -1);
        assert_eq!(int(page(&[0, 0, 0xff], kind(1, UNSIGNED, 0), true, true)), 255);
        assert_eq!(text(page(&[0, 0, 7, 0, 0, 0], kind(3, UNSIGNED | ZEROFILL, 0), true, true)), "00007");
        let mut row = vec![0, 0];
        row.extend(0.1f32.to_le_bytes());
        assert_eq!(float(page(&row, kind(4, 0, 31), true, true)), 0.1);
        assert_eq!(text(page(&[0, 0, 4, 0xea, 7, 2, 3], kind(12, 0, 0), true, true)), "2026-02-03 00:00:00");
        assert_eq!(text(page(&[0, 0, 12, 1, 1, 0, 0, 0, 2, 3, 4, 0x40, 0xe2, 1, 0], kind(11, 0, 3), true, true)), "-26:03:04.123");
        assert!(matches!(page(&[0, 4], kind(3, 0, 0), true, true).cells[0], Cell::Null));
    }

    #[test]
    fn broken_packets_are_errors() {
        let mut page = Page { cells: vec![], text: vec![], last: false };
        let kind = Kind { id: 8, flags: 0, length: 0, decimals: 0 };
        for row in [&b"\xfe\xff\xff\xff\xff\xff\xff\xff\xff"[..], b"\x05ab", b"\xff", b""] {
            assert!(text_row(row, &[kind], true, &mut page).is_err());
        }
        for row in [&b"\0"[..], b"\0\0\x01", b""] {
            assert!(binary_row(row, &[kind], &mut page).is_err());
        }
        let date = Kind { id: 12, ..kind };
        assert!(binary_row(b"\0\0\x0d123456789abcd", &[date], &mut page).is_err());
    }
}

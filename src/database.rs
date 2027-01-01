//! Databases for PHP: who may use which, and the connections that outlive a request.
//!
//! A request borrows a connection and never learns its address or password. When it is done,
//! the host logs in again on the same connection, which makes the server forget everything the
//! request did to it. If a request dies with a query still running, the query is killed.
#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;
use wasmtime::component::Resource;
use wasmtime::{Result, bail, error::Context};

use crate::mysql::{Charset, Conn, Error as MysqlError, Login, Session};
use crate::policy::{Grants, normalize};
use crate::sandbox::State;
use crate::sandbox::db::{Error, Host, HostConnection, Options, Outcome, Page, Prepared, Status, Value};

/// How long to wait for a free connection, and for the server to log us in.
const PATIENCE: Duration = Duration::from_secs(10);
/// A connection that idled longer may have been dropped somewhere on the way.
const MAX_IDLE: Duration = Duration::from_secs(60);
/// One request must not use up what is there for all.
const MAX_PER_REQUEST: u32 = 8;

pub struct Databases(HashMap<String, Arc<Server>>);

impl Databases {
    pub fn new(grants: &Grants) -> Result<Self> {
        let mut servers = HashMap::new();
        for grant in &grants.allow_db {
            // Errors name the variable. Its value has a password in it.
            let url = std::env::var(&grant.variable).with_context(|| format!("cannot read ${}", grant.variable))?;
            let server = Server::new(&url, grants.db_connections).with_context(|| format!("in ${}", grant.variable))?;
            servers.insert(grant.name.clone(), Arc::new(server));
        }
        Ok(Self(servers))
    }

    pub async fn close(&self) {
        for server in self.0.values() {
            let _ = timeout(PATIENCE, server.slots.acquire_many(server.limit)).await;
            server.idle.lock().unwrap().clear();
        }
    }
}

struct Server {
    login: Login,
    database: Option<Vec<u8>>,
    limit: u32,
    /// A slot is taken for as long as a connection is in use or being cleaned.
    slots: Arc<Semaphore>,
    /// Clean connections, never more than there are free slots.
    idle: Mutex<Vec<Idle>>,
}

struct Idle {
    conn: Conn,
    session: Session,
    since: Instant,
}

impl Server {
    fn new(url: &str, limit: u32) -> Result<Self> {
        let rest = url.strip_prefix("mysql://").context("expected mysql://user:password@host:port/database")?;
        if rest.contains('?') {
            bail!("parameters after ? are not supported");
        }
        // The last @, as people forget to encode the ones in their password.
        let (user, rest) = rest.rsplit_once('@').context("the user is missing")?;
        let (user, password) = user.split_once(':').unwrap_or((user, ""));
        let (address, database) = rest.split_once('/').unwrap_or((rest, ""));
        let (host, port) = match address.rsplit_once(':') {
            Some((host, port)) if !port.ends_with(']') => (host, port.parse().ok().context("bad port")?),
            _ => (address, 3306),
        };
        let host = host.trim_start_matches('[').trim_end_matches(']');
        if host.is_empty() {
            bail!("the host is missing");
        }
        let decode = crate::web::percent_decode;
        Ok(Self {
            login: Login { host: host.into(), port, user: decode(user), password: decode(password) },
            database: (!database.is_empty()).then(|| decode(database).into_bytes()),
            limit,
            slots: Arc::new(Semaphore::new(limit as usize)),
            idle: Mutex::default(),
        })
    }

    async fn borrow(self: Arc<Self>, session: Session) -> Result<Connection, Error> {
        let too_many = || error(1040, "08004", "Too many connections");
        let slot = timeout(PATIENCE, self.slots.clone().acquire_owned()).await.map_err(|_| too_many())?.unwrap();
        let conn = match self.take_idle(&session) {
            Some(conn) => conn,
            None => timeout(PATIENCE, Conn::connect(&self.login, &session))
                .await
                .unwrap_or_else(|_| Err(io::Error::from(io::ErrorKind::TimedOut).into()))
                .map_err(|e| explain(e, 2002))?,
        };
        Ok(Connection { inner: Some((conn, slot)), server: self, session, statements: HashMap::new(), done: false })
    }

    fn take_idle(&self, session: &Session) -> Option<Conn> {
        let mut idle = self.idle.lock().unwrap();
        idle.retain(|i| i.since.elapsed() < MAX_IDLE && i.conn.is_alive());
        if let Some(i) = idle.iter().rposition(|i| i.session == *session) {
            return Some(idle.remove(i).conn);
        }
        // The new connection needs room.
        if idle.len() > self.slots.available_permits() {
            idle.remove(0);
        }
        None
    }

    async fn clean(&self, mut conn: Conn, session: Session) {
        if let Ok(Ok(())) = timeout(PATIENCE, conn.renew(&self.login, &session)).await {
            self.idle.lock().unwrap().push(Idle { conn, session, since: Instant::now() });
        }
    }

    /// The server does not notice that we hang up before it is done. So tell it.
    async fn kill(&self, conn: Conn) {
        let session = Session { database: None, charset: None, found_rows: false, multi_statements: false };
        let kill = async { Conn::connect(&self.login, &session).await?.kill(conn.id).await };
        let problem = match timeout(PATIENCE, kill).await {
            Ok(Ok(())) | Ok(Err(MysqlError::Server { code: 1094, .. })) => return, // 1094: it ended by itself
            Ok(Err(MysqlError::Server { message, .. })) => String::from_utf8_lossy(&message).into_owned(),
            Ok(Err(MysqlError::Io(e))) => e.to_string(),
            Err(e) => e.to_string(),
        };
        eprintln!("phox: cannot stop a query that outlived its request: {problem:?}");
    }
}

/// A connection in the hands of one request.
pub struct Connection {
    /// Always there, until it is dropped.
    inner: Option<(Conn, OwnedSemaphorePermit)>,
    server: Arc<Server>,
    session: Session,
    /// How many parameters each prepared statement takes.
    statements: HashMap<u32, u16>,
    /// PHP closed it in good order.
    done: bool,
}

impl Connection {
    fn conn(&mut self) -> &mut Conn {
        &mut self.inner.as_mut().unwrap().0
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        let (Some((conn, slot)), Ok(runtime)) = (self.inner.take(), tokio::runtime::Handle::try_current()) else {
            return;
        };
        let (server, session, done) = (self.server.clone(), self.session.clone(), self.done);
        runtime.spawn(async move {
            if !conn.is_idle() {
                server.kill(conn).await;
            } else if done {
                server.clean(conn, session).await;
            }
            drop(slot);
        });
    }
}

fn error(code: u32, sqlstate: &str, message: &str) -> Error {
    Error { code, sqlstate: sqlstate.into(), message: message.into() }
}

/// As PHP knows them. The operator's address stays out of it.
fn explain(e: MysqlError, broken: u32) -> Error {
    match e {
        MysqlError::Server { code, sqlstate, message } => Error { code: code.into(), sqlstate, message },
        MysqlError::Io(e) if broken == 2002 => error(broken, "HY000", &e.to_string()),
        MysqlError::Io(_) => error(2006, "HY000", "MySQL server has gone away"),
    }
}

impl State {
    fn conn(&mut self, this: &Resource<Connection>) -> Result<&mut Conn> {
        Ok(self.table.get_mut(this)?.conn())
    }

    async fn open(&mut self, name: &[u8], options: Options) -> Result<Connection, Error> {
        let name = String::from_utf8_lossy(name);
        let server = self.databases.0.get(&normalize(&name)).ok_or_else(|| {
            error(2002, "HY000", &format!("no database was granted as \"{name}\" (--allow-db {name}=VARIABLE)"))
        })?;
        // PHP may expect a user with fewer rights. Do not quietly give it another.
        if let Some(user) = options.user.filter(|u| !u.is_empty() && **u != *server.login.user.as_bytes()) {
            let user = String::from_utf8_lossy(&user);
            return Err(error(1045, "28000", &format!("Access denied for user '{user}', \"{name}\" was granted with another one")));
        }
        let charset = match options.charset {
            Some(name) => Some(Charset::named(&name).ok_or_else(|| error(2019, "HY000", "Unknown character set"))?),
            None => None,
        };
        if self.connections >= MAX_PER_REQUEST {
            return Err(error(1040, "08004", "Too many connections in one request"));
        }
        let session = Session {
            database: options.database.or_else(|| server.database.clone()),
            charset,
            found_rows: options.found_rows,
            multi_statements: options.multi_statements,
        };
        server.clone().borrow(session).await
    }
}

impl Host for State {}

impl HostConnection for State {
    async fn open(&mut self, name: Vec<u8>, options: Options) -> Result<Result<Resource<Connection>, Error>> {
        Ok(match State::open(self, &name, options).await {
            Ok(connection) => {
                self.connections += 1;
                Ok(self.table.push(connection)?)
            }
            Err(e) => Err(e),
        })
    }

    async fn query(&mut self, this: Resource<Connection>, sql: Vec<u8>) -> Result<Result<Outcome, Error>> {
        Ok(self.conn(&this)?.query(&sql).await.map_err(|e| explain(e, 2006)))
    }

    async fn prepare(&mut self, this: Resource<Connection>, sql: Vec<u8>) -> Result<Result<Prepared, Error>> {
        let connection = self.table.get_mut(&this)?;
        let result = connection.conn().prepare(&sql).await;
        if let Ok(p) = &result {
            connection.statements.insert(p.id, p.params);
        }
        Ok(result.map_err(|e| explain(e, 2006)))
    }

    async fn execute(
        &mut self,
        this: Resource<Connection>,
        statement: u32,
        params: Vec<Value>,
    ) -> Result<Result<Outcome, Error>> {
        let connection = self.table.get_mut(&this)?;
        if connection.statements.get(&statement).map(|&n| n.into()) != Some(params.len()) {
            return Ok(Err(error(2031, "HY093", "No data supplied for parameters in prepared statement")));
        }
        Ok(connection.conn().execute(statement, &params).await.map_err(|e| explain(e, 2006)))
    }

    async fn close_statement(&mut self, this: Resource<Connection>, statement: u32) -> Result<()> {
        let connection = self.table.get_mut(&this)?;
        // While another query is still going on this is refused. Then it stays until the end.
        if connection.statements.remove(&statement).is_some() {
            let _ = connection.conn().close_statement(statement).await;
        }
        Ok(())
    }

    async fn fetch(&mut self, this: Resource<Connection>, native: bool) -> Result<Result<Page, Error>> {
        Ok(self.conn(&this)?.fetch(native).await.map_err(|e| explain(e, 2006)))
    }

    async fn skip(&mut self, this: Resource<Connection>) -> Result<Result<(), Error>> {
        Ok(self.conn(&this)?.skip().await.map_err(|e| explain(e, 2006)))
    }

    async fn next_result(&mut self, this: Resource<Connection>) -> Result<Result<Option<Outcome>, Error>> {
        Ok(self.conn(&this)?.next_result().await.map_err(|e| explain(e, 2006)))
    }

    async fn quote(&mut self, this: Resource<Connection>, text: Vec<u8>) -> Result<Vec<u8>> {
        Ok(self.conn(&this)?.quote(&text))
    }

    async fn status(&mut self, this: Resource<Connection>) -> Result<Status> {
        Ok(self.conn(&this)?.status())
    }

    async fn version(&mut self, this: Resource<Connection>) -> Result<String> {
        Ok(self.conn(&this)?.version.clone())
    }

    async fn info(&mut self, this: Resource<Connection>) -> Result<Result<Vec<u8>, Error>> {
        Ok(self.conn(&this)?.info().await.map_err(|e| explain(e, 2006)))
    }

    async fn drop(&mut self, this: Resource<Connection>) -> Result<()> {
        self.table.delete(this)?.done = true;
        self.connections -= 1;
        Ok(())
    }
}

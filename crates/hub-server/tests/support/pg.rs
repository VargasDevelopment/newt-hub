//! A private PostgreSQL 17 cluster per test, from the pinned binaries that
//! tools/postgres.sh exports (or `NEWT_HUB_PG_BIN`). Missing binaries fail the
//! test: the storage tests never skip.

use std::{
    env,
    io::{Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use postgres::{Client, Config, NoTls};

// Both from the including module, so the server's own unit tests can include
// this file too.
use super::{INSTANCE_KEY, Scratch};

pub fn binaries() -> PathBuf {
    let bin = env::var_os("NEWT_HUB_PG_BIN").map_or_else(
        || Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.tools/postgres/bin"),
        PathBuf::from,
    );
    assert!(
        bin.join("postgres").is_file(),
        "PostgreSQL 17 binaries are missing from {}: run tools/postgres.sh or set NEWT_HUB_PG_BIN",
        bin.display()
    );
    bin
}

pub struct Cluster {
    pub dir: Scratch,
    bin: PathBuf,
}

impl Cluster {
    /// A running cluster with the server's durable defaults.
    pub fn start() -> Self {
        Self::with(&[])
    }

    /// A running cluster with extra `postgresql.conf` lines.
    pub fn with(settings: &[&str]) -> Self {
        let cluster = Self {
            dir: Scratch::new(),
            bin: binaries(),
        };
        // --no-sync only skips flushing initdb's own files; the server runs
        // with fsync on.
        cluster.run(
            Command::new(cluster.bin.join("initdb"))
                .args(["-U", "newt", "--locale=C", "-E", "UTF8", "--auth=trust"])
                .args(["--no-sync", "--no-instructions", "-D"])
                .arg(cluster.data()),
        );
        let mut conf = format!(
            "listen_addresses = ''\nunix_socket_directories = '{}'\nport = 5432\n\
             shared_buffers = 16MB\nmax_connections = 20\n",
            cluster.dir.0.display()
        );
        for line in settings {
            conf.push_str(line);
            conf.push('\n');
        }
        let path = cluster.data().join("postgresql.conf");
        let mut file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        file.write_all(conf.as_bytes()).unwrap();
        cluster.resume();
        cluster
            .admin("postgres")
            .batch_execute("CREATE ROLE hub LOGIN")
            .unwrap();
        cluster
    }

    fn data(&self) -> PathBuf {
        self.dir.0.join("data")
    }

    pub fn socket(&self) -> PathBuf {
        self.dir.0.join(".s.PGSQL.5432")
    }

    fn run(&self, command: &mut Command) -> Output {
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "{command:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }

    fn pg_ctl(&self, args: &[&str]) -> Command {
        let mut command = Command::new(self.bin.join("pg_ctl"));
        command.arg("-D").arg(self.data()).args(args);
        command
    }

    /// Start the stopped server and wait until it accepts connections.
    pub fn resume(&self) {
        let log = self.dir.0.join("server.log");
        self.run(self.pg_ctl(&["-w", "-t", "60", "-l"]).arg(log).arg("start"));
    }

    /// `pg_ctl stop` in `mode`: `fast` rolls back open sessions; `immediate`
    /// is a crash that recovers from the WAL on the next start.
    pub fn stop(&self, mode: &str) {
        self.run(&mut self.pg_ctl(&["-w", "-t", "60", "-m", mode, "stop"]));
    }

    /// The Hub connects as `hub`, an ordinary role that owns its database,
    /// as a hosted database's owner would.
    pub fn url(&self, database: &str) -> Config {
        self.url_text(database).parse().unwrap()
    }

    /// [`url`](Self::url) as text, for `HUB_DATABASE_URL`.
    pub fn url_text(&self, database: &str) -> String {
        self.url_as("hub", database)
    }

    /// A connection string for `role`, which trust authentication admits
    /// without a password.
    pub fn url_as(&self, role: &str, database: &str) -> String {
        format!(
            "host={} port=5432 user={role} dbname={database}",
            self.dir.0.display()
        )
    }

    /// A superuser session, to change or inspect what the Hub cannot.
    pub fn admin(&self, database: &str) -> Client {
        let url = format!(
            "host={} port=5432 user=newt dbname={database}",
            self.dir.0.display()
        );
        Client::connect(&url, NoTls).unwrap()
    }

    /// Wait until the backend of a terminated session ended.
    pub fn settle(&self) {
        settle(&self.socket());
    }

    /// Tables in a database's schema: none until a start or tool initializes it.
    pub fn tables(&self, database: &str) -> i64 {
        self.admin(database)
            .query_one(
                "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'",
                &[],
            )
            .unwrap()
            .get(0)
    }

    /// A new empty database owned by `hub`; returns its name.
    pub fn database(&self) -> String {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let name = format!("hub{}", NEXT.fetch_add(1, Ordering::Relaxed));
        self.admin("postgres")
            .batch_execute(&format!("CREATE DATABASE {name} OWNER hub"))
            .unwrap();
        name
    }
}

/// Every table's rows in a stable text form, to show a refusal changed
/// nothing.
pub fn snapshot(client: &mut Client) -> Vec<String> {
    let tables: Vec<String> = client
        .query(
            "SELECT format('%I.%I', nspname, relname) FROM pg_class c
             JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE nspname NOT IN ('pg_catalog', 'information_schema') AND relkind = 'r'
             ORDER BY 1",
            &[],
        )
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect();
    let mut lines = Vec::new();
    for table in tables {
        for row in client
            .query(&format!("SELECT t::text FROM {table} t ORDER BY 1"), &[])
            .unwrap()
        {
            lines.push(format!("{table} {}", row.get::<_, String>(0)));
        }
        lines.push(table);
    }
    lines
}

/// A private cluster with one empty Hub database.
pub struct Database {
    pub cluster: Cluster,
    pub name: String,
}

impl Database {
    pub fn new() -> Self {
        let cluster = Cluster::start();
        let name = cluster.database();
        Self { cluster, name }
    }

    pub fn url(&self) -> Config {
        self.cluster.url(&self.name)
    }

    /// A superuser session on this database.
    pub fn admin(&self) -> Client {
        self.cluster.admin(&self.name)
    }

    /// [`url`](Self::url) as text, for `HUB_DATABASE_URL`.
    pub fn url_text(&self) -> String {
        self.cluster.url_text(&self.name)
    }

    pub fn tables(&self) -> i64 {
        self.cluster.tables(&self.name)
    }
}

impl Drop for Cluster {
    fn drop(&mut self) {
        let _ = self.pg_ctl(&["-w", "-m", "immediate", "stop"]).output();
    }
}

/// Wait until no session holds the Hub's instance lock: a lost connection's
/// backend releases it only when it ends.
fn settle(socket: &Path) {
    let dir = socket.parent().unwrap().display();
    let url = format!("host={dir} port=5432 user=newt dbname=postgres");
    let mut admin = Client::connect(&url, NoTls).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    // PostgreSQL shows a bigint advisory key as its high and low halves.
    while admin
        .query_one(
            "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND objsubid = 1
               AND (classid::bigint << 32 | objid::bigint) = $1",
            &[&INSTANCE_KEY],
        )
        .unwrap()
        .get::<_, i64>(0)
        > 0
    {
        assert!(
            Instant::now() < deadline,
            "the instance lock was never released"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

/// Where a [`Proxy`] cuts the next connection that sends `COMMIT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cut {
    /// The server never receives the commit.
    BeforeCommit,
    /// The server commits; the client never sees the reply.
    AfterCommit,
}

/// A TCP front for a cluster's socket that adds a round-trip delay and can
/// cut a connection at its commit.
pub struct Proxy {
    pub port: u16,
    socket: PathBuf,
    cut: Arc<Mutex<Option<Cut>>>,
    accepted: Arc<AtomicUsize>,
}

// The simple-query message the client library sends to commit.
const COMMIT: &[u8] = b"Q\0\0\0\x0bCOMMIT\0";

impl Proxy {
    pub fn start(socket: PathBuf, round_trip: Duration) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let cut = Arc::new(Mutex::new(None));
        let accepted = Arc::new(AtomicUsize::new(0));
        let (armed, count) = (Arc::clone(&cut), Arc::clone(&accepted));
        let target = socket.clone();
        thread::spawn(move || {
            for client in listener.incoming() {
                let Ok(client) = client else { return };
                count.fetch_add(1, Ordering::SeqCst);
                let Ok(server) = UnixStream::connect(&target) else {
                    continue;
                };
                client.set_nodelay(true).unwrap();
                pump(client, server, round_trip / 2, Arc::clone(&armed));
            }
        });
        Self {
            port,
            socket,
            cut,
            accepted,
        }
    }

    /// Wait until the backend of a cut connection ended; it ends after the
    /// client saw the cut.
    pub fn settle(&self) {
        settle(&self.socket);
    }

    /// Connections accepted so far, reached or not.
    pub fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }

    pub fn url(&self, database: &str) -> Config {
        format!(
            "host=127.0.0.1 port={} user=hub dbname={database}",
            self.port
        )
        .parse()
        .unwrap()
    }

    pub fn arm(&self, cut: Cut) {
        *self.cut.lock().unwrap() = Some(cut);
    }

    /// Whether the armed cut is still waiting for a commit.
    pub fn armed(&self) -> bool {
        self.cut.lock().unwrap().is_some()
    }
}

fn pump(client: TcpStream, server: UnixStream, delay: Duration, cut: Arc<Mutex<Option<Cut>>>) {
    let (mut client_in, mut client_out) = (client.try_clone().unwrap(), client);
    let (mut server_in, mut server_out) = (server.try_clone().unwrap(), server);
    // Set before a commit is forwarded, so its reply never reaches the client.
    let muted = Arc::new(AtomicBool::new(false));
    let mute = Arc::clone(&muted);
    thread::spawn(move || {
        let mut buf = vec![0; 1 << 16];
        while let Ok(read @ 1..) = server_in.read(&mut buf) {
            thread::sleep(delay);
            if muted.load(Ordering::SeqCst) || client_out.write_all(&buf[..read]).is_err() {
                break;
            }
        }
        let _ = client_out.shutdown(Shutdown::Both);
        let _ = server_in.shutdown(Shutdown::Both);
    });
    thread::spawn(move || {
        let mut buf = vec![0; 1 << 16];
        // The end of the previous read, so a COMMIT split across reads is seen.
        let mut tail = Vec::new();
        while let Ok(read @ 1..) = client_in.read(&mut buf) {
            let chunk = &buf[..read];
            tail.extend_from_slice(chunk);
            let commit = tail.windows(COMMIT.len()).any(|window| window == COMMIT);
            tail.drain(..tail.len().saturating_sub(COMMIT.len() - 1));
            let fired = if commit {
                cut.lock().unwrap().take()
            } else {
                None
            };
            thread::sleep(delay);
            match fired {
                Some(Cut::BeforeCommit) => break,
                Some(Cut::AfterCommit) => mute.store(true, Ordering::SeqCst),
                None => {}
            }
            if server_out.write_all(chunk).is_err() {
                break;
            }
        }
        let _ = client_in.shutdown(Shutdown::Both);
        if !mute.load(Ordering::SeqCst) {
            let _ = server_out.shutdown(Shutdown::Both);
        }
    });
}

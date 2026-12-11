use std::{
    env, fmt,
    net::{Ipv4Addr, SocketAddr},
    num::NonZeroU32,
    path::PathBuf,
    time::Duration,
};

use axum::http::HeaderName;

/// Everything an instance needs. The origin names the public HTTPS endpoint
/// that proofs bind to; it can differ from the bind address behind NAT.
#[derive(Debug, Clone)]
pub struct Config {
    pub origin: String,
    /// None disables file-free enrollment; zero admits no new collections.
    pub enrollment_capacity: Option<usize>,
    pub bind: SocketAddr,
    pub certificate: PathBuf,
    pub private_key: PathBuf,
    /// Its `Debug` form redacts the password.
    pub database: postgres::Config,
    /// How long a start waits for a previous instance, such as the one a
    /// deployment replaces, to release the database.
    pub instance_wait: Duration,
    pub deadlines: Deadlines,
    pub max_records: NonZeroU32,
    pub control_directory: Option<PathBuf>,
    pub trusted_proxy: Option<(String, HeaderName)>,
    pub log_device_key: Option<LogDeviceKey>,
}

/// Dedicated key for deriving daily device pseudonyms.
#[derive(Clone)]
pub struct LogDeviceKey(pub(crate) [u8; 32]);

impl LogDeviceKey {
    pub fn from_hex(value: &str) -> Result<Self, &'static str> {
        const INVALID: &str = "HUB_LOG_DEVICE_KEY must be 64 hex characters";
        if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(INVALID);
        }
        let mut key = [0; 32];
        for (index, byte) in key.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&value[index * 2..][..2], 16).map_err(|_| INVALID)?;
        }
        Ok(Self(key))
    }
}

impl fmt::Debug for LogDeviceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LogDeviceKey([redacted])")
    }
}

/// Each phase of a connection has its own deadline, so a slow but steady
/// download is never cut off while a stalled peer cannot hold a connection.
#[derive(Debug, Clone, Copy)]
pub struct Deadlines {
    pub handshake: Duration,
    /// Also bounds an idle keep-alive connection.
    pub header: Duration,
    pub body: Duration,
    /// The longest a socket write may wait without sending a byte.
    pub write_idle: Duration,
}

impl Default for Deadlines {
    fn default() -> Self {
        let ten = Duration::from_secs(10);
        Self {
            handshake: ten,
            header: ten,
            body: ten,
            write_idle: ten,
        }
    }
}

pub const USAGE: &str =
    "usage: newt-hub [add-a-newt] --origin https://HOST[:PORT] --cert CHAIN.pem \
--key KEY.pem [--bind ADDRESS:PORT] [--control-dir DIR] \
[--proxy-host HOST --proxy-ip-header HEADER] [--max-records COUNT]
       newt-hub migrate https://HOST[:PORT]

HUB_DATABASE_URL names the PostgreSQL 17 database, as
postgres://USER:PASSWORD@HOST:PORT/DATABASE or key=value pairs.
The default bind address is 127.0.0.1:8443. Pass a LAN address explicitly.";

/// The environment variable that names the database. A connection string
/// holds a password, so it never comes from the command line, which other
/// local users can read, and no message repeats it.
pub const DATABASE_URL: &str = "HUB_DATABASE_URL";

/// The database named by [`DATABASE_URL`].
pub fn database_from_env() -> Result<postgres::Config, String> {
    let value = env::var_os(DATABASE_URL).ok_or_else(|| format!("{DATABASE_URL} is required"))?;
    value
        .to_str()
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| format!("{DATABASE_URL} is not a PostgreSQL connection string"))
}

impl Config {
    /// Parse `--name value` pairs. Maintenance and proxy trust are opt-in.
    pub fn from_args(
        mut args: impl Iterator<Item = String>,
        database: postgres::Config,
    ) -> Result<Self, String> {
        let mut origin = None;
        let mut max_records = NonZeroU32::new(newt_hub_protocol::hub::MAX_RECORDS).unwrap();
        let mut bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 8443));
        let (mut certificate, mut private_key) = (None, None);
        let (mut control_directory, mut proxy_host, mut proxy_ip_header) = (None, None, None);
        while let Some(flag) = args.next() {
            let value = args
                .next()
                .ok_or_else(|| format!("{} needs a value", shown(&flag)))?;
            match flag.as_str() {
                "--origin" => origin = Some(value),
                "--bind" => bind = value.parse().map_err(|_| "--bind needs ADDRESS:PORT")?,
                "--cert" => certificate = Some(value.into()),
                "--key" => private_key = Some(value.into()),
                "--max-records" => {
                    max_records = value
                        .parse()
                        .map_err(|_| "--max-records needs a positive u32")?;
                }
                "--control-dir" => control_directory = Some(value.into()),
                "--proxy-host" => proxy_host = Some(value),
                "--proxy-ip-header" => proxy_ip_header = Some(value),
                _ => return Err(format!("unknown flag {}", shown(&flag))),
            }
        }
        let trusted_proxy = match (proxy_host, proxy_ip_header) {
            (Some(host), Some(header)) if !host.is_empty() => Some((
                host,
                HeaderName::try_from(header).map_err(|_| "invalid proxy IP header name")?,
            )),
            (None, None) => None,
            _ => return Err("provide both a proxy host and a valid IP header name".into()),
        };
        let missing = |flag: &str| format!("{flag} is required");
        Ok(Self {
            origin: origin.ok_or_else(|| missing("--origin"))?,
            bind,
            enrollment_capacity: None,
            certificate: certificate.ok_or_else(|| missing("--cert"))?,
            private_key: private_key.ok_or_else(|| missing("--key"))?,
            database,
            instance_wait: Duration::from_secs(60),
            deadlines: Deadlines::default(),
            max_records,
            control_directory,
            trusted_proxy,
            log_device_key: None,
        })
    }
}

/// A flag's name as a message may show it. An argument can be a connection
/// string pasted in place of a flag or after `=`, so nothing else is shown.
fn shown(flag: &str) -> &str {
    let name = flag.split('=').next().unwrap_or_default();
    match name.strip_prefix("--") {
        Some(rest)
            if rest
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'-') =>
        {
            name
        }
        _ => "an argument",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_database_password_never_reaches_debug_output() {
        let database = "postgres://hub:synthetic-secret@db.example.com/hub"
            .parse()
            .unwrap();
        let args = [
            "--origin",
            "https://hub.example.com",
            "--cert",
            "c",
            "--key",
            "k",
        ];
        let config = Config::from_args(args.into_iter().map(String::from), database).unwrap();
        let debug = format!("{config:?}");
        assert!(debug.contains("db.example.com"), "{debug}");
        assert!(!debug.contains("synthetic-secret"), "{debug}");
    }
}

use std::{
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
};

/// Everything an instance needs. The origin names the public HTTPS endpoint
/// that proofs bind to; it can differ from the bind address behind NAT.
#[derive(Debug, Clone)]
pub struct Config {
    pub origin: String,
    pub bind: SocketAddr,
    pub certificate: PathBuf,
    pub private_key: PathBuf,
    pub database: PathBuf,
}

pub const USAGE: &str = "usage: newt-hub --origin https://HOST[:PORT] --cert CHAIN.pem \
--key KEY.pem --db HUB.sqlite [--bind ADDRESS:PORT]

The default bind address is 127.0.0.1:8443. Pass a LAN address explicitly.";

impl Config {
    /// Parse `--name value` pairs. Every flag except `--bind` is required.
    pub fn from_args(mut args: impl Iterator<Item = String>) -> Result<Self, String> {
        let mut origin = None;
        let mut bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 8443));
        let (mut certificate, mut private_key, mut database) = (None, None, None);
        while let Some(flag) = args.next() {
            let value = args.next().ok_or_else(|| format!("{flag} needs a value"))?;
            match flag.as_str() {
                "--origin" => origin = Some(value),
                "--bind" => {
                    bind = value
                        .parse()
                        .map_err(|_| format!("--bind {value} is not ADDRESS:PORT"))?
                }
                "--cert" => certificate = Some(value.into()),
                "--key" => private_key = Some(value.into()),
                "--db" => database = Some(value.into()),
                _ => return Err(format!("unknown flag {flag}")),
            }
        }
        let missing = |flag: &str| format!("{flag} is required");
        Ok(Self {
            origin: origin.ok_or_else(|| missing("--origin"))?,
            bind,
            certificate: certificate.ok_or_else(|| missing("--cert"))?,
            private_key: private_key.ok_or_else(|| missing("--key"))?,
            database: database.ok_or_else(|| missing("--db"))?,
        })
    }
}

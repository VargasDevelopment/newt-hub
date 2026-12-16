//! Thin HTTPS adapter around the transport-independent Hub core, with its
//! PostgreSQL storage. Authentication, scope and transaction rules
//! stay in the core; this crate only routes bodies, bounds work and maps
//! outcomes to status codes.
#![forbid(unsafe_code)]

mod config;
mod control;
mod operational_log;
pub mod pg;
mod serve;
mod setup;

pub use config::{Config, DATABASE_URL, Deadlines, LogDeviceKey, USAGE, database_from_env};
pub use control::{control, control_status, purge_collection, retire, retire_collection};
pub use serve::{Instance, StartError};
pub use setup::{add_a_newt, db_check, migrate};

use newt_hub_protocol::hub::{self, Entropy};

/// Operating-system randomness for challenges and grant IDs.
pub struct SystemEntropy;

impl Entropy for SystemEntropy {
    fn fill(&mut self, output: &mut [u8]) -> hub::Result<()> {
        getrandom::fill(output).map_err(|_| hub::Error::Entropy)
    }
}

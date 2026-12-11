//! Thin HTTPS adapter around the transport-independent Hub core, with its
//! SQLite and PostgreSQL storage. Authentication, scope and transaction rules
//! stay in the core; this crate only routes bodies, bounds work and maps
//! outcomes to status codes.
#![forbid(unsafe_code)]

mod config;
mod control;
mod operational_log;
pub mod pg;
mod serve;
mod setup;
pub mod sqlite;

pub use config::{Config, Deadlines, LogDeviceKey, USAGE};
pub use control::{control, control_status, retire, retire_collection};
pub use serve::{Instance, StartError};
pub use setup::add_a_newt;

use newt_hub_protocol::hub::{self, Entropy};

/// Operating-system randomness for challenges and grant IDs.
pub struct SystemEntropy;

impl Entropy for SystemEntropy {
    fn fill(&mut self, output: &mut [u8]) -> hub::Result<()> {
        getrandom::fill(output).map_err(|_| hub::Error::Entropy)
    }
}

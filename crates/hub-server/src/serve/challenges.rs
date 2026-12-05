use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use newt_hub_protocol::hub::{Hub, Id, Operation, RequestReport, Result};

use crate::{SystemEntropy, sqlite::SqliteStorage};

// A full cutover can read and stage 200 records. Leave room for both
// passes and their control requests, above the handful used by normal sync.
pub(super) const BURST: u32 = 512;
pub(super) const REFILL_EVERY: Duration = Duration::from_millis(250);

/// Each stored instant is when that grant's bucket will be full again.
#[derive(Default)]
pub(super) struct ChallengeLimits {
    full_at: HashMap<Id, Instant>,
    next_sweep: Option<Instant>,
}

impl ChallengeLimits {
    pub(super) fn handle(
        &mut self,
        hub: &mut Hub<SqliteStorage, SystemEntropy>,
        operation: Operation,
        body: &[u8],
        wall_time: u64,
        now: Instant,
        report: &mut RequestReport,
    ) -> Result<Vec<u8>> {
        if operation == Operation::Challenge {
            return self.issue(hub, body, wall_time, now);
        }
        hub.handle_reported(
            operation,
            body,
            wall_time,
            |grant| {
                self.admit(grant, now);
            },
            report,
        )
    }

    pub(super) fn issue(
        &mut self,
        hub: &mut Hub<SqliteStorage, SystemEntropy>,
        body: &[u8],
        wall_time: u64,
        now: Instant,
    ) -> Result<Vec<u8>> {
        hub.handle_challenge(body, wall_time, |grant| self.admit(grant, now))
    }

    fn admit(&mut self, grant: Id, now: Instant) -> bool {
        let burst_window = REFILL_EVERY * BURST;
        if self.next_sweep.is_none_or(|sweep| sweep <= now) {
            self.full_at.retain(|_, full| *full > now);
            self.next_sweep = Some(now + burst_window);
        }
        let full = self.full_at.entry(grant).or_insert(now);
        let next = (*full).max(now) + REFILL_EVERY;
        if next > now + burst_window {
            return false;
        }
        *full = next;
        true
    }
}

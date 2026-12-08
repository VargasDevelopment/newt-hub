use std::{
    fmt, io,
    net::IpAddr,
    time::Instant,
};

use axum::http::{HeaderMap, HeaderName, StatusCode};
use newt_hub_protocol::hub::{Operation, RecordOutcome};

#[derive(Clone, Copy)]
pub(crate) enum Event {
    Overloaded,
    GrantRateLimited,
    RendezvousRateLimited,
    Fenced,
    Unavailable,
    StorageUnavailable,
    EntropyUnavailable,
}

impl Event {
    fn label(self) -> &'static str {
        match self {
            Self::Overloaded => "overloaded",
            Self::RendezvousRateLimited => "rendezvous_rate_limited",
            Self::GrantRateLimited => "grant_rate_limited",
            Self::Fenced => "fenced",
            Self::Unavailable => "unavailable",
            Self::StorageUnavailable => "storage_unavailable",
            Self::EntropyUnavailable => "entropy_unavailable",
        }
    }
}

/// Parsed strictly for in-memory admission and rate limiting on a connection
/// already matched to the configured proxy. Never serialized into app logs.
pub(crate) fn client_ip(
    headers: &HeaderMap,
    verified_header: Option<&HeaderName>,
) -> Option<IpAddr> {
    let mut values = headers.get_all(verified_header?).iter();
    let address = values.next()?.to_str().ok()?.parse().ok()?;
    values.next().is_none().then_some(address)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DevicePseudonym([u8; 16]);

impl DevicePseudonym {
    pub fn from_mac(mac: [u8; 32]) -> Self {
        let mut truncated = [0; 16];
        truncated.copy_from_slice(&mac[..16]);
        Self(truncated)
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct Observation {
    pub device: Option<DevicePseudonym>,
    pub record_outcome: Option<RecordOutcome>,
    pub proof_rejected: bool,
}

#[derive(Clone, Copy)]
pub(crate) struct RequestId([u8; 16]);

impl RequestId {
    pub fn generate() -> Option<Self> {
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes).ok()?;
        Some(Self(bytes))
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct RequestMetrics {
    pub operation: Option<Operation>,
    pub request_bytes: Option<usize>,
    pub event: Option<Event>,
    pub observation: Observation,
}

impl RequestMetrics {
    pub fn line(
        self,
        status: StatusCode,
        start: Instant,
        timestamp: u128,
        request_id: Option<RequestId>,
        response_bytes: Option<u64>,
    ) -> String {
        let operation = self.operation.map_or("other", Operation::suffix);
        let duration = start.elapsed().as_micros();
        let event = self.event.map(Event::label).or(match status {
            StatusCode::FORBIDDEN if self.observation.proof_rejected => Some("proof_rejected"),
            StatusCode::FORBIDDEN => Some("refused"),
            StatusCode::BAD_REQUEST => Some("invalid"),
            StatusCode::PAYLOAD_TOO_LARGE => Some("body_limit"),
            StatusCode::REQUEST_TIMEOUT => Some("body_timeout"),
            StatusCode::UNSUPPORTED_MEDIA_TYPE => Some("unsupported_media_type"),
            _ => None,
        });
        let status = status.as_u16();
        let request_bytes = number(self.request_bytes);
        let response_bytes = number(response_bytes);
        let event = quoted(event);
        let request_id = hex(request_id.map(|id| id.0));
        let device_pseudonym = hex(self.observation.device.map(|device| device.0));
        let record_outcome = quoted(self.observation.record_outcome.map(record_label));
        format!(
            "{{\"timestamp_unix_ms\":{timestamp},\"operation\":\"{operation}\",\"status\":{status},\
            \"duration_us\":{duration},\"request_bytes\":{request_bytes},\"response_bytes\":{response_bytes},\
            \"event\":{event},\"request_id\":{request_id},\
            \"device_pseudonym\":{device_pseudonym},\"record_outcome\":{record_outcome}}}"
        )
    }
}

pub(crate) fn emit(line: &str) {
    use io::Write;
    // The host may close stdout during shutdown. Logging must not panic.
    let _ = writeln!(io::stdout().lock(), "{line}");
}

fn number(value: Option<impl fmt::Display>) -> String {
    value.map_or("null".into(), |value| value.to_string())
}

fn record_label(outcome: RecordOutcome) -> &'static str {
    match outcome {
        RecordOutcome::Found => "found",
        RecordOutcome::Absent => "absent",
        RecordOutcome::Committed => "committed",
        RecordOutcome::Conflict => "conflict",
        RecordOutcome::ReceiptReplayed => "receipt_replayed",
    }
}

fn quoted(value: Option<impl fmt::Display>) -> String {
    value.map_or("null".into(), |value| format!("\"{value}\""))
}

fn hex(value: Option<[u8; 16]>) -> String {
    use fmt::Write;
    let Some(bytes) = value else {
        return "null".into();
    };
    let mut quoted = String::with_capacity(34);
    quoted.push('"');
    for byte in bytes {
        let _ = write!(quoted, "{byte:02x}");
    }
    quoted.push('"');
    quoted
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_routes_omit_client_ip_field() {
        for operation in [
            None,
            Some(Operation::Challenge),
            Some(Operation::RecordRead),
            Some(Operation::RecordCas),
            Some(Operation::RosterRead),
            Some(Operation::SetupPublicFirst),
            Some(Operation::PairingOpen),
            Some(Operation::PairingRedeem),
            Some(Operation::PairingCancel),
            Some(Operation::CutoverBeginMerkle),
            Some(Operation::CutoverReadBatch),
            Some(Operation::CutoverStageBatch),
            Some(Operation::ManifestPage),
            Some(Operation::ManifestProof),
        ] {
            let line = RequestMetrics {
                operation,
                ..RequestMetrics::default()
            }
            .line(StatusCode::OK, Instant::now(), 0, None, None);
            let suffix = operation.map_or("other", Operation::suffix);
            assert!(line.contains(&format!(r#""operation":"{suffix}""#)));
            assert!(!line.contains("client_ip"), "{line}");
        }
    }
}

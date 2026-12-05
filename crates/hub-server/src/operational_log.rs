use std::{
    fmt, io,
    net::IpAddr,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use axum::http::{HeaderMap, HeaderName, StatusCode};
use newt_hub_protocol::hub::Operation;

#[derive(Clone, Copy)]
pub(crate) enum Event {
    Overloaded,
    GrantRateLimited,
    Fenced,
    Unavailable,
}

impl Event {
    fn label(self) -> &'static str {
        match self {
            Self::Overloaded => "overloaded",
            Self::GrantRateLimited => "grant_rate_limited",
            Self::Fenced => "fenced",
            Self::Unavailable => "unavailable",
        }
    }
}

/// No raw request fields enter the log formatter. A forwarding header is
/// usable only on a connection already matched to the configured proxy.
pub(crate) fn client_ip(
    headers: &HeaderMap,
    verified_header: Option<&HeaderName>,
) -> Option<IpAddr> {
    let mut values = headers.get_all(verified_header?).iter();
    let address = values.next()?.to_str().ok()?.parse().ok()?;
    values.next().is_none().then_some(address)
}

#[derive(Clone, Copy, Default)]
pub(crate) struct RequestMetrics {
    pub operation: Option<Operation>,
    pub request_bytes: Option<usize>,
    pub event: Option<Event>,
}

impl RequestMetrics {
    pub fn line(
        self,
        status: StatusCode,
        start: Instant,
        response_bytes: Option<u64>,
        ip: Option<IpAddr>,
    ) -> String {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let operation = self.operation.map_or("other", Operation::suffix);
        let duration = start.elapsed().as_micros();
        let event = self.event.map(Event::label).or(match status {
            StatusCode::FORBIDDEN => Some("refused"),
            StatusCode::BAD_REQUEST => Some("invalid"),
            StatusCode::PAYLOAD_TOO_LARGE => Some("body_limit"),
            StatusCode::REQUEST_TIMEOUT => Some("body_timeout"),
            _ => None,
        });
        let status = status.as_u16();
        let request_bytes = number(self.request_bytes);
        let response_bytes = number(response_bytes);
        let event = event.map_or("null".into(), |value| format!("\"{value}\""));
        let ip = ip.map_or("null".into(), |value| format!("\"{value}\""));
        format!(
            "{{\"timestamp_unix_ms\":{timestamp},\"operation\":\"{operation}\",\"status\":{status},\
            \"duration_us\":{duration},\"request_bytes\":{request_bytes},\"response_bytes\":{response_bytes},\
            \"event\":{event},\"client_ip\":{ip}}}"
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

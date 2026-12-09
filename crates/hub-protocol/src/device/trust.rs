//! The endpoint trust decision (SPEC-NET-1). The TLS port reports what one
//! handshake established, and this decides before any request byte is sent.
//! Every mismatch fails closed.
//!
//! The device has no trusted time: server HTTP time never counts. In CA mode
//! the certificate dates then go unchecked, which the spec allows only under
//! a reviewed exception. That exception is the compile-time feature
//! `reviewed-ca-date-exception`; shippable builds leave it out, so CA mode
//! refuses there until trusted time exists. A pin needs no dates.

use subtle::ConstantTimeEq;

use super::credentials::{Origin, Trust};
use crate::{crypto::sha256, record::Hash};

/// Whether the TLS stack checked certificate validity against trusted time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Dates {
    Trusted,
    Unchecked,
}

/// What one TLS handshake established, as the platform port observed it.
pub struct Handshake<'a> {
    /// The canonical origin the client connected to.
    pub origin: &'a str,
    /// The chain verified to a configured CA anchor.
    pub chain: bool,
    /// The leaf certificate names the origin's host.
    pub hostname: bool,
    pub dates: Dates,
    /// SHA-256 of the leaf SubjectPublicKeyInfo DER.
    pub leaf_spki: Hash,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// The connection is not to the enrolled origin.
    Origin,
    /// The leaf key is not the pinned key.
    Pin,
    /// The chain does not verify to a CA anchor.
    Ca,
    /// The certificate does not name the origin's host.
    Hostname,
    /// CA validity could not be checked against trusted time.
    UntrustedTime,
}

/// Digest a leaf SubjectPublicKeyInfo for pin comparison.
pub fn spki_digest(spki_der: &[u8]) -> Hash {
    sha256(spki_der)
}

/// Decide one handshake against the enrolled origin and trust.
pub fn check(origin: &Origin, trust: &Trust, seen: &Handshake<'_>) -> Result<(), Refusal> {
    decide(
        origin,
        trust,
        seen,
        cfg!(feature = "reviewed-ca-date-exception"),
    )
}

fn decide(
    origin: &Origin,
    trust: &Trust,
    seen: &Handshake<'_>,
    date_exception: bool,
) -> Result<(), Refusal> {
    if seen.origin.as_bytes() != origin.as_str().as_bytes() {
        return Err(Refusal::Origin);
    }
    match trust {
        Trust::Pin(pin) => {
            if !bool::from(pin.ct_eq(&seen.leaf_spki)) {
                return Err(Refusal::Pin);
            }
        }
        Trust::Ca => {
            if !seen.chain {
                return Err(Refusal::Ca);
            }
            if !seen.hostname {
                return Err(Refusal::Hostname);
            }
            if seen.dates != Dates::Trusted && !date_exception {
                return Err(Refusal::UntrustedTime);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORIGIN: &str = "https://hub.example.com:8443";

    fn origin() -> Origin {
        let secrets = super::super::credentials::DeviceSecrets {
            signing: Default::default(),
            service: Default::default(),
            wrap: Default::default(),
        };
        let at = crate::roster::Checkpoint {
            collection: [1; 32],
            head: [2; 32],
            version: 0,
            epoch: 0,
        };
        super::super::credentials::DeviceCredentials::new(
            ORIGIN,
            Trust::Ca,
            [3; 16],
            [4; 16],
            secrets,
            at,
        )
        .unwrap()
        .origin
    }

    fn good(dates: Dates) -> Handshake<'static> {
        Handshake {
            origin: ORIGIN,
            chain: true,
            hostname: true,
            dates,
            leaf_spki: [7; 32],
        }
    }

    #[test]
    fn a_pin_accepts_only_the_pinned_leaf_at_the_enrolled_origin() {
        let pin = Trust::Pin([7; 32]);
        // A pin needs no chain, hostname or dates.
        let seen = Handshake {
            chain: false,
            hostname: false,
            ..good(Dates::Unchecked)
        };
        assert_eq!(decide(&origin(), &pin, &seen, false), Ok(()));
        let wrong = Handshake {
            leaf_spki: [8; 32],
            ..good(Dates::Trusted)
        };
        assert_eq!(decide(&origin(), &pin, &wrong, true), Err(Refusal::Pin));
        let elsewhere = Handshake {
            origin: "https://hub.example.com",
            ..good(Dates::Trusted)
        };
        assert_eq!(
            decide(&origin(), &pin, &elsewhere, true),
            Err(Refusal::Origin)
        );
    }

    #[test]
    fn ca_mode_needs_chain_hostname_and_trusted_dates() {
        let ca = Trust::Ca;
        assert_eq!(decide(&origin(), &ca, &good(Dates::Trusted), false), Ok(()));
        let unchained = Handshake {
            chain: false,
            ..good(Dates::Trusted)
        };
        assert_eq!(decide(&origin(), &ca, &unchained, true), Err(Refusal::Ca));
        let misnamed = Handshake {
            hostname: false,
            ..good(Dates::Trusted)
        };
        assert_eq!(
            decide(&origin(), &ca, &misnamed, true),
            Err(Refusal::Hostname)
        );
        let elsewhere = Handshake {
            origin: "https://other.example.com:8443",
            ..good(Dates::Trusted)
        };
        assert_eq!(
            decide(&origin(), &ca, &elsewhere, true),
            Err(Refusal::Origin)
        );
        // Untrusted time refuses unless the reviewed exception is built in.
        assert_eq!(
            decide(&origin(), &ca, &good(Dates::Unchecked), false),
            Err(Refusal::UntrustedTime)
        );
        assert_eq!(
            decide(&origin(), &ca, &good(Dates::Unchecked), true),
            Ok(())
        );
        let shipped = check(&origin(), &ca, &good(Dates::Unchecked));
        assert_eq!(
            shipped.is_ok(),
            cfg!(feature = "reviewed-ca-date-exception")
        );
    }
}

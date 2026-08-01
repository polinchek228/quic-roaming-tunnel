use std::hash::{Hash, Hasher};
use std::time::Duration;

use quinn_proto::{ConnectionId, ConnectionIdGenerator, InvalidCid};
use rustls::crypto::SecureRandom;

pub const TAG_LEN: usize = 4;
pub const NONCE_LEN: usize = 12;
pub const CID_LEN: usize = TAG_LEN + NONCE_LEN;

#[derive(Clone, Copy)]
pub struct RoutableCidGenerator {
    tag: [u8; TAG_LEN],
    lifetime: Option<Duration>,
    rng: &'static dyn SecureRandom,
}

impl RoutableCidGenerator {
    pub fn new(tag: [u8; TAG_LEN]) -> Self {
        Self {
            tag,
            lifetime: None,
            rng: rustls::crypto::ring::default_provider().secure_random,
        }
    }

    pub fn with_lifetime(mut self, d: Duration) -> Self {
        self.lifetime = Some(d);
        self
    }

    pub fn tag(&self) -> [u8; TAG_LEN] {
        self.tag
    }
}

impl ConnectionIdGenerator for RoutableCidGenerator {
    fn generate_cid(&mut self) -> ConnectionId {
        let mut buf = [0u8; CID_LEN];
        buf[..TAG_LEN].copy_from_slice(&self.tag);
        self.rng
            .fill(&mut buf[TAG_LEN..])
            .expect("system CSPRNG unavailable");
        ConnectionId::new(&buf)
    }

    fn validate(&self, cid: &ConnectionId) -> Result<(), InvalidCid> {
        if cid.len() == CID_LEN && cid[..TAG_LEN] == self.tag {
            Ok(())
        } else {
            Err(InvalidCid)
        }
    }

    fn cid_len(&self) -> usize {
        CID_LEN
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        self.lifetime
    }
}

pub fn tag_from_name(name: &str) -> [u8; TAG_LEN] {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    name.hash(&mut hasher);
    let h = hasher.finish().to_be_bytes();
    [h[0], h[1], h[2], h[3]]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tag_survives_generation_and_validates() {
        crate::install_crypto_provider();
        let tag = tag_from_name("edge-1");
        let mut gen = RoutableCidGenerator::new(tag);
        let a = gen.generate_cid();
        let b = gen.generate_cid();

        assert_eq!(a.len(), CID_LEN);
        assert_eq!(&a[..TAG_LEN], &tag);
        assert_ne!(a, b, "nonce must differ between sessions");
        gen.validate(&a).unwrap();

        let other = RoutableCidGenerator::new(tag_from_name("edge-2"));
        assert!(other.validate(&a).is_err());
    }
}

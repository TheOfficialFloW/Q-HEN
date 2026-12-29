//! Deterministic test-only AVB RSA signing key fixture (public exponent 65537).

use std::convert::Infallible;
use std::sync::OnceLock;

use qhen_avb::{AvbSigningKey, sha256_mem};
use rsa::PrivateKey;
use rsa::rand_core::{TryCryptoRng, TryRng};

const RNG_DOMAIN: &[u8] = b"qhen-testutil-avb-rsa2048:";

/// Deterministic SHA-256 counter-mode stream used solely to synthesize reproducible test-only
/// RSA keys.
struct DeterministicTestRng {
    counter: u64,
    block: [u8; 32],
    offset: usize,
}

impl DeterministicTestRng {
    fn new() -> Self {
        Self {
            counter: 0,
            block: [0_u8; 32],
            offset: 32,
        }
    }

    fn refill(&mut self) {
        let mut input = [0_u8; RNG_DOMAIN.len() + 8];
        input[..RNG_DOMAIN.len()].copy_from_slice(RNG_DOMAIN);
        input[RNG_DOMAIN.len()..].copy_from_slice(&self.counter.to_le_bytes());
        self.counter = self.counter.wrapping_add(1);
        self.block = sha256_mem(&input);
        self.offset = 0;
    }
}

impl TryRng for DeterministicTestRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0_u8; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0_u8; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, mut dst: &mut [u8]) -> Result<(), Self::Error> {
        while !dst.is_empty() {
            if self.offset == self.block.len() {
                self.refill();
            }
            let take = dst.len().min(self.block.len() - self.offset);
            dst[..take].copy_from_slice(&self.block[self.offset..self.offset + take]);
            self.offset += take;
            dst = &mut dst[take..];
        }
        Ok(())
    }
}

impl TryCryptoRng for DeterministicTestRng {}

/// Returns a deterministic RSA-2048 AVB signing key (public exponent 65537) distinct from
/// testkey_rsa4096, used to simulate stock or untrusted AVB keys in tests.
///
/// The embedded AOSP OTA testkey cannot be used here because it has public exponent 3, whereas
/// AvbRSAPublicKeyHeader omits the exponent and AVB requires 65537.
pub fn mock_avb_rsa2048_key() -> &'static AvbSigningKey {
    static KEY: OnceLock<AvbSigningKey> = OnceLock::new();
    KEY.get_or_init(|| {
        let mut rng = DeterministicTestRng::new();
        let priv_key = PrivateKey::new(&mut rng, 2048).expect("generate mock RSA-2048 key");
        AvbSigningKey::from_private_key(priv_key).expect("encode mock RSA-2048 AVB key")
    })
}

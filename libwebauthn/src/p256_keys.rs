//! P-256 key generation from a `rand` 0.8 RNG.
//!
//! `p256` 0.14 takes its RNG through `rand_core` 0.10, while libwebauthn's RNGs
//! (`OsRng`, `thread_rng`, the seeded test RNG) are `rand` 0.8 ones. These
//! helpers draw the key with the procedure `p256` 0.13's `NonZeroScalar::random`
//! used: fill a 32-byte big-endian candidate, and draw again while it is zero
//! or not below the group order. The same RNG output therefore gives the same
//! key as before, which keeps the seeded test vectors byte-identical.

use p256::{FieldBytes, NonZeroScalar, SecretKey};
use rand::{CryptoRng, RngCore};
use zeroize::Zeroize;

/// A uniformly random P-256 secret key.
pub(crate) fn random_secret_key<R: RngCore + CryptoRng + ?Sized>(rng: &mut R) -> SecretKey {
    let mut bytes = FieldBytes::default();
    loop {
        rng.fill_bytes(&mut bytes);
        if let Ok(key) = SecretKey::from_bytes(&bytes) {
            bytes.zeroize();
            return key;
        }
    }
}

/// A uniformly random non-zero P-256 scalar.
pub(crate) fn random_nonzero_scalar<R: RngCore + CryptoRng + ?Sized>(rng: &mut R) -> NonZeroScalar {
    random_secret_key(rng).to_nonzero_scalar()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;

    /// An RNG whose first outputs are the group order n (rejected), zero
    /// (rejected), then one: the draw must skip both rejected candidates.
    struct Scripted(Vec<[u8; 32]>);

    impl RngCore for Scripted {
        fn next_u32(&mut self) -> u32 {
            unimplemented!()
        }
        fn next_u64(&mut self) -> u64 {
            unimplemented!()
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            dest.copy_from_slice(&self.0.remove(0));
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }
    impl CryptoRng for Scripted {}

    #[test]
    fn rejects_zero_and_out_of_range_candidates() {
        let order: [u8; 32] =
            hex::decode("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551")
                .unwrap()
                .try_into()
                .unwrap();
        let mut one = [0u8; 32];
        one[31] = 1;
        let mut rng = Scripted(vec![order, [0u8; 32], one]);
        let key = random_secret_key(&mut rng);
        assert_eq!(key.to_bytes().as_slice(), &one);
        assert!(rng.0.is_empty());
    }

    #[test]
    fn same_seed_gives_same_key() {
        let a = random_secret_key(&mut rand::rngs::StdRng::seed_from_u64(42));
        let b = random_secret_key(&mut rand::rngs::StdRng::seed_from_u64(42));
        assert_eq!(a.to_bytes(), b.to_bytes());
    }
}

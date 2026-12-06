use std::convert::Infallible;

use num_bigint::BigUint;
use p3_field::PrimeCharacteristicRing;
use p3_field::PrimeField;
use p3_field::PrimeField64;
use serde::{Serialize, de::DeserializeOwned};

use super::MessageHash;
use crate::F;
use crate::MESSAGE_LENGTH;
use crate::TWEAK_SEPARATOR_FOR_MESSAGE_HASH;
use crate::array::FieldArray;
use crate::poseidon1_24;
use crate::symmetric::tweak_hash::poseidon::poseidon_compress;

/// Function to encode a message as an array of field elements
pub fn encode_message<const MSG_LEN_FE: usize>(message: &[u8; MESSAGE_LENGTH]) -> [F; MSG_LEN_FE] {
    // Interpret message as a little-endian integer
    let mut acc = BigUint::from_bytes_le(message);

    // Perform base-p decomposition
    std::array::from_fn(|_| {
        let digit = &acc % F::ORDER_U64;
        acc /= F::ORDER_U64;
        F::from_u64(digit.try_into().unwrap())
    })
}

/// Encodes an epoch and a domain separator into an array of field elements.
///
/// This function combines the `u32` epoch and a constant 8-bit separator into a single
/// `u64` value. It then decomposes this value into its base-`p` representation,
/// where `p` is the field's order, to produce the output array.
///
/// ### Warning: Implementation Assumptions
///
/// This implementation is highly optimized and relies on two key assumptions about the field `F`:
///
/// 1.  **`u64`-Based Modulus:** It assumes the field's modulus fits within a `u64`. It is **not**
///     suitable for fields with larger moduli that require `BigUint` arithmetic.
///
/// 2.  **Sufficient Bit-Size:** The fast, two-step decomposition assumes the field is large
///     enough to hold a 40-bit value in at most two "digits". This requires the field's
///     prime to be **at least 20 bits wide**.
pub fn encode_epoch<const TWEAK_LEN_FE: usize>(epoch: u32) -> [F; TWEAK_LEN_FE] {
    // Combine epoch and domain separator into a single u64.
    let acc = ((epoch as u64) << 8) | (TWEAK_SEPARATOR_FOR_MESSAGE_HASH as u64);

    // Decompose the combined u64 value into field elements using base-p representation.
    //
    // This direct, two-step decomposition is an optimization that is only valid if
    // the field is large enough to represent a 40-bit number in at most two "digits".
    //
    // The condition is: ceil(40 / log2(p)) <= 2, which implies log2(p) >= 20.
    // This holds for 31 bit fields, but would fail for very small fields.
    //
    // We assume this function is only used with fields that satisfy this constraint.
    let mut result = [F::ZERO; TWEAK_LEN_FE];

    // The first "digit" of the base conversion.
    if TWEAK_LEN_FE > 0 {
        result[0] = F::from_u64(acc % F::ORDER_U64);
    }
    // The second "digit" of the base conversion.
    if TWEAK_LEN_FE > 1 {
        result[1] = F::from_u64(acc / F::ORDER_U64);
    }

    // Any subsequent elements (if TWEAK_LEN_FE > 2) remain zero.
    result
}

/// Function to decode a vector of field elements into
/// a vector of DIMENSION many chunks. One chunk is
/// between 0 and BASE - 1 (inclusive).
/// BASE and DIMENSION up to 2^8 (inclusive) are supported.
/// Injective iff `F::ORDER_U64^HASH_LEN_FE <= BASE^DIMENSION`;
/// callers must enforce this (see `decode_is_injective`).
fn decode_to_chunks<const DIMENSION: usize, const BASE: usize, const HASH_LEN_FE: usize>(
    field_elements: &[F; HASH_LEN_FE],
) -> [u8; DIMENSION] {
    // Combine field elements into one big integer
    let mut acc = BigUint::ZERO;
    for fe in field_elements {
        acc = &acc * F::ORDER_U64 + fe.as_canonical_biguint();
    }

    // Convert to base-BASE
    std::array::from_fn(|_| {
        let chunk = (&acc % BASE).try_into().unwrap();
        acc /= BASE;
        chunk
    })
}

/// Limb capacity for `decode_is_injective`: matches `HASH_LEN_FE <= 24`,
/// so `p^hash_len_fe < (2^64)^24 = 2^(64 * MAX_LIMBS)` for any `p: u64`.
const MAX_LIMBS: usize = 24;

/// Multiplies a little-endian multi-limb integer in place by `factor`, returning the overflow carry.
const fn mul_limbs_u64(limbs: &mut [u64; MAX_LIMBS], factor: u64) -> u64 {
    let mut carry = 0u128;
    let mut i = 0;
    while i < MAX_LIMBS {
        let prod = (limbs[i] as u128) * (factor as u128) + carry;
        limbs[i] = prod as u64;
        carry = prod >> 64;
        i += 1;
    }
    carry as u64
}

/// Exact check of `p^hash_len_fe <= base^dimension` for `decode_to_chunks` injectivity.
///
/// Fails closed (panics / compile error in `const`) if `p^hash_len_fe` overflows
/// `MAX_LIMBS` `u64` limbs. Because `lhs < 2^(64 * MAX_LIMBS)` is established first,
/// any non-zero carry while forming `rhs = base^dimension` proves `rhs >= 2^(64 * MAX_LIMBS) > lhs`.
const fn decode_is_injective(p: u64, hash_len_fe: usize, base: u64, dimension: usize) -> bool {
    let mut lhs = [0u64; MAX_LIMBS];
    let mut rhs = [0u64; MAX_LIMBS];
    lhs[0] = 1;
    rhs[0] = 1;

    let mut i = 0;
    while i < hash_len_fe {
        let carry = mul_limbs_u64(&mut lhs, p);
        assert!(
            carry == 0,
            "decode_is_injective: p^hash_len_fe exceeds MAX_LIMBS limbs"
        );
        i += 1;
    }

    let mut i = 0;
    while i < dimension {
        if mul_limbs_u64(&mut rhs, base) != 0 {
            return true;
        }
        i += 1;
    }

    let mut i = MAX_LIMBS;
    while i > 0 {
        i -= 1;
        if lhs[i] != rhs[i] {
            return lhs[i] < rhs[i];
        }
    }
    true
}

/// Hashes the public parameter, the epoch, the randomness, and the message using Poseidon1 over
/// 24 field elements, in compression mode. (the total input length must be at most 24)
pub(crate) fn poseidon_message_hash_fe<
    const PARAMETER_LEN: usize,
    const RAND_LEN_FE: usize,
    const HASH_LEN_FE: usize,
    const TWEAK_LEN_FE: usize,
    const MSG_LEN_FE: usize,
>(
    parameter: &FieldArray<PARAMETER_LEN>,
    epoch: u32,
    randomness: &FieldArray<RAND_LEN_FE>,
    message: &[u8; MESSAGE_LENGTH],
) -> [F; HASH_LEN_FE] {
    // Get the default, pre-configured Poseidon1 instance from Plonky3.
    let perm = poseidon1_24();

    // first, encode the message and the epoch as field elements
    let message_fe = encode_message::<MSG_LEN_FE>(message);
    let epoch_fe = encode_epoch::<TWEAK_LEN_FE>(epoch);

    // now, we hash message, parameters, epoch, randomness using PoseidonCompress
    let combined_input_vec: Vec<F> = message_fe
        .iter()
        .chain(parameter.iter())
        .chain(epoch_fe.iter())
        .chain(randomness.iter())
        .copied()
        .collect();

    poseidon_compress::<F, _, 24, HASH_LEN_FE>(&perm, &combined_input_vec)
}

/// A message hash implemented using Poseidon1
///
/// Note: PARAMETER_LEN, RAND_LEN, TWEAK_LEN_FE, MSG_LEN_FE, and HASH_LEN_FE
/// must be given in the unit "number of field elements".
///
/// HASH_LEN_FE specifies how many field elements the
/// hash output needs to be before it is decoded to chunks.
///
/// BASE and DIMENSION must be at most 2^8
pub struct PoseidonMessageHash<
    const PARAMETER_LEN: usize,
    const RAND_LEN_FE: usize,
    const HASH_LEN_FE: usize,
    const DIMENSION: usize,
    const BASE: usize,
    const TWEAK_LEN_FE: usize,
    const MSG_LEN_FE: usize,
>;

impl<
    const PARAMETER_LEN: usize,
    const RAND_LEN_FE: usize,
    const HASH_LEN_FE: usize,
    const DIMENSION: usize,
    const BASE: usize,
    const TWEAK_LEN_FE: usize,
    const MSG_LEN_FE: usize,
> MessageHash
    for PoseidonMessageHash<
        PARAMETER_LEN,
        RAND_LEN_FE,
        HASH_LEN_FE,
        DIMENSION,
        BASE,
        TWEAK_LEN_FE,
        MSG_LEN_FE,
    >
where
    [F; PARAMETER_LEN]: Serialize + DeserializeOwned,
    [F; RAND_LEN_FE]: Serialize + DeserializeOwned,
{
    type Parameter = FieldArray<PARAMETER_LEN>;

    type Randomness = FieldArray<RAND_LEN_FE>;

    type Error = Infallible;

    const DIMENSION: usize = DIMENSION;

    const BASE: usize = BASE;

    fn rand<R: rand::RngExt>(rng: &mut R) -> Self::Randomness {
        FieldArray(rng.random())
    }

    fn apply(
        parameter: &Self::Parameter,
        epoch: u32,
        randomness: &Self::Randomness,
        message: &[u8; MESSAGE_LENGTH],
    ) -> Result<Vec<u8>, Infallible> {
        // Compile-time parameter validation for Poseidon Message Hash
        //
        // This hash implements Th_msg from DKKW25. It takes:
        //
        //   Th_msg(P, T, M, R) = Decode_{p,η',w}(
        //       PoseidonCompress_{p, t_msg, η'}(R || P || EncT(T) || EncM(M))
        //   )
        //
        // The output is a vector of DIMENSION chunks, each in {0, ..., BASE-1}.
        // This is used inside the incomparable encoding to map (message, seed)
        // to a hypercube vertex x ∈ Z_w^v before the target sum filter.
        //
        // DKKW25: https://eprint.iacr.org/2025/055
        const {
            // Poseidon capacity constraints
            //
            // We use Poseidon in compression mode with a width-24 permutation.
            // The entire input (R || P || T || M) must fit in one call, and
            // the output η' field elements are extracted from the same state.
            assert!(
                PARAMETER_LEN + TWEAK_LEN_FE + RAND_LEN_FE + MSG_LEN_FE <= 24,
                "Poseidon of width 24 is not enough for the input"
            );
            assert!(
                HASH_LEN_FE <= 24,
                "Poseidon of width 24 is not enough for the output"
            );

            // Non-trivial output
            //
            // The hash must produce at least one field element to be useful.
            assert!(
                HASH_LEN_FE >= 1,
                "Poseidon Message Hash: HASH_LEN_FE must be at least 1"
            );

            // Representation constraints
            //
            // The Generalized XMSS construction (DKKW25) stores chunk values
            // and chain indices as u8 in the signature and tweak encodings.
            // BASE (= w) and DIMENSION (= v) must each fit in one byte.
            assert!(
                BASE <= 1 << 8,
                "Poseidon Message Hash: Base must be at most 2^8"
            );
            assert!(
                DIMENSION <= 1 << 8,
                "Poseidon Message Hash: Dimension must be at most 2^8"
            );

            // Encoding well-formedness
            //
            // Definition 13 (DKKW25): the incomparable encoding maps into
            // {0, ..., w-1}^v with w ≥ 2. A single-element alphabet makes
            // the code trivial and incomparability vacuous.
            assert!(BASE >= 2, "Poseidon Message Hash: BASE must be at least 2");

            // Injective encoding of inputs
            //
            // The message (32 bytes = 256 bits) is encoded into MSG_LEN_FE
            // field elements via base-p decomposition. For this to be
            // injective, the output space must be at least as large:
            //
            //   p^MSG_LEN_FE  ≥  2^(8 * MESSAGE_LENGTH)
            //   ⟹  ⌊log2(p)⌋ * MSG_LEN_FE  ≥  8 * MESSAGE_LENGTH
            let bits_per_fe = F::ORDER_U64.ilog2() as usize;
            assert!(
                bits_per_fe * MSG_LEN_FE >= 8 * MESSAGE_LENGTH,
                "Poseidon Message Hash: not enough field elements to encode the message"
            );

            // The epoch tweak (DKKW25) packs a u32 epoch and an
            // 8-bit domain separator into one value, requiring 40 bits total:
            //
            //   tweakm(ep) = (0x02 || ep)     ← 8 + 32 = 40 bits
            //                 sep    epoch
            //
            // The field element representation needs enough capacity:
            //   ⌊log2(p)⌋ * TWEAK_LEN_FE  ≥  40
            assert!(
                bits_per_fe * TWEAK_LEN_FE >= 40,
                "Poseidon Message Hash: not enough field elements to encode the epoch tweak"
            );

            // Injective decoding to chunks
            //
            // The hash output (η' field elements) is decoded via Decode_{p,η',w}
            // (DKKW25): interpret the η' elements as one integer in [0, p^η' - 1]
            // and express it in base w with DIMENSION digits.
            //
            // Decoding is injective iff every hash output fits in DIMENSION base-w digits:
            //   p^HASH_LEN_FE ≤ BASE^DIMENSION
            // We check this inequality exactly so non-injective parameter sets cannot pass
            // via permissive bit-length rounding and valid non-power-of-two bases are accepted.
            assert!(
                decode_is_injective(F::ORDER_U64, HASH_LEN_FE, BASE as u64, DIMENSION),
                "Poseidon Message Hash: not enough chunks to decode the hash output"
            );
        }

        let hash_fe = poseidon_message_hash_fe::<
            PARAMETER_LEN,
            RAND_LEN_FE,
            HASH_LEN_FE,
            TWEAK_LEN_FE,
            MSG_LEN_FE,
        >(parameter, epoch, randomness, message);

        Ok(decode_to_chunks::<DIMENSION, BASE, HASH_LEN_FE>(&hash_fe).to_vec())
    }
}

#[cfg(doctest)]
/// Rejects issue #57 counterexample (`p^8 > 2^240`, where distinct inputs
/// `x = 0` and `y = 2^240 < p^8` collide under `decode_to_chunks::<240, 2, 8>`):
/// ```compile_fail,E0080
/// use leansig::symmetric::message_hash::{MessageHash, poseidon::PoseidonMessageHash};
/// let _ = PoseidonMessageHash::<4, 8, 8, 240, 2, 2, 9>::apply as fn(_, _, _, _) -> _;
/// ```
/// Rejects tight KoalaBear boundary (`p^8 > 2^247`):
/// ```compile_fail,E0080
/// use leansig::symmetric::message_hash::{MessageHash, poseidon::PoseidonMessageHash};
/// let _ = PoseidonMessageHash::<4, 8, 8, 247, 2, 2, 9>::apply as fn(_, _, _, _) -> _;
/// ```
/// Accepts tight valid KoalaBear boundary (`p^8 <= 2^248`):
/// ```
/// use leansig::symmetric::message_hash::{MessageHash, poseidon::PoseidonMessageHash};
/// let _ = PoseidonMessageHash::<4, 8, 8, 248, 2, 2, 9>::apply as fn(_, _, _, _) -> _;
/// ```
/// Rejects non-power-of-two `BASE = 3` below threshold (`p^1 > 3^19`):
/// ```compile_fail,E0080
/// use leansig::symmetric::message_hash::{MessageHash, poseidon::PoseidonMessageHash};
/// let _ = PoseidonMessageHash::<4, 4, 1, 19, 3, 2, 9>::apply as fn(_, _, _, _) -> _;
/// ```
/// Accepts non-power-of-two `BASE = 3` at threshold (`p^1 <= 3^20`):
/// ```
/// use leansig::symmetric::message_hash::{MessageHash, poseidon::PoseidonMessageHash};
/// let _ = PoseidonMessageHash::<4, 4, 1, 20, 3, 2, 9>::apply as fn(_, _, _, _) -> _;
/// ```
mod decode_injectivity_doctests {}

// Example instantiations
#[cfg(test)]
pub type PoseidonMessageHash445 = PoseidonMessageHash<4, 4, 5, 128, 4, 2, 9>;
#[cfg(test)]
pub type PoseidonMessageHashW1 = PoseidonMessageHash<5, 5, 5, 163, 2, 2, 9>;

#[cfg(test)]
mod tests {
    use super::*;
    use num_traits::Zero;
    use p3_field::PrimeField32;
    use proptest::prelude::*;
    use rand::RngExt;
    use std::collections::HashMap;

    #[test]
    fn test_apply() {
        let mut rng = rand::rng();

        let parameter = FieldArray(rng.random());

        let message = rng.random();

        let epoch = 13;
        let randomness = PoseidonMessageHash445::rand(&mut rng);

        PoseidonMessageHash445::apply(&parameter, epoch, &randomness, &message).unwrap();
    }

    #[test]
    fn test_apply_w1() {
        let mut rng = rand::rng();

        let parameter = FieldArray(rng.random());

        let message = rng.random();

        let epoch = 13;
        let randomness = PoseidonMessageHashW1::rand(&mut rng);

        PoseidonMessageHashW1::apply(&parameter, epoch, &randomness, &message).unwrap();
    }

    #[test]
    fn test_rand_not_all_same() {
        // Setup a number of trials
        const K: usize = 10;
        let mut rng = rand::rng();
        let mut all_same_count = 0;

        for _ in 0..K {
            let randomness = PoseidonMessageHash445::rand(&mut rng);

            // Check if all elements in `randomness` are identical
            let first = randomness[0];
            if randomness.iter().all(|&x| x == first) {
                all_same_count += 1;
            }
        }

        // If all K trials resulted in identical values, fail the test
        assert!(
            all_same_count < K,
            "rand generated identical elements in all {} trials",
            K
        );
    }

    #[test]
    fn test_encode_epoch_small_value() {
        let epoch = 42u32;
        let sep = TWEAK_SEPARATOR_FOR_MESSAGE_HASH;

        // Compute: (epoch << 8) + sep
        let epoch_bigint: BigUint = (BigUint::from(epoch) << 8) + sep;

        // Use the field modulus
        let p = BigUint::from(F::ORDER_U64);

        // Compute field elements in base-p
        let expected = [
            F::from_u128((&epoch_bigint % &p).try_into().unwrap()),
            F::from_u128(((&epoch_bigint / &p) % &p).try_into().unwrap()),
            F::from_u128(((&epoch_bigint / (&p * &p)) % &p).try_into().unwrap()),
            F::from_u128(((&epoch_bigint / (&p * &p * &p)) % &p).try_into().unwrap()),
        ];

        let result = encode_epoch::<4>(epoch);
        assert_eq!(result, expected);
    }

    #[test]
    fn test_encode_epoch_zero() {
        let epoch = 0u32;
        let sep = TWEAK_SEPARATOR_FOR_MESSAGE_HASH;

        let epoch_bigint = BigUint::from(sep);
        let p = BigUint::from(F::ORDER_U64);

        let expected = [
            F::from_u64((&epoch_bigint % &p).try_into().unwrap()),
            F::from_u64(((&epoch_bigint / &p) % &p).try_into().unwrap()),
            F::from_u64(((&epoch_bigint / (&p * &p)) % &p).try_into().unwrap()),
            F::from_u64(((&epoch_bigint / (&p * &p * &p)) % &p).try_into().unwrap()),
        ];

        let result = encode_epoch::<4>(epoch);
        assert_eq!(result, expected);
    }

    #[test]
    fn test_encode_epoch_max_value() {
        let epoch = u32::MAX;
        let sep = TWEAK_SEPARATOR_FOR_MESSAGE_HASH;

        let epoch_bigint: BigUint = (BigUint::from(epoch) << 8) + sep;
        let p = BigUint::from(F::ORDER_U64);

        let expected = [
            F::from_u128((&epoch_bigint % &p).try_into().unwrap()),
            F::from_u128(((&epoch_bigint / &p) % &p).try_into().unwrap()),
            F::from_u128(((&epoch_bigint / (&p * &p)) % &p).try_into().unwrap()),
            F::from_u128(((&epoch_bigint / (&p * &p * &p)) % &p).try_into().unwrap()),
        ];

        let result = encode_epoch::<4>(epoch);
        assert_eq!(result, expected);
    }

    #[test]
    fn test_encode_epoch_injective() {
        // encoding an epoch must be injective
        // we test that by sampling random epochs and checking that they
        // do not produce the same encoding, unless they are the same

        let mut map = HashMap::new();
        let mut rng = rand::rng();

        for _ in 0..10_000 {
            let epoch: u32 = rng.random();
            let encoding = encode_epoch::<4>(epoch);
            if let Some(prev_epoch) = map.insert(encoding, epoch) {
                assert_eq!(
                    prev_epoch, epoch,
                    "Collision detected for epochs {} and {} with output {:?}",
                    prev_epoch, epoch, encoding
                );
            }
        }
    }

    #[test]
    fn test_encode_message_all_zeros() {
        // Message
        let message = [0u8; 32];

        // Expected = 9 zeros, as 9 * 31 >= 8 * 32
        let expected = [F::ZERO; 9];

        let computed = super::encode_message::<9>(&message);
        assert_eq!(computed, expected);
    }

    #[test]
    fn test_encode_message_all_max() {
        // Message
        let message = [u8::MAX; 32];

        // Convert to bigint
        let message_bigint = BigUint::from_bytes_le(&message);

        // Field modulus
        let p = BigUint::from(F::ORDER_U64);

        // Compute expected: base-p decomposition
        //
        // We compute this by hand to ensure that the test is correct.
        let expected = [
            F::from_u128((&message_bigint % &p).try_into().unwrap()),
            F::from_u128(((&message_bigint / &p) % &p).try_into().unwrap()),
            F::from_u128(((&message_bigint / (&p * &p)) % &p).try_into().unwrap()),
            F::from_u128(
                ((&message_bigint / (&p * &p * &p)) % &p)
                    .try_into()
                    .unwrap(),
            ),
            F::from_u128(
                ((&message_bigint / (&p * &p * &p * &p)) % &p)
                    .try_into()
                    .unwrap(),
            ),
            F::from_u128(
                ((&message_bigint / (&p * &p * &p * &p * &p)) % &p)
                    .try_into()
                    .unwrap(),
            ),
            F::from_u128(
                ((&message_bigint / (&p * &p * &p * &p * &p * &p)) % &p)
                    .try_into()
                    .unwrap(),
            ),
            F::from_u128(
                ((&message_bigint / (&p * &p * &p * &p * &p * &p * &p)) % &p)
                    .try_into()
                    .unwrap(),
            ),
            F::from_u128(
                ((&message_bigint / (&p * &p * &p * &p * &p * &p * &p * &p)) % &p)
                    .try_into()
                    .unwrap(),
            ),
        ];

        let computed = super::encode_message::<9>(&message);
        assert_eq!(computed, expected);
    }

    #[test]
    fn test_encode_message_mixed_bytes() {
        // Alternating 0x00 and 0xFF
        let mut message = [0u8; 32];
        for (i, byte) in message.iter_mut().enumerate() {
            *byte = if i % 2 == 0 { 0x00 } else { 0xFF };
        }

        // Convert to bigint
        let message_bigint = BigUint::from_bytes_le(&message);

        // Field modulus
        let p = BigUint::from(F::ORDER_U64);

        // Compute expected: base-p decomposition
        //
        // We compute this by hand to ensure that the test is correct.
        let expected = [
            F::from_u128((&message_bigint % &p).try_into().unwrap()),
            F::from_u128(((&message_bigint / &p) % &p).try_into().unwrap()),
            F::from_u128(((&message_bigint / (&p * &p)) % &p).try_into().unwrap()),
            F::from_u128(
                ((&message_bigint / (&p * &p * &p)) % &p)
                    .try_into()
                    .unwrap(),
            ),
            F::from_u128(
                ((&message_bigint / (&p * &p * &p * &p)) % &p)
                    .try_into()
                    .unwrap(),
            ),
            F::from_u128(
                ((&message_bigint / (&p * &p * &p * &p * &p)) % &p)
                    .try_into()
                    .unwrap(),
            ),
            F::from_u128(
                ((&message_bigint / (&p * &p * &p * &p * &p * &p)) % &p)
                    .try_into()
                    .unwrap(),
            ),
            F::from_u128(
                ((&message_bigint / (&p * &p * &p * &p * &p * &p * &p)) % &p)
                    .try_into()
                    .unwrap(),
            ),
            F::from_u128(
                ((&message_bigint / (&p * &p * &p * &p * &p * &p * &p * &p)) % &p)
                    .try_into()
                    .unwrap(),
            ),
        ];

        let computed = super::encode_message::<9>(&message);
        assert_eq!(computed, expected);
    }

    #[test]
    fn test_decode_to_chunks_all_zeros() {
        // All field elements are zero
        let field_elements = [F::ZERO; 5];

        // Should decode to all zero chunks
        let expected = [0u8; 8];
        let result = decode_to_chunks::<8, 16, 5>(&field_elements);
        assert_eq!(result, expected);
    }

    #[test]
    fn test_decode_to_chunks_simple_value() {
        // Field modulus
        let p = BigUint::from(F::ORDER_U64);

        // Create field elements
        let input = [F::from_u64(1u64), F::from_u64(2u64)];
        let input_uint = BigUint::from(2u64) * &p + BigUint::from(1u64);

        // CHUNK_SIZE = 4 => max value = 2^4 = 16
        // Split input_uint = 2p + 1 into base-16 digits (little endian)
        //
        // Example:
        //   input_uint = D_0 + 16*D_1 + 16^2*D_2 + ...
        //   We compute D_i = input_uint % 16, then divide by 16

        let mut acc = input_uint;
        let mut expected = [0; 4];
        for e in &mut expected {
            *e = (&acc % 16u8).try_into().unwrap();
            acc /= 16u8;
        }

        let result = decode_to_chunks::<4, 16, 2>(&input);
        assert_eq!(result, expected);
    }

    #[test]
    fn test_decode_to_chunks_max_value() {
        // Field modulus
        let p = BigUint::from(F::ORDER_U64);

        // Use all field elements set to p - 1
        let input = [F::from_u128((p.clone() - 1u32).try_into().unwrap()); 3];

        // Compute combined input_uint:
        //
        // input_uint = (p - 1) + (p - 1) * p + (p - 1) * p^2
        //           = (p^2 + p + 1) * (p - 1)
        //
        // We'll expand it:
        // = (p - 1) * (p^2 + p + 1)
        // = p^3 - 1

        let p2 = &p * &p;
        let p3 = &p * &p2;
        let input_uint = &p3 - 1u32;

        // CHUNK_SIZE = 8 / BASE = 256
        let mut acc = input_uint;
        let mut expected = [0u8; 8];
        for e in &mut expected {
            *e = (&acc % 256u32).try_into().unwrap();
            acc /= 256u32;
        }

        let result = decode_to_chunks::<8, 256, 3>(&input);
        assert_eq!(result, expected);
    }

    #[test]
    fn test_decode_to_chunks_roundtrip_consistency() {
        const HASH_LEN_FE: usize = 4;
        const CHUNK_SIZE: usize = 4;
        const BASE: usize = 1 << CHUNK_SIZE; // 16
        const DIMENSION: usize = 32;

        let mut rng = rand::rng();
        let modulus = BigUint::from(F::ORDER_U64);

        // Generate random field elements
        let input_field_elements: [F; HASH_LEN_FE] = rng.random();

        // Reconstruct bigint from field elements using base-p
        let mut expected_bigint = BigUint::zero();
        for fe in &input_field_elements {
            expected_bigint = &expected_bigint * &modulus + fe.as_canonical_biguint();
        }

        // Decode to chunks
        let chunks = decode_to_chunks::<DIMENSION, BASE, HASH_LEN_FE>(&input_field_elements);

        // Assert that each chunk is between 0 and BASE - 1
        let base = BigUint::from(BASE);
        for &chunk in &chunks {
            assert!(
                BigUint::from(chunk) < base,
                "One of the chunks was too large."
            );
        }

        // Reconstruct bigint from chunks using little-endian base-(BASE)
        let mut reconstructed_bigint = BigUint::zero();
        for (i, &chunk) in chunks.iter().enumerate() {
            reconstructed_bigint += BigUint::from(chunk) * base.pow(i as u32);
        }

        // Assert equality
        assert_eq!(
            expected_bigint, reconstructed_bigint,
            "Reconstructed bigint from chunks does not match bigint from field elements"
        );
    }

    #[test]
    fn test_decode_is_injective_boundaries() {
        let p = F::ORDER_U64;

        // Issue #57 counterexample and tight KoalaBear boundary for HASH_LEN_FE = 8, BASE = 2
        assert!(!decode_is_injective(p, 8, 2, 240));
        assert!(!decode_is_injective(p, 8, 2, 247));
        assert!(decode_is_injective(p, 8, 2, 248));

        // All four shipped KoalaBear HASH_LEN_FE = 5 parameter boundaries
        for (base, dim) in [(2, 155), (4, 78), (16, 39), (256, 20)] {
            assert!(decode_is_injective(p, 5, base, dim));
            assert!(!decode_is_injective(p, 5, base, dim - 1));
        }

        // Non-power-of-two bases (BASE = 3 and BASE = 255)
        assert!(!decode_is_injective(p, 1, 3, 19));
        assert!(decode_is_injective(p, 1, 3, 20));
        assert!(!decode_is_injective(p, 5, 3, 97));
        assert!(decode_is_injective(p, 5, 3, 98));
        assert!(!decode_is_injective(p, 5, 255, 19));
        assert!(decode_is_injective(p, 5, 255, 20));

        // Exact equality (p^hash_len_fe == base^dimension) is injective
        assert!(decode_is_injective(4, 3, 2, 6));
        assert!(!decode_is_injective(4, 3, 2, 5));
        assert!(decode_is_injective(1u64 << 32, 4, 256, 16));
        assert!(!decode_is_injective(1u64 << 32, 4, 256, 15));

        // Multi-limb lower-limb tie-breaking where top non-zero limb (limb[1] = 1) is equal:
        // ((1 << 32) + 1)^2 = [2^33 + 1, 1], 2^64 = [0, 1], 3^41 = [18026252303461234787, 1]
        assert!(!decode_is_injective((1u64 << 32) + 1, 2, 2, 64));
        assert!(decode_is_injective((1u64 << 32) + 1, 2, 3, 41));

        // DIMENSION = 0 edge cases
        assert!(decode_is_injective(p, 0, 2, 0));
        assert!(!decode_is_injective(p, 1, 2, 0));

        // Maximum u64 modulus (u64::MAX) at MAX_LIMBS capacity and rhs-carry early exit
        // (256^192 = 2^1536 > (2^64 - 1)^24)
        assert!(!decode_is_injective(u64::MAX, MAX_LIMBS, 256, 191));
        assert!(decode_is_injective(u64::MAX, MAX_LIMBS, 256, 192));
    }

    #[test]
    fn test_decode_is_injective_matches_biguint_exhaustively() {
        let p = F::ORDER_U64;
        let p_big = BigUint::from(p);
        for h in 1..=MAX_LIMBS {
            let lhs = p_big.pow(h as u32);
            for base in 2..=256u64 {
                let mut rhs = BigUint::from(1u8);
                let mut dim = 0usize;
                while rhs < lhs {
                    rhs *= base;
                    dim += 1;
                }
                assert!(
                    !decode_is_injective(p, h, base, dim - 1),
                    "expected false for h={h}, base={base}, dim={}",
                    dim - 1
                );
                assert!(
                    decode_is_injective(p, h, base, dim),
                    "expected true for h={h}, base={base}, dim={dim}"
                );
            }
        }
    }

    #[test]
    #[should_panic(expected = "p^hash_len_fe exceeds MAX_LIMBS limbs")]
    fn test_decode_is_injective_lhs_overflow_panics() {
        let _ = decode_is_injective(u64::MAX, MAX_LIMBS + 1, 2, 1);
    }

    proptest! {
        #[test]
        fn proptest_apply_determinism_and_output_validity(
            message in prop::array::uniform32(any::<u8>()),
            param_values in prop::collection::vec(0u32..F::ORDER_U32, 4),
            rand_values in prop::collection::vec(0u32..F::ORDER_U32, 4),
            epoch in any::<u32>()
        ) {
            // build parameter and randomness from proptest values
            let param_arr: [F; 4] = std::array::from_fn(|i| F::new(param_values[i]));
            let parameter = FieldArray(param_arr);
            let rand_arr: [F; 4] = std::array::from_fn(|i| F::new(rand_values[i]));
            let randomness = FieldArray(rand_arr);

            // call apply twice to check determinism
            let result1 = PoseidonMessageHash445::apply(&parameter, epoch, &randomness, &message).unwrap();
            let result2 = PoseidonMessageHash445::apply(&parameter, epoch, &randomness, &message).unwrap();

            // check determinism
            prop_assert_eq!(&result1, &result2);

            // check output dimension
            prop_assert_eq!(result1.len(), PoseidonMessageHash445::DIMENSION);

            // check all chunks are in valid range [0, BASE-1]
            for &chunk in &result1 {
                prop_assert!((chunk as usize) < PoseidonMessageHash445::BASE);
            }

            // check different epochs produce different results
            let other_epoch = PoseidonMessageHash445::apply(
                &parameter,
                epoch.wrapping_add(1),
                &randomness,
                &message,
            ).unwrap();
            prop_assert_ne!(&result1[..], &other_epoch[..]);
        }

        #[test]
        fn proptest_encode_epoch_properties(
            epoch1 in any::<u32>(),
            epoch2 in any::<u32>()
        ) {
            // check encoding is deterministic
            let result1 = encode_epoch::<4>(epoch1);
            let result2 = encode_epoch::<4>(epoch1);
            prop_assert_eq!(result1, result2);

            // check output has correct length
            prop_assert_eq!(result1.len(), 4);

            // check different epochs produce different encodings
            let other = encode_epoch::<4>(epoch2);
            if epoch1 == epoch2 {
                prop_assert_eq!(result1, other);
            } else {
                prop_assert_ne!(result1, other);
            }

            // check zero epoch produces encoding with separator only (first element non-zero)
            if epoch1 == 0 {
                // epoch=0 should still produce non-trivial encoding due to separator
                let has_nonzero = result1.iter().any(|&x| x != F::ZERO);
                prop_assert!(has_nonzero);
            }
        }

        #[test]
        fn proptest_encode_message_properties(
            message1 in prop::array::uniform32(any::<u8>()),
            message2 in prop::array::uniform32(any::<u8>())
        ) {
            // check encoding is deterministic
            let result1 = encode_message::<9>(&message1);
            let result2 = encode_message::<9>(&message1);
            prop_assert_eq!(result1, result2);

            // check output has correct length
            prop_assert_eq!(result1.len(), 9);

            // check different messages produce different encodings
            let other = encode_message::<9>(&message2);
            if message1 == message2 {
                prop_assert_eq!(result1, other);
            } else {
                prop_assert_ne!(result1, other);
            }

            // check zero message produces zero encoding
            let zero_msg = [0u8; 32];
            let zero_result = encode_message::<9>(&zero_msg);
            prop_assert!(zero_result.iter().all(|&x| x == F::ZERO));
        }
    }
}

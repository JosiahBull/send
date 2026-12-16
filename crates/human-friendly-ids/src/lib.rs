//! A library for generating unique, user-friendly IDs with check bits for validation.
//!
//! # Example
//!
//! ```
//! use human_friendly_ids::{UploadId, UploadIdDist};
//! use rand::{Rng, distr::Distribution};
//!
//! let mut rng = rand::rng();
//! let dist = UploadIdDist::<12>;
//! let id = dist.sample(&mut rng);
//! println!("Generated ID: {}", id);
//! ```

pub mod alphabet;
pub mod distribution;
pub mod error;
pub mod id;

// Re-export main types for convenience
pub use distribution::UploadIdDist;

pub use crate::id::UploadId;

#[cfg(test)]
mod tests {
    use std::convert::TryFrom;

    use rand::distr::Distribution;

    use super::*;

    #[test]
    fn test_decode() {
        let test_string = String::from("wcfytxww4opin4jmjjes4ccfd");
        let decoded = UploadId::try_from(test_string).expect("Failed to decode UploadId");
        assert_eq!(
            decoded.as_str(),
            "wcfytxww4opin4jmjjes4ccfd",
            "decoded value should be equal to input string"
        );
    }

    #[test]
    fn generated_upload_ids_roundtrip() {
        let mut rng = rand::rng();
        for _ in 0..32 {
            let id = UploadIdDist::<8>.sample(&mut rng);
            assert_eq!(id.as_str().len(), 8);
            let decoded = UploadId::try_from(id.to_string()).expect("generated ID should decode");
            assert_eq!(decoded, id);
        }
    }

    #[test]
    fn upload_ids_reject_invalid_characters() {
        assert_eq!(
            "abc!d".parse::<UploadId>(),
            Err(error::IdError::InvalidCharacter)
        );
    }

    #[test]
    fn upload_ids_reject_incorrect_check_bits() {
        assert_eq!(
            "abbsyhbbb4tyxnnmrtjx4crom".parse::<UploadId>(),
            Err(error::IdError::InvalidCheckBit)
        );
    }

    #[cfg(feature = "serde")]
    #[test]
    fn test_serde_roundtrip() {
        let id = UploadId::try_from("wcfytxww4opin4jmjjes4ccfd".to_string())
            .expect("Failed to decode UploadId");
        let serialized = serde_json::to_string(&id).expect("Failed to serialize UploadId");
        let deserialized: UploadId =
            serde_json::from_str(&serialized).expect("Failed to deserialize UploadId");
        assert_eq!(id, deserialized);
    }
}

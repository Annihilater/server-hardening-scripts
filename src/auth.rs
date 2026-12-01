use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::model::{AppError, MIN_ADMIN_TOKEN_LEN};

const CROCKFORD_LOWER: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

pub fn sha256_hex(input: &str) -> String {
    hex::encode(Sha256::digest(input.as_bytes()))
}

/// Compares two secrets in constant time by hashing both with SHA-256 first
/// so secret length is not leaked via timing.
pub fn constant_time_secret_eq(expected: &str, provided: &str) -> bool {
    let a = Sha256::digest(expected.as_bytes());
    let b = Sha256::digest(provided.as_bytes());
    bool::from(a.ct_eq(&b))
}

/// Verifies a `sha256_hex(secret)` stored in D1 against a plaintext query token.
pub fn constant_time_hash_matches(expected_hex_hash: &str, provided_plaintext: &str) -> bool {
    let Ok(expected_bytes) = hex::decode(expected_hex_hash) else {
        return false;
    };
    if expected_bytes.len() != 32 {
        return false;
    }
    let provided_digest = Sha256::digest(provided_plaintext.as_bytes());
    bool::from(expected_bytes.as_slice().ct_eq(provided_digest.as_slice()))
}

pub fn verify_bearer_token(
    configured_secret: Option<&str>,
    auth_header: Option<&str>,
) -> Result<(), AppError> {
    let secret = configured_secret.map(str::trim).unwrap_or("");
    if secret.len() < MIN_ADMIN_TOKEN_LEN {
        return Err(AppError::ServiceUnavailable(format!(
            "ADMIN_TOKEN is not configured or shorter than {MIN_ADMIN_TOKEN_LEN} characters"
        )));
    }
    let header = auth_header
        .ok_or_else(|| AppError::Unauthorized("missing Authorization header".to_string()))?;
    let provided = header
        .strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AppError::Unauthorized("Authorization header must use Bearer token".to_string())
        })?;
    if !constant_time_secret_eq(secret, provided) {
        return Err(AppError::Unauthorized("invalid admin token".to_string()));
    }
    Ok(())
}

pub fn random_hex(num_bytes: usize) -> Result<String, AppError> {
    let mut buf = vec![0u8; num_bytes];
    getrandom::getrandom(&mut buf)
        .map_err(|e| AppError::Internal(format!("random entropy error: {e}")))?;
    Ok(hex::encode(buf))
}

pub fn random_crockford_base32(len: usize) -> Result<String, AppError> {
    let mut buf = vec![0u8; len];
    getrandom::getrandom(&mut buf)
        .map_err(|e| AppError::Internal(format!("random entropy error: {e}")))?;
    let mut out = String::with_capacity(len);
    for b in buf {
        // 256 is an exact multiple of 32, so modulo 32 introduces zero bias.
        out.push(CROCKFORD_LOWER[(b & 0x1F) as usize] as char);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fail_closed_when_admin_token_missing_or_short() {
        assert_eq!(
            verify_bearer_token(None, Some("Bearer abc")).unwrap_err().status_code(),
            503
        );
        assert_eq!(
            verify_bearer_token(Some("too-short"), Some("Bearer too-short"))
                .unwrap_err()
                .status_code(),
            503
        );
    }

    #[test]
    fn accepts_valid_bearer_and_rejects_mismatch() {
        let secret = "bastion-super-secret-admin-token-0123456789";
        assert!(verify_bearer_token(Some(secret), Some(&format!("Bearer {secret}"))).is_ok());
        assert_eq!(
            verify_bearer_token(Some(secret), Some("Bearer wrong-token"))
                .unwrap_err()
                .status_code(),
            401
        );
    }

    #[test]
    fn verifies_hashed_access_token() {
        let token = random_crockford_base32(24).unwrap();
        let hash = sha256_hex(&token);
        assert!(constant_time_hash_matches(&hash, &token));
        assert!(!constant_time_hash_matches(&hash, "wrong"));
    }

    #[test]
    fn generates_valid_crockford_temp_slug() {
        let slug = random_crockford_base32(8).unwrap();
        assert_eq!(slug.len(), 8);
        assert!(crate::validation::validate_temp_slug(&slug).is_ok());
    }
}

//! ECIES implementation with RSA-wrapped shared secret.
//!
//! This library implements ECIES (Elliptic Curve Integrated Encryption Scheme)
//! with an additional RSA layer that wraps the shared secret.

pub use aes_gcm;
pub use hkdf;
pub use k256;
pub use rand;
pub use rsa;
pub use sha2;

use aes_gcm::{
    aead::{Aead, KeyInit, generic_array::GenericArray},
    Aes256Gcm,
};

/// 256-bit key for AES-256-GCM
pub type Key = GenericArray<u8, aes_gcm::aead::consts::U32>;
/// 96-bit nonce for AES-256-GCM
pub type Nonce = GenericArray<u8, aes_gcm::aead::consts::U12>;
use hkdf::Hkdf;
use k256::{elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint}, ProjectivePoint, Scalar, AffinePoint};
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use sha2::Sha256;

pub type F = Scalar;
pub type G = ProjectivePoint;

/// Derive a symmetric encryption key from an elliptic curve point.
///
/// Uses HKDF-SHA256 to derive a key from the x-coordinate of the point.
fn derive_key_from_point(p: &G, info: &[u8]) -> Key {
    let enc = k256::EncodedPoint::from(p.to_affine());
    let x = enc.x().unwrap();
    let hk = Hkdf::<Sha256>::new(None, x);
    let mut okm = [0u8; 32];
    hk.expand(info, &mut okm).unwrap();
    Key::from_slice(&okm).to_owned()
}

/// Encrypt data using ECIES with a given public key.
pub fn ecies_encrypt(
    public_key: &G,
    plaintext: &[u8],
    nonce: &Nonce,
    context: &[u8],
    rng: &mut (impl rand::RngCore + rand::CryptoRng),
) -> (G, Vec<u8>) {
    let r = Scalar::generate_biased(rng);
    let big_r = G::GENERATOR * r;
    let shared_secret = *public_key * r;
    let key = derive_key_from_point(&shared_secret, context);

    let cipher = Aes256Gcm::new(&key);
    let ciphertext = cipher.encrypt(nonce, plaintext).unwrap();

    (big_r, ciphertext)
}

/// Error type for RSA-wrapped ECIES operations.
#[derive(Debug)]
pub enum RsaEciesError {
    RsaEncryptError(rsa::Error),
    RsaDecryptError(rsa::Error),
    PointDecodingError,
    AesDecryptError(aes_gcm::aead::Error),
}

impl std::fmt::Display for RsaEciesError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RsaEciesError::RsaEncryptError(e) => write!(f, "RSA encryption error: {}", e),
            RsaEciesError::RsaDecryptError(e) => write!(f, "RSA decryption error: {}", e),
            RsaEciesError::PointDecodingError => write!(f, "Failed to decode EC point"),
            RsaEciesError::AesDecryptError(e) => write!(f, "AES decryption error: {}", e),
        }
    }
}

impl std::error::Error for RsaEciesError {}

/// Encrypt a shared secret (EC point) with an RSA public key.
///
/// Serializes the EC point and encrypts it using RSA-OAEP with SHA-256.
pub fn rsa_encrypt_shared_secret(
    shared_secret: &G,
    rsa_public_key: &RsaPublicKey,
    rng: &mut (impl rand::RngCore + rand::CryptoRng),
) -> Result<Vec<u8>, RsaEciesError> {
    // Serialize the EC point to compressed SEC1 format (33 bytes)
    let point_bytes = shared_secret.to_affine().to_encoded_point(true);
    let padding = Oaep::new::<Sha256>();
    rsa_public_key
        .encrypt(rng, padding, point_bytes.as_bytes())
        .map_err(RsaEciesError::RsaEncryptError)
}

/// Decrypt data using ECIES with an RSA-encrypted shared secret.
///
/// First decrypts the shared secret using the RSA private key,
/// then uses it to derive the AES key and decrypt the ciphertext.
pub fn ecies_decrypt_with_rsa(
    encrypted_shared_secret: &[u8],
    rsa_private_key: &RsaPrivateKey,
    ciphertext: &[u8],
    nonce: &Nonce,
    context: &[u8],
) -> Result<Vec<u8>, RsaEciesError> {
    // Decrypt the shared secret with RSA
    let padding = Oaep::new::<Sha256>();
    let point_bytes = rsa_private_key
        .decrypt(padding, encrypted_shared_secret)
        .map_err(RsaEciesError::RsaDecryptError)?;

    // Decode the EC point from bytes
    let encoded_point = k256::EncodedPoint::from_bytes(&point_bytes)
        .map_err(|_| RsaEciesError::PointDecodingError)?;
    let affine_point = AffinePoint::from_encoded_point(&encoded_point);
    let shared_secret: G = if affine_point.is_some().into() {
        affine_point.unwrap().into()
    } else {
        return Err(RsaEciesError::PointDecodingError);
    };

    // Continue with normal ECIES decryption
    let key = derive_key_from_point(&shared_secret, context);
    let cipher = Aes256Gcm::new(&key);
    cipher
        .decrypt(nonce, ciphertext)
        .map_err(RsaEciesError::AesDecryptError)
}

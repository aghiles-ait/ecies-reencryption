use rand::rngs::OsRng;
use ecies_reencryption::{
    k256::Scalar,
    rsa::{RsaPrivateKey, RsaPublicKey},
    ecies_encrypt, ecies_decrypt_with_rsa, rsa_encrypt_shared_secret, G, Nonce,
};

fn main() {
    // =======================================================================
    // PART 1: ECIES with RSA-wrapped shared secret
    // =======================================================================
    println!("=== ECIES with RSA-wrapped Shared Secret ===\n");

    // Generate EC key pair (for ECIES)
    let private_key = Scalar::generate_biased(&mut OsRng);
    let public_key = G::GENERATOR * private_key;

    // Generate RSA key pair (for wrapping the shared secret)
    println!("🔑 Generating RSA key pair (2048-bit)...");
    let rsa_private_key = RsaPrivateKey::new(&mut OsRng, 2048)
        .expect("Failed to generate RSA key");
    let rsa_public_key = RsaPublicKey::from(&rsa_private_key);

    let plaintext = b"Hello, ECIES with RSA-wrapped shared secret!";
    let nonce = Nonce::from_slice(b"unique_nonce"); // exactly 12 bytes
    let context = b"ECIES:rsa_wrapped";

    println!("🔒 Encrypting message with ECIES...");
    let (ephemeral_key, ciphertext) = ecies_encrypt(
        &public_key,
        plaintext,
        nonce,
        context,
        &mut OsRng,
    );

    // Compute the shared secret
    let shared_secret = ephemeral_key * private_key;

    // Encrypt the shared secret with RSA public key
    println!("🔐 Encrypting shared secret with RSA public key...");
    let encrypted_shared_secret = rsa_encrypt_shared_secret(
        &shared_secret,
        &rsa_public_key,
        &mut OsRng,
    ).expect("RSA encryption failed");

    println!("   Encrypted shared secret size: {} bytes", encrypted_shared_secret.len());

    // Decrypt using the RSA-encrypted shared secret
    // (ecies_decrypt_with_rsa will first decrypt the shared secret with RSA private key)
    println!("🔓 Decrypting with RSA-wrapped shared secret...");
    let decrypted = ecies_decrypt_with_rsa(
        &encrypted_shared_secret,
        &rsa_private_key,
        &ciphertext,
        nonce,
        context,
    ).expect("ecies_decrypt_with_rsa failed");

    assert_eq!(plaintext.as_ref(), decrypted.as_slice(), "ECIES with RSA-wrapped decryption failed!");
    println!("✅ ECIES with RSA-wrapped shared secret successful!");
    println!("📝 Decrypted message: {}", String::from_utf8_lossy(&decrypted));
    println!();
}

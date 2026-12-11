//! WireGuard (Curve25519) key pairs, base64-encoded like `wg genkey` / `wg pubkey`.

use base64::{Engine, engine::general_purpose::STANDARD};
use x25519_dalek::{PublicKey, StaticSecret};

pub struct KeyPair {
    pub private: String,
    pub public: String,
}

/// A fresh key pair. The private key is clamped as `wg genkey` does.
pub fn generate() -> anyhow::Result<KeyPair> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|err| anyhow::anyhow!("no randomness available: {err}"))?;
    bytes[0] &= 248;
    bytes[31] = (bytes[31] & 127) | 64;
    let private = STANDARD.encode(bytes);
    let public = public_key(&private)?;
    Ok(KeyPair { private, public })
}

/// The public key matching a base64 private key.
pub fn public_key(private: &str) -> anyhow::Result<String> {
    let bytes: [u8; 32] = STANDARD
        .decode(private.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| anyhow::anyhow!("invalid WireGuard private key"))?;
    let secret = StaticSecret::from(bytes);
    Ok(STANDARD.encode(PublicKey::from(&secret).as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_wireguard_tools() {
        // `echo <private> | wg pubkey`
        assert_eq!(
            public_key("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=").unwrap(),
            "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw="
        );
    }

    #[test]
    fn generated_pairs_are_consistent_and_unique() {
        let a = generate().unwrap();
        let b = generate().unwrap();
        assert_eq!(a.private.len(), 44);
        assert_eq!(public_key(&a.private).unwrap(), a.public);
        assert_ne!(a.private, b.private);
        assert_ne!(a.public, b.public);
    }

    #[test]
    fn rejects_bad_keys() {
        assert!(public_key("not base64!").is_err());
        assert!(public_key("AAAA").is_err());
    }
}

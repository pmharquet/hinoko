//! The TLS settings the hub's clients share.

use std::sync::{Arc, OnceLock};

use rustls::RootCertStore;

/// The `ring` crypto: `aws-lc-rs`, which rustls prefers, needs a C toolchain.
#[allow(deprecated)] // only its lack of post-quantum key exchange, which a status probe does not need
pub(crate) fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub(crate) fn roots() -> Arc<RootCertStore> {
    static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    ROOTS
        .get_or_init(|| {
            Arc::new(RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            })
        })
        .clone()
}

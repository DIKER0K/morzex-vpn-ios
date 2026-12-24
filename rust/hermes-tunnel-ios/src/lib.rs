pub mod ios_tun;
pub mod tunnel;

use std::sync::Once;

static RUSTLS_INIT: Once = Once::new();

/// Устанавливает криптопровайдер rustls (ring) — вызывается из ios_tun::hmt_start.
pub(crate) fn init_crypto() {
    RUSTLS_INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

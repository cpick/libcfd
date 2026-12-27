//! rustls crypto provider selection shared by the edge transports and the
//! quick tunnel API client.

use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, ConfigBuilder, WantsVerifier};

/// Starts a rustls client configuration with an explicit provider.
///
/// `ClientConfig::builder()` panics when more than one provider is compiled
/// in and the application has not installed a process-wide default.
pub(crate) fn client_configuration_builder()
-> Result<ConfigBuilder<ClientConfig, WantsVerifier>, rustls::Error> {
    ClientConfig::builder_with_provider(provider()).with_safe_default_protocol_versions()
}

/// The process-wide default if one is installed, else aws-lc-rs if enabled,
/// else ring.
fn provider() -> Arc<CryptoProvider> {
    if let Some(provider) = CryptoProvider::get_default() {
        return provider.clone();
    }
    #[cfg(feature = "aws-lc-rs")]
    return Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    #[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
    {
        // Deprecated by rustls for its lack of post-quantum key exchange.
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        Arc::new(provider)
    }
    #[cfg(not(any(feature = "ring", feature = "aws-lc-rs")))]
    compile_error!("enable a rustls crypto provider feature: `ring` or `aws-lc-rs`")
}

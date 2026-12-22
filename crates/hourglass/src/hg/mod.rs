//! Hourglass API client and domain helpers.

/// Rejection detection over Hourglass scheduling data.
pub mod analyzer;
/// Assignment swap previews and confirm tokens.
pub mod assign_swap;
/// Outgoing request safety blocklist.
pub mod blocklist;
/// Deterministic cleanup rotation planning.
pub mod cleanup_plan;
/// Authenticated Hourglass REST client.
pub mod client;
/// Enrichment helpers joining raw API rows with user data.
pub mod enrich;
/// Public witnessing schedule endpoints.
pub mod pw;

pub use analyzer::{APIAnalyzer, SectionAnalyzer};
pub use blocklist::BlocklistPolicy;
pub use client::{Client, normalize_api_base_url};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reexports_resolve() {
        normalize_api_base_url("").expect("default");
        let _ = std::any::type_name::<APIAnalyzer>();
        let _ = std::any::type_name::<BlocklistPolicy>();
        let _ = std::any::type_name::<Client>();
    }
}

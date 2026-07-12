//! Built-in analyzers. Each module provides one [`crate::analyzer::Analyzer`] impl.

pub mod behavior;
pub mod entropy;
pub mod evasion;
pub mod ioc;
pub mod overlay;
pub mod pe;
pub mod signatures;

pub use behavior::BehaviorAnalyzer;
pub use entropy::EntropyAnalyzer;
pub use evasion::EvasionAnalyzer;
pub use ioc::IocAnalyzer;
pub use overlay::OverlayAnalyzer;
pub use pe::PeAnalyzer;
pub use signatures::SignatureAnalyzer;

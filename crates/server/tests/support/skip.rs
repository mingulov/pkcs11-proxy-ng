// W1-L12-03: test diagnostics (skip notices, progress, summaries) go to
// stderr by design; the workspace lint table denies this sink elsewhere.
#![allow(clippy::print_stderr)]

/// Reason a test is skipped or expected to fail.
#[derive(Debug, Clone)]
pub enum SkipReason {
    /// Required external tool is not installed.
    ToolMissing(&'static str),
    /// Required backend/provider module is not available.
    ProviderMissing(&'static str),
    /// The mechanism is not supported by the provider.
    MechanismUnsupported { provider: &'static str, mechanism: &'static str },
    /// Known incompatibility between the proxy and a specific provider.
    KnownIncompat { provider: &'static str, description: &'static str },
    /// The test exercises a feature blocked by a fundamental limitation.
    FundamentalLimitation(&'static str),
    /// Environment variable or config not set.
    EnvNotSet(&'static str),
}

impl std::fmt::Display for SkipReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ToolMissing(tool) => write!(f, "SKIP: required tool not installed: {tool}"),
            Self::ProviderMissing(provider) => {
                write!(f, "SKIP: provider not available: {provider}")
            }
            Self::MechanismUnsupported { provider, mechanism } => {
                write!(f, "SKIP: {provider} does not support {mechanism}")
            }
            Self::KnownIncompat { provider, description } => {
                write!(f, "XFAIL: {provider}: {description}")
            }
            Self::FundamentalLimitation(desc) => {
                write!(f, "XFAIL: fundamental limitation: {desc}")
            }
            Self::EnvNotSet(var) => write!(f, "SKIP: environment variable not set: {var}"),
        }
    }
}

/// Set (to any value) in lanes that install everything their tests need.
const FAIL_ON_SKIP_ENV: &str = "PKCS11_PROXY_FAIL_ON_SKIP";

/// Prints `reason`. In a lane that sets [`FAIL_ON_SKIP_ENV`], a missing tool,
/// provider, or setting is a broken lane and panics. What a provider does not
/// support, and known limitations, stay visible notes everywhere.
pub fn report_skip(reason: &SkipReason) {
    eprintln!("⚠  {reason}");
    let lane_gap = matches!(
        reason,
        SkipReason::ToolMissing(_) | SkipReason::ProviderMissing(_) | SkipReason::EnvNotSet(_)
    );
    assert!(
        !(lane_gap && std::env::var_os(FAIL_ON_SKIP_ENV).is_some()),
        "{FAIL_ON_SKIP_ENV} is set, but this test cannot run: {reason}"
    );
}

/// Record a skip or expected failure visibly in test output, or fail where
/// [`report_skip`] says so.
///
/// Usage:
/// ```ignore
/// record_skip!(SkipReason::ToolMissing("pkcs11-tool"));
/// return Ok(());
/// ```
#[macro_export]
macro_rules! record_skip {
    ($reason:expr) => {{
        let reason: $crate::support::SkipReason = $reason;
        $crate::support::report_skip(&reason);
    }};
}

/// Fail an explicitly-requested `#[ignore]` lane whose prerequisite is
/// missing (W1-L9-11): reaching this code means the runner opted in with
/// `--ignored`, so a missing provider/mechanism is a failure, not a green
/// pass. Records the reason loudly on stderr and returns it as the test's
/// `Err`, so the failure message carries the skip reason.
///
/// Usage (in a `-> Result<(), String>` ignored test):
/// ```ignore
/// return Err(support::fail_explicit_skip(
///     support::SkipReason::ProviderMissing("kryoptic"),
/// ));
/// ```
pub fn fail_explicit_skip(reason: SkipReason) -> String {
    eprintln!("✗  explicit --ignored run cannot execute: {reason}");
    format!("explicit --ignored run cannot execute: {reason}")
}

/// Check whether a command-line tool is available on PATH.
pub fn tool_available(name: &str) -> bool {
    // Not `which`: minimal images, such as the test image, do not have it.
    let file = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path).any(|directory| directory.join(&file).is_file())
}

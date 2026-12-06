//! The Community binary refuses settings that only the Enterprise edition implements, so a
//! hardened configuration never runs silently without its protection.

use pdp::server::{Community, Edition, ENTERPRISE_SETTINGS};

#[test]
fn community_refuses_enterprise_settings() {
    // One test function: environment variables are process-wide.
    assert!(Community.preflight().is_ok());
    for (var, _) in ENTERPRISE_SETTINGS {
        std::env::set_var(var, "x");
        let err = Community.preflight().expect_err(var).to_string();
        assert!(err.contains("Enterprise edition"), "{err}");
        std::env::remove_var(var);
    }
    assert!(Community.preflight().is_ok());
    assert_eq!(Community.name(), "community");
}

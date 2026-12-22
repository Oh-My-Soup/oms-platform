//! Tests that need a sandbox cannot run under Wine, which has no `AppContainer`.

/// Whether this is Wine instead of Windows. There a sandbox must be refused, which is checked here,
/// and the calling test has to end.
pub(crate) fn has_no_sandbox() -> bool {
    let is_wine =
        cfg!(windows) && std::path::Path::new(r"C:\windows\system32\winecfg.exe").exists();
    if is_wine {
        oms_confinement::probe_confinement_support().expect_err("Wine cannot confine a program");
    }
    is_wine
}

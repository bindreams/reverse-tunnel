//! `stub-frpc` (`testbin/stub_frpc.rs`) as the binary a unit test checks or installs.

use std::fs;
use std::path::{Path, PathBuf};

use crate::paths::Paths;
use crate::service;

/// Where cargo put the stub, which it builds for `cargo test` and not for `cargo test --lib`: the nearest ancestor of the
/// test executable that holds it. A test executable is in `deps/` or, since cargo 1.100, in `build/<package>/<hash>/out/`.
fn built() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    exe.ancestors()
        .map(|dir| dir.join("stub-frpc"))
        .find(|stub| stub.is_file())
        .unwrap_or_else(|| panic!("no stub-frpc above {exe:?}: run `cargo test`, which builds the `stub-frpc` binary"))
}

/// Copies the stub to `to` and puts it in its `check` mode: run from `paths.bin_dir`, as `to` or a staged copy, its
/// `run --check` demands the service's environment and ends in `outcome`, `pass` or `fail`. A passing check creates
/// `expected-env.ran` there.
pub fn copy_checking(paths: &Paths, to: &Path, outcome: &str) {
    fs::copy(built(), to).unwrap();
    let env: String = service::spec(&service::exe(paths))
        .unwrap()
        .env
        .iter()
        .map(|(name, value)| format!("{name}={value}\n"))
        .collect();
    let env_file = paths.bin_dir.join("expected-env");
    fs::write(&env_file, env).unwrap();
    let mode = format!("check {outcome} {}", env_file.display());
    fs::write(paths.bin_dir.join("stub.mode"), mode).unwrap();
}

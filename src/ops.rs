//! `start`, `stop`, `restart` and `status`: the service through goetia, and the files in `config_dir` and the logs,
//! which every local user may read. Nothing here reads `secrets_dir`.

use std::fs;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process;

use anyhow::{Context, Result, ensure};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use goetia::manager::{Budget, ServiceManager, State};
use goetia::spec::Id;
use sha2::{Digest, Sha256};

use crate::account;
use crate::command;
use crate::config::Config;
use crate::files::{Perm, open_file, remove_entry};
use crate::install::refuse_while_uninstalling;
use crate::logs;
use crate::output::{println_best_effort, writeln_best_effort};
use crate::paths::Paths;
use crate::service;

/// Starts the service. Refuses while an uninstall is unfinished.
pub fn start(manager: &dyn ServiceManager, paths: &Paths) -> Result<()> {
    refuse_while_uninstalling(paths)?;
    manager.start(&service::id(), Budget::Unbounded)?;
    println_best_effort("The service is running.");
    Ok(())
}

pub fn stop(manager: &dyn ServiceManager) -> Result<()> {
    manager.stop(&service::id(), Budget::Unbounded)?;
    println_best_effort("The service is stopped. It starts again at boot if it is enabled.");
    Ok(())
}

/// Has the service read its configuration again, after the installed binary has checked it as the service account: a
/// file that account cannot read, or that the installed binary rejects, leaves the service as it is. On Windows the
/// check runs as the caller, so this is not so there for a file in `logs/` with an explicit deny ACE or a protected
/// DACL: it is not reset, and the service fails to open it.
///
/// On Windows it first resets access with `install::own` (see there for what it does not reset).
pub fn check_and_restart(manager: &dyn ServiceManager, paths: &Paths, out: &mut impl Write) -> Result<()> {
    refuse_while_uninstalling(paths)?;
    // Not decided from the account database, which can answer for an account that has just been removed.
    let exe = service::installed_image(manager, paths)?;
    #[cfg(windows)]
    ensure!(
        exe.try_exists()?,
        "the service is registered on {}, which is missing: run `install` again",
        exe.display()
    );
    #[cfg(not(windows))]
    ensure!(exe.try_exists()?, "the service is not installed");
    #[cfg(windows)]
    crate::install::own(paths, &account::ensure(service::ACCOUNT)?)?;
    check_and_restart_as(manager, paths, &exe, service_identity()?, out)
}

/// `check_and_restart`, with the check run as `run_as` (`None`: as the caller), of the installed binary `exe`.
fn check_and_restart_as(
    manager: &dyn ServiceManager,
    paths: &Paths,
    exe: &Path,
    run_as: Option<RunAs>,
    out: &mut impl Write,
) -> Result<()> {
    check(
        exe,
        run_as,
        &format!("the installed binary `{}`'s `run --check`", exe.display()),
    )?;
    let outcome = restart_pending(manager, &service::id(), paths, out).map_err(|failed| {
        failed.error.context(match failed.marker {
            Ok(()) => "the service was not restarted".to_string(),
            Err(write) => format!("the service was not restarted, and `install` will not notice ({write:#})"),
        })
    })?;
    // What this command did, not what the manager will do: its restart may not come (start limits).
    writeln_best_effort(
        out,
        match outcome {
            RestartOutcome::Killed => "The service was killed so that its service manager restarts it.",
            RestartOutcome::Started => "The service was not running; it is started.",
        },
    );
    Ok(())
}

/// `exe`'s `run --check`, started as the service starts it: the arguments and environment from `service::spec`, nothing
/// inherited, as `run_as`. `what` names the check in a failure. Fails with what the check printed.
///
/// On Unix it starts in `/`, as the service does (the spec names no working directory). Run by root, as `restart` and
/// `install` are, it has the account's primary group as its gid and only group (std's `.uid()/.gid()` would leave
/// macOS's effective gid 0), so a file it reads only through another group is refused. The files it reads are
/// install's and open to the account by contract.
///
/// On Windows it runs as the caller, so it cannot see files the account cannot read; `restart` and `install` call
/// `install::own` first.
pub(crate) fn check(exe: &Path, run_as: Option<RunAs>, what: &str) -> Result<()> {
    // Windows runs the check as the caller, whoever is asked for.
    #[cfg(windows)]
    let run_as: Option<RunAs> = {
        let _ = run_as;
        None
    };
    let spec = service::spec(exe)?;
    let args = spec.command.split_first().expect("the service has a command").1;
    let mut check = process::Command::new(exe);
    check.args(args).arg("--check").env_clear().envs(&spec.env);
    // Windows cannot find its known folders (`Paths::system()`) without these, which every service has.
    #[cfg(windows)]
    for name in ["SystemRoot", "SystemDrive"] {
        if let Some(value) = std::env::var_os(name) {
            check.env(name, value);
        }
    }
    #[cfg(unix)]
    {
        debug_assert!(spec.cwd.is_none(), "the service starts in /, and so does the check");
        check.current_dir("/");
        if let Some(account::Account { uid, gid }) = run_as {
            let root = cosca::elevation::is_elevated();
            // SAFETY: the closure allocates nothing and makes only the syscalls setgroups, setgid and setuid.
            unsafe { check.pre_exec(move || drop_to(root, uid, gid)) };
        }
    }
    let who = match run_as {
        Some(_) => format!("as the `{}` account", service::ACCOUNT),
        None => "as the caller".to_string(),
    };
    command::run_built(&format!("{what} {who}"), &mut check)
        .context("the service would not start with this configuration")?;
    Ok(())
}

/// In the forked child: for `root`, the group list `[gid]`; then the gid, then the uid. A caller that is not root
/// cannot change its groups, and keeps them.
#[cfg(unix)]
fn drop_to(root: bool, uid: u32, gid: u32) -> std::io::Result<()> {
    // SAFETY: plain syscalls; `gid` is a live `gid_t` and the count is 1.
    if (root && unsafe { libc::setgroups(1 as _, &gid) } != 0)
        || unsafe { libc::setgid(gid) } != 0
        || unsafe { libc::setuid(uid) } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Who the check runs as: the service's account on Linux and macOS; on Windows, always the caller.
pub(crate) type RunAs = account::Account;

#[cfg(unix)]
fn service_identity() -> Result<Option<RunAs>> {
    let account = account::lookup(service::ACCOUNT).with_context(|| {
        format!(
            "the service is not installed: there is no account `{}`",
            service::ACCOUNT
        )
    })?;
    Ok(Some(account))
}

#[cfg(not(unix))]
fn service_identity() -> Result<Option<RunAs>> {
    Ok(None)
}

/// How `restart` had the service run again.
#[derive(Debug, PartialEq, Eq)]
pub enum RestartOutcome {
    /// It was running: the kill was sent, for its service manager to start it again (not yet, or not at all if a start
    /// limit stops it).
    Killed,
    /// It was not running: the kill found nothing, and it was started.
    Started,
}

/// Why `restart_pending` did not restart the service, and whether the marker is back.
pub struct NotRestarted {
    pub error: anyhow::Error,
    pub marker: Result<()>,
}

/// Exists from the first change to what the service runs until the service has picked it up, so that a run that fails
/// in between is made up for by the next.
pub fn pending_file(paths: &Paths) -> PathBuf {
    paths.config_dir.join("restart-pending")
}

pub fn mark_pending(paths: &Paths) -> Result<()> {
    open_file(&pending_file(paths), Perm::new(0o600), false)?;
    Ok(())
}

/// Said before the restart (a start when the service is not running); warns a session over the tunnel, which the kill
/// ends.
pub const RESTART_NOTICE: &str =
    "Applying the changes; if you are connected through this tunnel, the connection drops now...";

/// `restart` for a service that must run what is in place now. Writes `RESTART_NOTICE` to `out` and flushes it, then
/// removes the restart marker and kills with nothing between: the marker survives whatever the write waits on, and
/// nothing that runs after the kill is sure to run. The marker is put back if the service was not picked up. A print
/// failure does not stop the restart; a failed removal does, after the notice.
pub fn restart_pending(
    manager: &dyn ServiceManager,
    id: &Id,
    paths: &Paths,
    out: &mut impl Write,
) -> Result<RestartOutcome, NotRestarted> {
    writeln_best_effort(out, RESTART_NOTICE);
    let _ = out.flush();
    if let Err(error) = remove_entry(&pending_file(paths)) {
        return Err(NotRestarted { error, marker: Ok(()) });
    }
    restart(manager, id).map_err(|error| NotRestarted {
        error,
        marker: mark_pending(paths),
    })
}

/// Has the service run again. It is killed for the manager to start it again; it is never stopped first, because run
/// over the tunnel the stop cuts this session and the start never comes. A service that is not running is started.
pub fn restart(manager: &dyn ServiceManager, id: &Id) -> Result<RestartOutcome> {
    match manager.kill(id) {
        Ok(()) => Ok(RestartOutcome::Killed),
        Err(err) if matches!(err.cause(), goetia::Error::NotRunning { .. }) => {
            manager.start(id, Budget::Unbounded)?;
            Ok(RestartOutcome::Started)
        }
        Err(err) => Err(err.into()),
    }
}

/// How much of supervisor.log `status` shows.
const SUPERVISOR_TAIL: usize = 3;

/// Never prints a token, only the hash of the host's (see `recorded_hash`): the logs it ends with hold none. Settings
/// that cannot be read fail it after the logs, which may say why the service does not run.
pub fn status(manager: &dyn ServiceManager, paths: &Paths, out: &mut impl Write) -> Result<()> {
    writeln!(out, "reverse-tunnel v{}", env!("CARGO_PKG_VERSION"))?;
    let state = manager.status(&service::id())?;
    let word = match state.state {
        State::Running => "running",
        State::Stopped => "stopped",
        State::Failed => "failed",
        State::Unknown => "unknown",
    };
    write!(out, "service: {word}")?;
    if let Some(pid) = state.pid {
        write!(out, " (pid {pid})")?;
    }
    writeln!(
        out,
        ", {}",
        if state.enabled {
            "enabled at boot"
        } else {
            "not enabled at boot"
        }
    )?;

    let settings = write_settings(paths, out);
    let last_run = if matches!(state.state, State::Stopped | State::Failed) {
        ", from the service's last run"
    } else {
        ""
    };
    write_log_tail(&paths.frpc_log(), "frpc log", logs::TAIL, last_run, "logs", out)?;
    let supervisor = paths.supervisor_log();
    write_log_tail(
        &supervisor,
        "supervisor log",
        SUPERVISOR_TAIL,
        "",
        "logs --supervisor",
        out,
    )?;
    settings
}

/// The host's name and token hash, the bridge and its certificates.
fn write_settings(paths: &Paths, out: &mut impl Write) -> Result<()> {
    let config = Config::load(&paths.config_file())?;
    let hash = match recorded_hash(paths) {
        Ok(Some(hash)) => hash,
        Ok(None) => "not recorded yet; run `reverse-tunnel install` (elevated) to record it".to_string(),
        Err(err) => format!("{err:#}"),
    };
    writeln!(out, "host: {}\nhash: {hash}", config.host)?;
    writeln!(out, "bridge: {}", config.bridge)?;
    let pem_path = paths.bridge_pem();
    let pem = fs::read_to_string(&pem_path).with_context(|| format!("reading {}", pem_path.display()))?;
    for fingerprint in fingerprints(&pem).with_context(|| format!("in {}", pem_path.display()))? {
        writeln!(out, "certificate: SHA-256 {fingerprint}")?;
    }
    Ok(())
}

/// The host token's hash that `install` recorded, which `ctl add` takes with the host's name, or `None` if absent (an
/// older install; `status` cannot read the token). A read error is returned and shown on the `hash:` line.
fn recorded_hash(paths: &Paths) -> Result<Option<String>> {
    let file = paths.host_token_hash();
    match fs::read_to_string(&file) {
        Ok(hash) => Ok(Some(hash.trim().to_string())),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("reading {}", file.display())),
    }
}

/// The last `lines` lines of `log`, as they are, under a header that calls it `name`, qualifies the lines with `when`
/// and names the `command` that shows the whole log. A log that is not there, or not readable, is said so: `status`
/// still has the rest to show.
fn write_log_tail(log: &Path, name: &str, lines: usize, when: &str, command: &str, out: &mut impl Write) -> Result<()> {
    match read_tail(log, lines) {
        Ok(Some(tail)) => {
            writeln!(
                out,
                "{name} (last {lines} lines{when}; `reverse-tunnel {command}` shows it all):"
            )?;
            out.write_all(&tail)?;
            if !tail.is_empty() && !tail.ends_with(b"\n") {
                writeln!(out)?;
            }
        }
        Ok(None) => writeln!(out, "{name}: no log yet")?,
        Err(err) => writeln!(out, "{name}: {err:#}")?,
    }
    Ok(())
}

fn read_tail(log: &Path, lines: usize) -> Result<Option<Vec<u8>>> {
    let Some(mut file) = logs::open(log)? else {
        return Ok(None);
    };
    let mut tail = Vec::new();
    logs::tail(&mut file, lines, &mut tail).with_context(|| format!("reading {}", log.display()))?;
    Ok(Some(tail))
}

/// SHA-256 of each certificate's DER, formatted like `openssl x509 -fingerprint -sha256`.
fn fingerprints(pem: &str) -> Result<Vec<String>> {
    let found = pem
        .split("-----BEGIN CERTIFICATE-----")
        .skip(1)
        .map(|rest| {
            let (body, _) = rest
                .split_once("-----END CERTIFICATE-----")
                .context("a certificate has no end")?;
            let der = STANDARD.decode(body.split_ascii_whitespace().collect::<String>())?;
            let digest = Sha256::digest(der);
            Ok(digest
                .iter()
                .map(|byte| format!("{byte:02X}"))
                .collect::<Vec<_>>()
                .join(":"))
        })
        .collect::<Result<Vec<_>>>()?;
    ensure!(!found.is_empty(), "no certificate");
    Ok(found)
}

#[cfg(test)]
#[path = "ops_tests.rs"]
mod tests;

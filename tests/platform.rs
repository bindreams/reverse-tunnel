//! `install` and `uninstall` against the real service manager, account database and file system, as root (on Windows,
//! as an Administrator). They run only on CI's `platform` job (`RT_PLATFORM_TESTS=1`), one at a time, on a machine
//! nothing else lives on; never on a developer's machine.

use std::collections::BTreeSet;
use std::env;
#[cfg(windows)]
use std::ffi::OsStr;
use std::fs;
use std::io::{BufRead, BufReader};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use goetia::manager::{Installed, ServiceManager, State, Status};
use goetia::spec::Id;
#[cfg(unix)]
use reverse_tunnel::account::{self, Account};
use reverse_tunnel::command;
#[cfg(windows)]
use reverse_tunnel::files;
use reverse_tunnel::install;
#[cfg(windows)]
use reverse_tunnel::leftovers;
use reverse_tunnel::paths::Paths;
#[cfg(windows)]
use reverse_tunnel::schtasks::{self, TaskState};
use reverse_tunnel::service;
use reverse_tunnel::upgrade;
#[cfg(unix)]
use rustix::process::{Pid, Signal, kill_process_group};

#[cfg(windows)]
#[path = "platform/windows.rs"]
mod windows;
#[cfg(windows)]
use windows::assert_installed_as_specified;
#[cfg(windows)]
#[path = "support/held.rs"]
mod held;

const BIN: &str = env!("CARGO_BIN_EXE_reverse-tunnel");
const CERT: &str = include_str!("../server/testdata/bridge.pem");

/// An account the test creates, to stand in for any local user.
#[cfg(unix)]
const PROBE: &str = "rtprobe";

/// A join code for a domain that never resolves; its token names the domain.
fn join_code(domain: &str) -> String {
    let json = serde_json::json!({"domain": domain, "token": format!("token-for-{domain}"), "cert": CERT});
    format!("rt1:{}", URL_SAFE_NO_PAD.encode(json.to_string()))
}

fn wait_until(what: &str, mut condition: impl FnMut() -> bool) {
    eprintln!("waiting until {what}");
    while !condition() {
        thread::sleep(Duration::from_millis(100));
    }
}

/// The removal's systemd units that are loaded in `state` (`--all` for any: a unit that is queued reads as inactive,
/// with no process).
#[cfg(target_os = "linux")]
fn removal_units(state: &str) -> String {
    output_of(
        "systemctl",
        &[
            "list-units",
            state,
            "--plain",
            "--no-legend",
            "reverse-tunnel-uninstall-*",
        ],
    )
}

/// Waits for the removal, which `uninstall` starts, to end. On Windows it is a scheduled task, over when it has an exit
/// code or is gone; call it once the removal has started.
#[cfg(windows)]
fn wait_until_removed() {
    wait_until_task_is_over(schtasks::REMOVAL);
}

/// Waits until the scheduled task `name` has ended or is gone, and returns which. A task that cannot be read fails
/// the test.
#[cfg(windows)]
fn wait_until_task_is_over(name: &str) -> TaskState {
    let mut state = TaskState::Running;
    wait_until(&format!("task {name} is over"), || {
        state = schtasks::state(name).unwrap();
        state != TaskState::Running
    });
    state
}

/// Waits for `uninstall --finish`, which `uninstall` starts, to end. On Linux it is a systemd unit named for the run,
/// and is over when it is gone. Call it once the removal has started, as the unit exists from then on.
#[cfg(unix)]
fn wait_until_removed() {
    wait_until("the removal ends", || {
        #[cfg(target_os = "linux")]
        let unit_present = !removal_units("--all").trim().is_empty();
        #[cfg(not(target_os = "linux"))]
        let unit_present = false;
        !unit_present
            && !processes()
                .iter()
                .any(|process| process.args.ends_with("uninstall --finish"))
    });
}

fn output_of(program: &str, args: &[&str]) -> String {
    command::run(&[&[program], args].concat()).unwrap()
}

/// A running process: `owner` is its uid, or on Windows its user's name; `args` is its command line, or on Windows its
/// image name.
struct Process {
    pid: u32,
    owner: String,
    args: String,
}

#[cfg(unix)]
fn processes() -> Vec<Process> {
    output_of("ps", &["-axo", "pid=,uid=,args="])
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let (pid, owner) = (fields.next()?.parse().ok()?, fields.next()?.to_string());
            Some(Process {
                pid,
                owner,
                args: fields.collect::<Vec<_>>().join(" "),
            })
        })
        .collect()
}

#[cfg(windows)]
fn processes() -> Vec<Process> {
    // "Image Name","PID","Session Name","Session#","Mem Usage","Status","User Name",...
    output_of("tasklist", &["/V", "/FO", "CSV", "/NH"])
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.trim().trim_matches('"').split("\",\"").collect();
            Some(Process {
                pid: fields.get(1)?.parse().ok()?,
                owner: fields.get(6)?.to_string(),
                args: fields[0].to_string(),
            })
        })
        .collect()
}

/// What `Process::owner` is for the service's account.
#[cfg(unix)]
fn service_owner() -> String {
    account::lookup(service::ACCOUNT)
        .expect("install creates the service account")
        .uid
        .to_string()
}

#[cfg(windows)]
fn service_owner() -> String {
    service::ACCOUNT.to_string()
}

/// The system, with the service not installed. Dropping it removes whatever a test installed.
struct Machine {
    paths: Paths,
    manager: Box<dyn ServiceManager>,
    id: Id,
    /// Windows: the machine's `Path` as stored, before the test.
    #[cfg(windows)]
    path_before: (String, winreg::enums::RegType),
}

impl Machine {
    fn begin() -> Machine {
        assert_eq!(
            env::var("RT_PLATFORM_TESTS").as_deref(),
            Ok("1"),
            "these tests install a real service; they run on CI's platform job only (RT_PLATFORM_TESTS=1)"
        );
        assert!(
            cosca::elevation::is_elevated(),
            "these tests need root, or an Administrator"
        );
        let paths = Paths::system().unwrap();
        let id = service::id();
        let manager = service::manager(&paths).unwrap();
        for dir in [&paths.bin_dir, &paths.config_dir, &paths.log_dir] {
            assert!(!dir.exists(), "{} is left from before", dir.display());
        }
        #[cfg(unix)]
        {
            let accounts = account_names();
            for account in [service::ACCOUNT, PROBE] {
                assert!(!accounts.contains(account), "{account} is left from before");
            }
        }
        assert!(
            matches!(manager.status(&id), Err(err) if matches!(err.cause(), goetia::Error::NotInstalled { .. })),
            "the service is left from before"
        );
        #[cfg(windows)]
        assert_eq!(
            windows::path_entries_equal_to(&paths.bin_dir),
            0,
            "the machine's Path names {} from before",
            paths.bin_dir.display()
        );
        if let Some(link) = &paths.link {
            assert!(
                link.symlink_metadata().is_err(),
                "{} is left from before",
                link.display()
            );
        }
        Machine {
            paths,
            manager,
            id,
            #[cfg(windows)]
            path_before: windows::machine_path_and_type(),
        }
    }

    fn install_command(&self, code: &str) -> Command {
        let mut install = Command::new(BIN);
        install.args(["install", "--host", "testhost", "--join", code]);
        install
    }

    fn run_ok(&self, mut command: Command) {
        let out = command.output().unwrap();
        assert!(
            out.status.success(),
            "{command:?}: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn install(&self, code: &str) {
        self.run_ok(self.install_command(code));
    }

    fn status(&self) -> Status {
        self.manager.status(&self.id).unwrap()
    }

    /// The file the installed service runs: on Windows the one the service manager has it registered on.
    fn image(&self) -> PathBuf {
        service::installed_image(&*self.manager, &self.paths).unwrap()
    }

    /// Has root write `config.yaml` anew, readable by root only: a check run as root would pass it, and the service
    /// account cannot read it. Returns its path.
    #[cfg(unix)]
    fn break_config(&self) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;

        let config = self.paths.config_file();
        let text = fs::read(&config).unwrap();
        fs::remove_file(&config).unwrap();
        fs::write(&config, text).unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
        config
    }

    /// Has `config.yaml` hold what no binary accepts. Returns its path. (On Windows the check runs as the caller; a
    /// file only the service account cannot read is caught by its ACL, see
    /// `restart_refuses_a_config_the_service_account_cannot_read`.)
    #[cfg(windows)]
    fn break_config(&self) -> PathBuf {
        let config = self.paths.config_file();
        fs::write(&config, "host: [unclosed").unwrap();
        config
    }

    /// The service's account, which exists once installed.
    #[cfg(unix)]
    fn service_account(&self) -> Account {
        account::lookup(service::ACCOUNT).expect("install creates the service account")
    }

    fn frpc(&self) -> Vec<Process> {
        let prefix = if cfg!(windows) {
            "frpc-".to_string()
        } else {
            format!("{}/frpc-", self.paths.bin_dir.display())
        };
        processes()
            .into_iter()
            .filter(|p| p.args.starts_with(&prefix))
            .collect()
    }

    fn wait_for_frpc(&self) -> Vec<Process> {
        wait_until("frpc runs", || !self.frpc().is_empty());
        self.frpc()
    }

    /// Runs `program args` as the probe account, which `acls_as_specified` creates; whether it succeeded.
    #[cfg(unix)]
    fn probe(&self, program: &str, path: &Path) -> bool {
        let status = Command::new("sudo")
            .args(["-n", "-u", PROBE, "--", program])
            .arg(path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        status.success()
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        let _ = Command::new(BIN).args(["uninstall", "--finish"]).status();
        // What a removal that was cut short, or that failed, leaves.
        #[cfg(windows)]
        {
            let _ = schtasks::delete(schtasks::REMOVAL);
            let _ = fs::remove_dir_all(self.paths.bin_dir.with_file_name("reverse-tunnel-uninstall"));
            for image in leftovers::images(&self.paths).unwrap_or_default() {
                let _ = fs::remove_file(image);
            }
        }
        #[cfg(target_os = "linux")]
        {
            // `su -l` starts the account's user manager, user@<uid>.service, which outlives the session, and `userdel`
            // refuses while anything of the account runs. (`pgrep` fails for an account that is gone.)
            let _ = Command::new("loginctl").args(["terminate-user", PROBE]).status();
            wait_until("the probe account has no processes", || {
                !Command::new("pgrep").args(["-u", PROBE]).status().unwrap().success()
            });
        }
        #[cfg(unix)]
        {
            let removed = account::remove(PROBE);
            if !thread::panicking() {
                removed.unwrap();
            }
        }
    }
}

/// The name of every user and group, from the account database; the lookup cache that `account::lookup` goes through
/// can still answer for an account that has just been removed.
#[cfg(unix)]
fn account_names() -> BTreeSet<String> {
    let listing = if cfg!(target_os = "macos") {
        output_of("dscl", &[".", "-list", "/Users"]) + &output_of("dscl", &[".", "-list", "/Groups"])
    } else {
        output_of("getent", &["passwd"]) + &output_of("getent", &["group"])
    };
    listing
        .lines()
        .map(|line| line.split([':', ' ']).next().unwrap().to_string())
        .collect()
}

/// A name this tool gives: `reverse-tunnel*`, or `_reverse-tunnel*` for a macOS account.
fn ours(path: &Path) -> bool {
    let name = path.file_name().and_then(|name| name.to_str());
    name.is_some_and(|name| name.trim_start_matches('_').starts_with("reverse-tunnel"))
}

/// Every name of ours the machine keeps that an install could leave behind: files and directories next to the
/// install's, the service manager's units, and every account.
fn snapshot(machine: &Machine) -> BTreeSet<String> {
    fn tree(dir: &Path, into: &mut BTreeSet<String>) {
        let Ok(entries) = fs::read_dir(dir) else { return };
        for entry in entries {
            let path = entry.unwrap().path();
            if ours(&path) {
                into.insert(path.display().to_string());
            }
            tree(&path, into);
        }
    }
    let mut seen = BTreeSet::new();
    let paths = &machine.paths;
    let parents = [
        paths.bin_dir.parent(),
        paths.config_dir.parent(),
        paths.log_dir.parent(),
    ];
    // On Windows, `logs/` is in `config_dir`, which an install creates.
    for parent in parents
        .into_iter()
        .flatten()
        .chain(paths.link.as_deref().and_then(Path::parent))
        .filter(|parent| parent.exists())
    {
        for entry in fs::read_dir(parent).unwrap() {
            let path = entry.unwrap().path();
            if ours(&path) {
                seen.insert(path.display().to_string());
            }
        }
    }
    let units: &[&str] = if cfg!(target_os = "macos") {
        &["/Library/LaunchDaemons", "/Library/Application Support/Goetia"]
    } else if cfg!(windows) {
        &[]
    } else {
        &["/etc/systemd/system"]
    };
    for dir in units {
        tree(Path::new(dir), &mut seen);
    }
    #[cfg(unix)]
    seen.extend(account_names().into_iter().map(|name| format!("account {name}")));
    #[cfg(windows)]
    {
        if schtasks::state(schtasks::REMOVAL).unwrap() != TaskState::Gone {
            seen.insert(format!("task {}", schtasks::REMOVAL));
        }
        if windows::path_entries_equal_to(&paths.bin_dir) > 0 {
            seen.insert("a Path entry for the bin dir".to_string());
        }
    }
    for installed in machine.manager.list().unwrap() {
        seen.insert(match installed {
            Installed::Ours { spec, .. } => format!("service {}", spec.id),
            other => format!("service {other:?}"),
        });
    }
    seen
}

#[cfg(unix)]
fn mode_of(path: &Path) -> u32 {
    fs::metadata(path).unwrap().mode() & 0o7777
}

/// The modes, the owners and the access the installation is specified to give.
#[cfg(unix)]
fn assert_installed_as_specified(machine: &Machine) {
    let paths = &machine.paths;
    let service = machine.service_account();
    account::ensure(PROBE).unwrap();

    let secrets_dir_mode = if cfg!(target_os = "linux") { 0o2750 } else { 0o750 };
    let expected = [
        (paths.config_dir.clone(), 0o755),
        (paths.config_file(), 0o644),
        (paths.bridge_pem(), 0o644),
        (paths.host_token_hash(), 0o644),
        (paths.log_dir.clone(), 0o755),
        (paths.secrets_dir.clone(), secrets_dir_mode),
        (machine.paths.bridge_token(), 0o640),
        (machine.paths.host_token(), 0o640),
        (paths.bin_dir.clone(), 0o755),
        (service::exe(paths), 0o755),
    ];
    for (path, mode) in expected {
        assert_eq!(mode_of(&path), mode, "mode of {}", path.display());
    }
    for token in [paths.bridge_token(), paths.host_token()] {
        let meta = fs::metadata(&token).unwrap();
        assert_eq!(
            (meta.uid(), meta.gid()),
            (0, service.gid),
            "owner of {}",
            token.display()
        );
    }
    assert_eq!(fs::metadata(&paths.log_dir).unwrap().uid(), service.uid);
    let link = paths.link.as_ref().unwrap();
    assert_eq!(
        fs::read_link(link).unwrap(),
        service::exe(paths),
        "where {} points",
        link.display()
    );

    for readable in [paths.config_file(), paths.bridge_pem(), paths.host_token_hash()] {
        assert!(
            machine.probe("cat", &readable),
            "{} is not readable by everyone",
            readable.display()
        );
    }
    assert!(machine.probe("ls", &paths.log_dir), "logs/ is not readable by everyone");
    assert!(
        !machine.probe("ls", &paths.secrets_dir),
        "secrets/ can be listed by another user"
    );
    for token in [paths.bridge_token(), paths.host_token()] {
        assert!(
            !machine.probe("cat", &token),
            "{} is readable by another user",
            token.display()
        );
    }

    // frpc runs only after the supervisor read both tokens, which it does as the service account.
    assert!(machine.wait_for_frpc().iter().all(|frpc| frpc.owner == service_owner()));
    for log in [
        paths.log_dir.join(reverse_tunnel::paths::LOG_SUPERVISOR),
        paths.frpc_log(),
    ] {
        assert!(
            machine.probe("cat", &log),
            "{} is not readable by everyone",
            log.display()
        );
    }
}

#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
fn install_then_service_running() {
    let machine = Machine::begin();
    machine.install(&join_code("tunnel.example.test"));
    assert_eq!(machine.status().state, State::Running);
}

#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
fn service_is_enabled_at_boot() {
    let machine = Machine::begin();
    machine.install(&join_code("tunnel.example.test"));
    assert!(machine.status().enabled);
}

#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
fn acls_as_specified() {
    let machine = Machine::begin();
    machine.install(&join_code("tunnel.example.test"));
    assert_installed_as_specified(&machine);
}

#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
#[cfg(unix)]
fn install_under_umask_077() {
    let machine = Machine::begin();
    let mut install = Command::new("sh");
    install
        .args([
            "-c",
            "umask 077; exec \"$0\" install --host testhost --join \"$1\"",
            BIN,
        ])
        .arg(join_code("tunnel.example.test"));
    machine.run_ok(install);
    assert_installed_as_specified(&machine);
}

#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
fn kill_supervisor_is_restarted() {
    let machine = Machine::begin();
    machine.install(&join_code("tunnel.example.test"));
    let supervisor = machine.status().pid.expect("a running service has a pid");
    let frpc: Vec<u32> = machine.wait_for_frpc().iter().map(|p| p.pid).collect();

    machine.manager.kill(&machine.id).unwrap();

    wait_until("the manager runs a new supervisor", || {
        let status = machine.manager.status(&machine.id).unwrap();
        status.state == State::Running && status.pid.is_some_and(|pid| pid != supervisor)
    });
    wait_until("the old frpc is gone", || {
        machine.frpc().iter().all(|process| !frpc.contains(&process.pid))
    });
}

#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
fn reinstall_changes_nothing() {
    let machine = Machine::begin();
    let code = join_code("tunnel.example.test");
    machine.install(&code);
    let supervisor = machine.status().pid;

    machine.install(&code);

    let status = machine.status();
    assert_eq!((status.state, status.pid), (State::Running, supervisor));
}

/// A hand edit of an installed binary's ACL (Windows) or mode and owner (Unix), the service's own and the pinned frpc,
/// does not outlive a reinstall of the same binary: the service may run each again.
#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
fn reinstall_puts_the_installed_binarys_access_back() {
    let machine = Machine::begin();
    let code = join_code("tunnel.example.test");
    machine.install(&code);
    let binaries = [machine.image(), reverse_tunnel::download::tools(&machine.paths).frpc];
    #[cfg(unix)]
    for binary in &binaries {
        let meta = fs::metadata(binary).unwrap();
        assert_eq!((meta.uid(), meta.gid()), (0, 0), "new {}", binary.display());
    }
    for binary in &binaries {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, chown};
            let service = machine.service_account();
            chown(binary, Some(service.uid), Some(service.gid)).unwrap();
            fs::set_permissions(binary, fs::Permissions::from_mode(0o700)).unwrap();
        }
        #[cfg(windows)]
        reverse_tunnel::security::Descriptor::parse("D:P(A;;FA;;;SY)(A;;FA;;;BA)")
            .unwrap()
            .apply(binary)
            .unwrap();
    }

    machine.install(&code);

    #[cfg(unix)]
    for binary in &binaries {
        assert_eq!(mode_of(binary), 0o755, "{}", binary.display());
        let meta = fs::metadata(binary).unwrap();
        assert_eq!((meta.uid(), meta.gid()), (0, 0), "kept {}", binary.display());
    }
    #[cfg(windows)]
    for binary in &binaries {
        assert_eq!(
            windows::effective_rights(binary, &windows::sid("S-1-1-0")) & windows::READ_EXECUTE,
            windows::READ_EXECUTE,
            "Everyone on {}",
            binary.display()
        );
    }
}

#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
fn rejoin_takes_effect() {
    let machine = Machine::begin();
    machine.install(&join_code("old.example.test"));
    let rendered = machine.paths.log_dir.join("frpc.toml");
    wait_until("the supervisor renders its first start", || rendered.exists());
    let supervisor = machine.status().pid;

    machine.install(&join_code("new.example.test"));

    wait_until("the supervisor starts again with the new domain", || {
        fs::read_to_string(&rendered).is_ok_and(|text| text.contains("serverAddr = \"new.example.test\""))
    });
    assert_ne!(machine.status().pid, supervisor);
}

/// Runs `session` (which must run `uninstall`, on an installed machine), after `begin` has been given it, until the
/// removal has started, ends the session with `end`, which is given the session and what it printed, and returns once
/// the removal is over.
fn uninstall_survives(mut session: Command, begin: impl FnOnce(&mut Child), end: impl FnOnce(&mut Child, &str)) {
    let mut session = session.stdout(Stdio::piped()).spawn().unwrap();
    begin(&mut session);
    let mut output = BufReader::new(session.stdout.take().unwrap());
    let mut printed = String::new();
    while !printed.lines().last().is_some_and(|line| line.starts_with("Removing.")) {
        assert_ne!(
            output.read_line(&mut printed).unwrap(),
            0,
            "uninstall ended before starting the removal"
        );
    }
    // The removal may cut the session before anything after "Removing." is read.
    let log = install::removal_log(&Paths::system().unwrap());
    assert!(
        printed.contains(&format!("Its log will be {log}.")),
        "{log} was not printed as the log before the removal started: {printed}"
    );
    end(&mut session, &printed);
    session.wait().unwrap();

    wait_until_removed();
    #[cfg(unix)]
    let removed = !account_names().contains(service::ACCOUNT);
    #[cfg(windows)]
    let removed = matches!(
        service::manager(&Paths::system().unwrap()).unwrap().status(&service::id()),
        Err(err) if matches!(err.cause(), goetia::Error::NotInstalled { .. })
    );
    assert!(removed, "the removal died with the session");
    // Nobody is left to print the log, and this removal has no warnings.
    #[cfg(target_os = "macos")]
    assert!(
        !install::removal_log_file(&Paths::system().unwrap()).exists(),
        "the removal's empty log is left"
    );
    // The removal deletes its own task and directory, last.
    #[cfg(windows)]
    {
        let paths = Paths::system().unwrap();
        assert_eq!(
            schtasks::state(schtasks::REMOVAL).unwrap(),
            TaskState::Gone,
            "the removal's task is left"
        );
        assert!(
            !install::removal_log_file(&paths).parent().unwrap().exists(),
            "the removal's directory is left"
        );
    }
}

#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
fn uninstall_survives_session_end() {
    // A session of its own, as ssh's, which is killed once the removal has started: the tunnel it ran over goes with
    // the service.
    let machine = Machine::begin();
    machine.install(&join_code("tunnel.example.test"));
    #[cfg(unix)]
    {
        let mut session = Command::new(BIN);
        session.arg("uninstall").process_group(0);
        uninstall_survives(
            session,
            |_| {},
            |session, _| {
                let group = Pid::from_raw(session.id().try_into().unwrap()).unwrap();
                kill_process_group(group, Signal::KILL).unwrap();
            },
        );
    }
    // The session is a job object that kills all it holds when it closes, as OpenSSH's does. `cmd` waits for a line
    // before it runs `uninstall`, so that everything `uninstall` starts is in the job too.
    #[cfg(windows)]
    {
        use std::io::Write;
        use std::os::windows::process::CommandExt;

        let job = windows::Job::kill_on_close();
        let mut session = Command::new("cmd");
        session
            .raw_arg(format!(r#"/s /c "set /p go=& "{BIN}" uninstall""#))
            .stdin(Stdio::piped());
        uninstall_survives(
            session,
            |session| {
                job.add(session);
                session.stdin.take().unwrap().write_all(b"\r\n").unwrap();
            },
            |_, _| job.close(),
        );
    }
}

/// A file the test puts under `/etc`, removed when it drops. `restart` names a service to restart after each change.
#[cfg(target_os = "linux")]
struct EtcFile {
    path: &'static str,
    restart: Option<&'static str>,
}

#[cfg(target_os = "linux")]
impl EtcFile {
    fn write(path: &'static str, mode: u32, content: &str, restart: Option<&'static str>) -> EtcFile {
        use std::os::unix::fs::PermissionsExt;

        fs::create_dir_all(Path::new(path).parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        let file = EtcFile { path, restart };
        file.restart();
        file
    }

    fn restart(&self) {
        if let Some(service) = self.restart {
            output_of("systemctl", &["restart", service]);
        }
    }

    /// `KillUserProcesses=yes`: logind kills what a session leaves in its scope when it ends. Not for root, whom logind
    /// leaves alone however `KillExcludeUsers=` is set.
    fn kill_user_processes() -> EtcFile {
        Self::write(
            "/etc/systemd/logind.conf.d/zz-reverse-tunnel-test.conf",
            0o644,
            "[Login]\nKillUserProcesses=yes\n",
            Some("systemd-logind"),
        )
    }

    /// `PROBE` may run anything as root without a password.
    fn probe_sudoers() -> EtcFile {
        Self::write(
            "/etc/sudoers.d/zz-reverse-tunnel-test",
            0o440,
            &format!("{PROBE} ALL=(root) NOPASSWD: ALL\n"),
            None,
        )
    }
}

#[cfg(target_os = "linux")]
impl Drop for EtcFile {
    fn drop(&mut self) {
        let removed = fs::remove_file(self.path);
        if !thread::panicking() {
            removed.unwrap();
            self.restart();
        } else if let Some(service) = self.restart {
            // A second panic would abort, and the cleanups after this one would not run.
            let _ = Command::new("systemctl").args(["restart", service]).status();
        }
    }
}

#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
#[cfg(target_os = "linux")]
fn uninstall_survives_logind_session_end() {
    let machine = Machine::begin();
    machine.install(&join_code("tunnel.example.test"));
    let _kill = EtcFile::kill_user_processes();
    account::ensure(PROBE).unwrap();
    let _sudoers = EtcFile::probe_sudoers();
    // A real logind session of an ordinary user, who runs `uninstall` as root with sudo, as an administrator logged in
    // over ssh does.
    let mut session = Command::new("su");
    session
        .args(["-s", "/bin/sh", "-l", PROBE, "-c"])
        .arg(format!("echo session=$XDG_SESSION_ID; exec sudo -n '{BIN}' uninstall"));
    uninstall_survives(
        session,
        |_| {},
        |session, printed| {
            let id = printed
                .lines()
                .find_map(|line| line.strip_prefix("session="))
                .expect("su -l opens a logind session");
            // The login's command ends, so `su` ends the session as sshd does, and logind kills what is left in the
            // scope because of the drop-in. (A `su` killed outright leaves the scope alone.)
            output_of("pkill", &["-KILL", "-P", &session.id().to_string()]);
            session.wait().unwrap();
            wait_until("logind has ended the session", || {
                !Command::new("loginctl")
                    .args(["show-session", id])
                    .output()
                    .unwrap()
                    .status
                    .success()
            });
        },
    );
}

/// As when the session that ran it has ended: nobody reads what it prints.
#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
fn uninstall_with_nobody_reading_its_output_removes_the_host() {
    let machine = Machine::begin();
    machine.install(&join_code("tunnel.example.test"));
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);

    let status = Command::new(BIN)
        .arg("uninstall")
        .stdout(writer.try_clone().unwrap())
        .stderr(writer)
        .status()
        .unwrap();

    assert!(status.success(), "{status}");
    assert!(!machine.paths.config_dir.exists());
}

#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
#[cfg(target_os = "linux")]
fn a_removal_that_is_stopped_halfway_is_a_failure() {
    use std::os::unix::fs::PermissionsExt;

    let machine = Machine::begin();
    machine.install(&join_code("tunnel.example.test"));
    // The service's stop, which the removal waits for, reads from this pipe until the test closes it. `gate` is declared
    // before `dir`, so the pipe is deleted before it is closed, even on a panic: a late reader fails to open it instead
    // of waiting for a writer.
    let gate;
    let dir = tempfile::tempdir_in("/run").unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let pipe = dir.path().join("gate");
    output_of("mkfifo", &["-m", "644", pipe.to_str().unwrap()]);
    gate = fs::OpenOptions::new().read(true).write(true).open(&pipe).unwrap();
    let _slow_stop = EtcFile::write(
        "/run/systemd/system/reverse-tunnel.service.d/zz-reverse-tunnel-test.conf",
        0o644,
        &format!(
            "[Service]\nExecStop=/bin/sh -c 'read go < {}'\nTimeoutStopSec=infinity\n",
            pipe.display()
        ),
        None,
    );
    output_of("systemctl", &["daemon-reload"]);

    let mut uninstall = Command::new(BIN)
        .arg("uninstall")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_until("the removal stops the service, or uninstall ends", || {
        uninstall.try_wait().unwrap().is_some()
            || output_of("systemctl", &["show", "-p", "ActiveState", "reverse-tunnel"]).contains("deactivating")
    });
    output_of("systemctl", &["stop", "reverse-tunnel-uninstall-*"]);

    let ended = uninstall.wait_with_output().unwrap();
    let (stdout, stderr) = (
        String::from_utf8_lossy(&ended.stdout),
        String::from_utf8_lossy(&ended.stderr),
    );
    assert!(!ended.status.success(), "{stdout}{stderr}");
    assert!(!stdout.contains("Removed."), "{stdout}");
    assert!(stderr.contains("the removal was ended by signal 15"), "{stderr}");

    drop(dir);
    drop(gate);
    machine.run_ok({
        let mut again = Command::new(BIN);
        again.arg("uninstall");
        again
    });
    assert!(!machine.paths.config_dir.exists());
}

#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
fn uninstall_leaves_nothing() {
    let machine = Machine::begin();
    let before = snapshot(&machine);
    machine.install(&join_code("tunnel.example.test"));
    machine.wait_for_frpc();

    let mut uninstall = Command::new(BIN);
    uninstall.arg("uninstall");
    machine.run_ok(uninstall);

    let after = snapshot(&machine);
    assert_eq!(
        after.difference(&before).collect::<Vec<_>>(),
        Vec::<&String>::new(),
        "left behind"
    );
    assert_eq!(
        before.difference(&after).collect::<Vec<_>>(),
        Vec::<&String>::new(),
        "removed besides ours"
    );
    assert!(machine.frpc().is_empty(), "frpc outlived the service");
}

/// Makes `path` impossible to remove, even by root, until it drops. On Windows it is the image of a process that runs
/// (access denied, which a removal fails on; a handle without delete sharing is waited out instead).
#[cfg(unix)]
struct Unremovable<'a>(&'a Path);

#[cfg(windows)]
struct Unremovable<'a>(&'a Path, #[allow(dead_code)] held::Running);

impl<'a> Unremovable<'a> {
    #[cfg(unix)]
    fn new(path: &'a Path) -> Self {
        let held = Unremovable(path);
        held.set(true);
        held
    }

    /// Replaces the file at `path` with an image that runs.
    #[cfg(windows)]
    fn new(path: &'a Path) -> Self {
        Unremovable(path, held::running(path))
    }

    #[cfg(unix)]
    fn set(&self, on: bool) {
        let (program, flag) = match (cfg!(target_os = "macos"), on) {
            (true, true) => ("chflags", "uchg"),
            (true, false) => ("chflags", "nouchg"),
            (false, true) => ("chattr", "+i"),
            (false, false) => ("chattr", "-i"),
        };
        output_of(program, &[flag, self.0.to_str().unwrap()]);
    }
}

#[cfg(unix)]
impl Drop for Unremovable<'_> {
    fn drop(&mut self) {
        self.set(false);
    }
}

#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
fn a_failed_removal_logs_where_uninstall_says() {
    let machine = Machine::begin();
    #[cfg(unix)]
    let before = snapshot(&machine);
    machine.install(&join_code("tunnel.example.test"));
    // The removal cannot remove this file, and reaches it when the service, the account and the binary are gone.
    let stuck = machine.paths.log_dir.join("stuck");
    fs::write(&stuck, "").unwrap();
    let stuck = Unremovable::new(&stuck);

    // The unit's earlier runs are in the journal too: read from here on.
    #[cfg(target_os = "linux")]
    let cursor = {
        output_of("journalctl", &["--sync"]);
        output_of("journalctl", &["-n", "1", "-o", "cat", "--show-cursor"])
            .lines()
            .find_map(|line| line.strip_prefix("-- cursor: ").map(str::to_string))
            .expect("journalctl prints a cursor")
    };
    // On Windows the installed binary runs it: the removal renames its image next to the folder, and when the removal
    // fails it stays there.
    #[cfg(windows)]
    let runner = service::exe(&machine.paths);
    #[cfg(not(windows))]
    let runner = PathBuf::from(BIN);
    let failed = Command::new(&runner).arg("uninstall").output().unwrap();

    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(!failed.status.success(), "the removal should fail: {stderr}");
    let log = install::removal_log(&machine.paths);
    assert!(stderr.contains(&log), "{log} was not named as the log: {stderr}");
    // The removal had begun, so `install` is refused, and names that log.
    let refused = machine
        .install_command(&join_code("tunnel.example.test"))
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&refused.stderr);
    assert!(
        !refused.status.success() && said.contains("uninstall is in progress") && said.contains(&log),
        "{said}"
    );
    // The unit's own result, not systemd-run's text.
    #[cfg(target_os = "linux")]
    assert!(
        stderr.contains("Result=exit-code"),
        "the unit's result is not in the failure: {stderr}"
    );
    // A failed unit stays loaded until it is reset.
    #[cfg(target_os = "linux")]
    assert_eq!(removal_units("--failed").trim(), "", "the failed unit was not reset");
    #[cfg(target_os = "linux")]
    let logged = {
        output_of("journalctl", &["--sync"]);
        let after = format!("--after-cursor={cursor}");
        output_of(
            "journalctl",
            &["-u", "reverse-tunnel-uninstall-*", "--no-pager", &after],
        )
    };
    #[cfg(not(target_os = "linux"))]
    let logged = fs::read_to_string(install::removal_log_file(&machine.paths)).unwrap();
    let removing = format!("removing {}", stuck.0.parent().unwrap().display());
    assert!(logged.contains(&removing), "the log has no `{removing}`: {logged}");
    #[cfg(unix)]
    {
        drop(stuck);
        // A link that is not the installed one: the removal leaves it, with a warning, and `uninstall` prints that.
        let link = machine.paths.link.as_ref().unwrap();
        std::os::unix::fs::symlink("/nowhere", link).unwrap();
        let rerun = Command::new(BIN).arg("uninstall").output().unwrap();
        fs::remove_file(link).unwrap();
        let stderr = String::from_utf8_lossy(&rerun.stderr);
        assert!(rerun.status.success(), "{stderr}");
        // Elsewhere the warnings are in the journal.
        #[cfg(target_os = "macos")]
        assert!(stderr.contains(&format!("Leaving {}", link.display())), "{stderr}");
        assert_eq!(snapshot(&machine), before, "the rerun did not finish the removal");
    }
    // A removal that failed leaves its task, its directory and its log for the rerun.
    #[cfg(windows)]
    {
        // Taken off before the logs, so that a failure to do so leaves the marker.
        assert_eq!(
            windows::path_entries_equal_to(&machine.paths.bin_dir),
            0,
            "the `Path` entry"
        );
        assert_eq!(
            schtasks::state(schtasks::REMOVAL).unwrap(),
            TaskState::Ended(1),
            "the failed removal's task is gone, or did not end with `uninstall --finish`'s failure"
        );
        assert!(
            install::removal_log_file(&machine.paths).exists(),
            "the failed removal's log is gone"
        );
        // The removal renamed the waiting `uninstall`'s own image, which was in the bin dir, and logged where it went.
        // The image is left as the only binary, and the error names it. Running it finishes the removal.
        let image = leftover_of_the_binary(&machine);
        assert!(
            logged.contains(&format!("{} {}", install::MOVED_IT_TO, image.display())),
            "the log has no rename of the image: {logged}"
        );
        assert!(
            stderr.contains(&format!("& '{}' uninstall", image.display())),
            "the error does not name the image as the binary to run: {stderr}"
        );
        // A removal that failed schedules nothing: after a reboot the image must still be there to run.
        let name = image.file_name().unwrap().to_str().unwrap();
        assert!(
            !windows::names_scheduled_at_reboot()
                .iter()
                .any(|scheduled| scheduled == name),
            "the failed removal's {} is scheduled for deletion at the next boot",
            image.display()
        );
        drop(stuck);
        let mut rerun = Command::new(image);
        rerun.arg("uninstall");
        assert_uninstalled_by_the_installed_binary(&machine, rerun);
    }
}

/// The leftover image that was the installed binary: the one leftover whose original name is its name (an image of
/// an earlier build is a leftover of the binary too, see `leftovers::images_of_the_binary`).
#[cfg(windows)]
fn leftover_of_the_binary(machine: &Machine) -> PathBuf {
    let name = service::exe(&machine.paths).file_name().unwrap().to_os_string();
    let mut images = leftovers::images_of_the_binary(&machine.paths).unwrap();
    images.retain(|image| leftovers::is_leftover_of(image.file_name().unwrap(), &name));
    let [image] = images.as_slice() else {
        panic!("expected one leftover image of the binary, found {images:?}")
    };
    image.clone()
}

/// The removal runs from a copy of the binary in its own directory, which a failed removal leaves. Running that copy
/// with `uninstall` clears the directory it is in, as it clears every directory the removal deletes: it renames itself
/// out, and its removal deletes it once it has exited.
#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
#[cfg(windows)]
fn the_copy_a_failed_removal_leaves_can_run_uninstall() {
    let machine = Machine::begin();
    machine.install(&join_code("tunnel.example.test"));
    // In the first directory that the removal deletes.
    let stuck = machine.paths.secrets_dir.join("stuck");
    fs::write(&stuck, "").unwrap();
    let held = Unremovable::new(&stuck);
    let mut uninstall = Command::new(service::exe(&machine.paths));
    uninstall.arg("uninstall").current_dir(env::temp_dir());
    let failed = uninstall.output().unwrap();
    assert!(!failed.status.success(), "the removal should fail");
    assert!(
        machine.paths.config_dir.join("uninstalling").exists(),
        "the removal deletes before it writes the marker"
    );
    let copy = machine
        .paths
        .bin_dir
        .with_file_name("reverse-tunnel-uninstall")
        .join(service::exe(&machine.paths).file_name().unwrap());
    assert!(copy.exists(), "the failed removal left no copy");
    drop(held);

    let mut rerun = Command::new(&copy);
    rerun.arg("uninstall").current_dir(env::temp_dir());
    assert_uninstalled_by_the_installed_binary(&machine, rerun);
}

/// A newer build in a directory of its own: this one with a byte appended, which differs and which the loader ignores.
/// Returns the directory, which removes it when it drops, and the build.
fn newer_build() -> (tempfile::TempDir, PathBuf) {
    let newer = [fs::read(BIN).unwrap(), b"newer".to_vec()].concat();
    let scratch = tempfile::tempdir().unwrap();
    let path = scratch
        .path()
        .join(format!("reverse-tunnel{}", env::consts::EXE_SUFFIX));
    fs::write(&path, newer).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    (scratch, path)
}

#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
fn when_a_rejoin_fails_the_rerun_restarts_the_service() {
    let machine = Machine::begin();
    machine.install(&join_code("old.example.test"));
    let rendered = machine.paths.log_dir.join("frpc.toml");
    wait_until("the supervisor renders its first start", || rendered.exists());

    // A directory where the host token was makes the rejoin fail, after it wrote the new bridge files.
    let rejoin = join_code("new.example.test");
    let blocker = machine.paths.host_token();
    fs::remove_file(&blocker).unwrap();
    fs::create_dir(&blocker).unwrap();
    let mut failing = machine.install_command(&rejoin);
    let failed = failing.output().unwrap();
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(
        !failed.status.success() && stderr.contains(&blocker.display().to_string()),
        "the rejoin should fail on the file at {}: {stderr}",
        blocker.display()
    );
    let token = fs::read_to_string(machine.paths.bridge_token()).unwrap();
    assert_eq!(
        token, "token-for-new.example.test\n",
        "the rejoin failed before it wrote the bridge files"
    );
    fs::remove_dir(&blocker).unwrap();

    machine.install(&rejoin);

    wait_until("the supervisor starts again with the new domain", || {
        fs::read_to_string(&rendered).is_ok_and(|text| text.contains("serverAddr = \"new.example.test\""))
    });
}

#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
#[cfg(unix)]
fn upgrade_from_local_build() {
    let machine = Machine::begin();
    machine.install(&join_code("tunnel.example.test"));
    let supervisor = machine.status().pid.expect("a running service has a pid");
    let (_scratch, path) = newer_build();
    let newer = fs::read(&path).unwrap();

    let mut upgrade = Command::new(BIN);
    upgrade.arg("upgrade").arg("--from").arg(&path);
    machine.run_ok(upgrade);

    wait_until("the manager runs a new supervisor", || {
        let status = machine.status();
        status.state == State::Running && status.pid.is_some_and(|pid| pid != supervisor)
    });
    assert_eq!(fs::read(service::exe(&machine.paths)).unwrap(), newer);
}

/// Windows: the images that were the binary on the `PATH`, and the copies `upgrade` ran from, which a running process
/// kept from being deleted, so they were renamed aside: every leftover and every `upgrade-*` file in the bin dir.
#[cfg(windows)]
fn upgrade_remnants(machine: &Machine) -> Vec<PathBuf> {
    let staged = fs::read_dir(&machine.paths.bin_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.file_name().unwrap().to_string_lossy().starts_with(upgrade::STAGED));
    leftovers::images(&machine.paths)
        .unwrap()
        .into_iter()
        .chain(staged)
        .collect()
}

/// Windows: `upgrade` writes the new build as an image of its own, moves the service onto it and restarts it, and the
/// next `install`, once the old image has exited, deletes the old one. Run by the binary on the `PATH`, which is the
/// one thing `upgrade` replaces that runs: it is renamed aside, and the next `install` deletes that too.
#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
#[cfg(windows)]
fn upgrade_moves_the_service_onto_the_new_image_and_the_next_install_deletes_the_old_one() {
    let machine = Machine::begin();
    machine.install(&join_code("tunnel.example.test"));
    let supervisor = machine.status().pid.expect("a running service has a pid");
    let outgoing = fs::read(service::exe(&machine.paths)).unwrap();
    let old_image = machine.image();
    // Handles to every service process (running the old image), so waiting on them waits on those processes alone.
    let old_pids: Vec<u32> = processes()
        .iter()
        .filter(|process| process.owner == service_owner())
        .map(|process| process.pid)
        .collect();
    assert!(old_pids.contains(&supervisor), "{old_pids:?}");
    let old_processes: Vec<windows::Watched> = old_pids.into_iter().map(windows::watch).collect();
    let (_scratch, path) = newer_build();
    let newer = fs::read(&path).unwrap();

    let mut upgrade = Command::new(service::exe(&machine.paths));
    upgrade.arg("upgrade").arg("--from").arg(&path);
    machine.run_ok(upgrade);

    wait_until("the manager runs a new supervisor", || {
        let status = machine.status();
        status.state == State::Running && status.pid.is_some_and(|pid| pid != supervisor)
    });
    assert_eq!(fs::read(service::exe(&machine.paths)).unwrap(), newer);
    let new_image = machine.image();
    assert_eq!(new_image, service::image(&machine.paths, &newer));
    assert_eq!(fs::read(&new_image).unwrap(), newer);
    let running = machine.status().pid.expect("a running service has a pid");
    assert_eq!(windows::image_of(running), fs::canonicalize(&new_image).unwrap());
    assert!(!old_image.exists(), "{} is still there", old_image.display());
    let old_name = old_image.file_name().unwrap().to_os_string();
    let renamed: Vec<_> = leftovers::images(&machine.paths)
        .unwrap()
        .into_iter()
        .filter(|image| leftovers::is_leftover_of(image.file_name().unwrap(), &old_name))
        .collect();
    let [renamed] = renamed.as_slice() else {
        panic!("expected one leftover of the old image, found {renamed:?}")
    };
    assert_eq!(fs::read(renamed).unwrap(), outgoing);
    assert_eq!(fs::read(leftover_of_the_binary(&machine)).unwrap(), outgoing);
    for process in &old_processes {
        process.wait_until_exited();
    }
    let mut sweep = Command::new(service::exe(&machine.paths));
    sweep.arg("install");
    machine.run_ok(sweep);
    assert_eq!(upgrade_remnants(&machine), Vec::<PathBuf>::new());
}

/// Windows: has goetia register the running service again with `image`, a copy of this build in the bin dir, as its
/// host and in its command, as an `install` of another binary does. Returns the image.
#[cfg(windows)]
fn move_the_service_onto_a_copy(machine: &Machine) -> PathBuf {
    let image = machine.paths.bin_dir.join("reverse-tunnel-copy.exe");
    let (data, perm) = (fs::read(BIN).unwrap(), files::Perm::executable());
    files::write_atomic(&image, &data, perm, files::Replace::Always).unwrap();
    files::own_by_administrators(&image).unwrap();
    let outcome = service::registering_manager(&image)
        .unwrap()
        .install(&service::spec(&image).unwrap(), false)
        .unwrap();
    assert!(matches!(outcome, goetia::decide::Outcome::Update { .. }), "{outcome:?}");
    image
}

/// Windows: goetia's `install` with a changed command (another host path) on a running service changes the host the
/// service manager has, and does not stop the service. `upgrade` relies on it: the new binary is a new image.
#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
#[cfg(windows)]
fn a_changed_command_moves_a_running_service_onto_another_host_without_stopping_it() {
    let machine = Machine::begin();
    machine.install(&join_code("tunnel.example.test"));
    let supervisor = machine.status().pid.expect("a running service has a pid");

    let image = move_the_service_onto_a_copy(&machine);

    let status = machine.status();
    assert_eq!((status.state, status.pid), (State::Running, Some(supervisor)));
    let registered = output_of("sc.exe", &["qc", service::ID]);
    assert!(registered.contains(image.to_str().unwrap()), "{registered}");
}

/// Windows: the kill that `restart` does makes the service manager start the host that a changed command moved the
/// service onto.
#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
#[cfg(windows)]
fn the_kill_after_a_changed_command_has_the_manager_start_the_new_host() {
    let machine = Machine::begin();
    machine.install(&join_code("tunnel.example.test"));
    let supervisor = machine.status().pid.expect("a running service has a pid");
    let image = move_the_service_onto_a_copy(&machine);

    machine.manager.kill(&machine.id).unwrap();

    wait_until("the manager runs a new host", || {
        let status = machine.status();
        status.state == State::Running && status.pid.is_some_and(|pid| pid != supervisor)
    });
    let running = machine.status().pid.expect("a running service has a pid");
    assert_eq!(windows::image_of(running), fs::canonicalize(&image).unwrap());
}

/// Windows: the `install` that `upgrade` runs from its download cannot delete the download, which it is running: it
/// moves it aside without a warning about it, and the next `install` deletes it.
#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
#[cfg(windows)]
fn the_install_run_from_the_staged_download_leaves_nothing_after_the_next_install() {
    let machine = Machine::begin();
    machine.install(&join_code("tunnel.example.test"));
    let staged = upgrade::stage(&machine.paths, &fs::read(BIN).unwrap()).unwrap();

    let out = Command::new(&staged).arg("install").output().unwrap();

    let stderr = String::from_utf8_lossy(&out.stderr);
    // Waiting for a process that holds a file open is said on stderr; nothing else is.
    let said: Vec<&str> = stderr
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.ends_with(reverse_tunnel::files::OPEN_ELSEWHERE_LINE))
        .collect();
    assert!(out.status.success() && said.is_empty(), "{stderr}");
    assert!(!staged.exists(), "{} is still in the bin dir", staged.display());
    let mut sweep = Command::new(service::exe(&machine.paths));
    sweep.arg("install");
    machine.run_ok(sweep);
    assert_eq!(upgrade_remnants(&machine), Vec::<PathBuf>::new());
}

/// Whether `stderr` says that the check refused `config`: unreadable by the service account, or, on Windows where the
/// check runs as the caller, invalid.
fn rejects_config(stderr: &str, config: &Path) -> bool {
    if cfg!(windows) {
        stderr.contains("the service would not start with this configuration")
    } else {
        stderr.contains("reading")
            && stderr.contains(&config.display().to_string())
            && stderr.contains("Permission denied")
    }
}

#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
fn restart_checks_the_configuration_as_the_service_account() {
    let machine = Machine::begin();
    machine.install(&join_code("tunnel.example.test"));
    let first = machine.status().pid.expect("a running service has a pid");
    let old_frpc: Vec<u32> = machine.wait_for_frpc().iter().map(|p| p.pid).collect();

    // The check runs with nothing inherited (on Windows as the caller): it must pass, and the service run again.
    let mut restart = Command::new(BIN);
    restart.arg("restart");
    machine.run_ok(restart);
    wait_until("the manager runs a new supervisor", || {
        let status = machine.status();
        status.state == State::Running && status.pid.is_some_and(|pid| pid != first)
    });
    // The new supervisor has read config.yaml once its frpc runs; a file broken before that stops the service itself.
    wait_until("the new supervisor's frpc runs", || {
        machine.frpc().iter().any(|process| !old_frpc.contains(&process.pid))
    });
    let running = machine.status().pid;

    let config = machine.break_config();
    let failed = Command::new(BIN).arg("restart").output().unwrap();

    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(
        !failed.status.success() && rejects_config(&stderr, &config),
        "restart should fail on {}: {stderr}",
        config.display()
    );
    let status = machine.status();
    assert_eq!((status.state, status.pid), (State::Running, running));
}

/// `restart` undoes an Administrator's hand edit of what `run` reads.
#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
#[cfg(windows)]
fn restart_resets_access_to_what_the_service_reads() {
    use windows_sys::Win32::Storage::FileSystem::{FILE_ADD_FILE, FILE_GENERIC_READ};

    let machine = Machine::begin();
    machine.install(&join_code("tunnel.example.test"));
    machine.wait_for_frpc();
    let first = machine.status().pid.expect("a running service has a pid");
    let service = reverse_tunnel::account::ensure(service::ACCOUNT).unwrap().sid();
    let paths = &machine.paths;
    // A stray file in the bin dir, which `own` resets with the rest.
    let stray = paths.bin_dir.join("stray.txt");
    fs::write(&stray, b"stray").unwrap();
    let files = [
        (paths.config_file(), "S-1-1-0".to_string(), FILE_GENERIC_READ),
        (paths.bridge_pem(), "S-1-1-0".to_string(), FILE_GENERIC_READ),
        (paths.bridge_token(), service.clone(), FILE_GENERIC_READ),
        (paths.host_token(), service.clone(), FILE_GENERIC_READ),
        (
            reverse_tunnel::download::tools(paths).frpc,
            "S-1-1-0".to_string(),
            windows::READ_EXECUTE,
        ),
        (service::exe(paths), "S-1-1-0".to_string(), windows::READ_EXECUTE),
        (machine.image(), "S-1-1-0".to_string(), windows::READ_EXECUTE),
        (stray, "S-1-1-0".to_string(), FILE_GENERIC_READ),
        (paths.log_dir.clone(), service.clone(), FILE_ADD_FILE),
    ];
    for (file, who, _) in &files {
        reverse_tunnel::security::Descriptor::parse(&format!("D:P(D;;FA;;;{who})(A;;FA;;;SY)(A;;FA;;;BA)"))
            .unwrap()
            .apply(file)
            .unwrap();
        assert_eq!(
            windows::effective_rights(file, &windows::sid(who)),
            0,
            "{who} is denied {}",
            file.display()
        );
    }

    let mut restart = Command::new(BIN);
    restart.arg("restart");
    machine.run_ok(restart);

    wait_until("the manager runs a new supervisor", || {
        let status = machine.status();
        status.state == State::Running && status.pid.is_some_and(|pid| pid != first)
    });
    // frpc starts only after `run` has read the config and tokens and opened its logs.
    machine.wait_for_frpc();
    for (file, who, needed) in &files {
        assert_eq!(
            windows::effective_rights(file, &windows::sid(who)) & needed,
            *needed,
            "{who} cannot read {}",
            file.display()
        );
    }
}

#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
fn install_checks_the_configuration_as_the_service_account() {
    let machine = Machine::begin();
    machine.install(&join_code("tunnel.example.test"));
    // The supervisor has read config.yaml once frpc runs; a file broken before that stops the service itself.
    machine.wait_for_frpc();
    let status = machine.status();
    let outgoing = fs::read(service::exe(&machine.paths)).unwrap();
    let config = machine.break_config();
    // A newer build in a directory the service account cannot enter.
    let (_scratch, path) = newer_build();

    let failed = Command::new(&path).arg("install").output().unwrap();

    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(
        !failed.status.success() && rejects_config(&stderr, &config),
        "install should fail on {}: {stderr}",
        config.display()
    );
    assert_eq!(fs::read(service::exe(&machine.paths)).unwrap(), outgoing);
    let staged = fs::read_dir(&machine.paths.bin_dir)
        .unwrap()
        .filter_map(|entry| entry.unwrap().file_name().into_string().ok())
        .filter(|name| name.starts_with(upgrade::STAGED))
        .collect::<Vec<_>>();
    assert_eq!(staged, Vec::<String>::new(), "the staged copy is removed");
    let after = machine.status();
    assert_eq!((after.state, after.pid), (State::Running, status.pid));
}

#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
fn restart_without_the_service_installed_says_so() {
    let _machine = Machine::begin();

    let failed = Command::new(BIN).arg("restart").output().unwrap();

    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(
        !failed.status.success() && stderr.contains("the service is not installed"),
        "{stderr}"
    );
}

#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
fn install_is_refused_while_an_uninstall_is_unfinished() {
    let machine = Machine::begin();
    machine.install(&join_code("old.example.test"));
    let supervisor = machine.status().pid;
    // What an uninstall leaves while its removal runs, or after it failed.
    fs::write(machine.paths.config_dir.join("uninstalling"), "").unwrap();

    let refused = machine
        .install_command(&join_code("new.example.test"))
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        !refused.status.success() && stderr.contains("uninstall is in progress"),
        "{stderr}"
    );
    let config = fs::read_to_string(machine.paths.config_file()).unwrap();
    assert!(
        config.contains("old.example.test"),
        "the refused install changed config.yaml"
    );
    assert_eq!(machine.status().pid, supervisor);
}

#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
#[cfg(windows)]
fn status_needs_no_elevation() {
    let machine = Machine::begin();
    machine.install(&join_code("tunnel.example.test"));
    machine.wait_for_frpc();
    let probe = windows::Probe::create();

    // The installed binary: the test binary's own directory is in the runner's profile.
    let out = probe.run(&service::exe(&machine.paths), "status");

    let (status, stderr) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(out.status.success(), "status as an unelevated user: {status}{stderr}");
    assert!(status.contains("service: running"), "{status}");
    assert!(status.contains("\nhash: sha256:"), "{status}");
    assert!(status.contains("bridge: tunnel.example.test"), "{status}");
    assert!(status.contains("certificate: SHA-256 "), "{status}");
    assert!(status.contains("frpc log"), "{status}");
    // With `(last`, the log was read.
    assert!(status.contains("supervisor log (last"), "{status}");

    for command in ["logs", "logs --supervisor"] {
        let logs = probe.run(&service::exe(&machine.paths), command);
        assert!(logs.status.success(), "{command} as an unelevated user: {logs:?}");
    }
}

#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
#[cfg(windows)]
fn install_refuses_a_data_directory_someone_else_made() {
    let machine = Machine::begin();
    let probe = windows::Probe::create();
    // What a standard user can do in %ProgramData% before the install: make the directory, owned by itself.
    let squat = probe.run(
        Path::new("cmd.exe"),
        &format!("/c mkdir {}", machine.paths.config_dir.display()),
    );
    assert!(squat.status.success(), "the probe user could not make the directory");

    let refused = machine
        .install_command(&join_code("tunnel.example.test"))
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        !refused.status.success()
            && stderr.contains(&machine.paths.config_dir.display().to_string())
            && stderr.contains("delete it"),
        "install should refuse {}: {stderr}",
        machine.paths.config_dir.display()
    );
    assert_eq!(
        fs::read_dir(&machine.paths.config_dir).unwrap().count(),
        0,
        "install wrote into it"
    );
    // `uninstall` refuses it too, on the terminal and not only in the removal's log.
    let refused = Command::new(BIN).arg("uninstall").output().unwrap();
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success() && stderr.contains("delete it"), "{stderr}");
    fs::remove_dir(&machine.paths.config_dir).unwrap();
}

#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
#[cfg(windows)]
fn install_removes_a_stray_ace_from_secrets() {
    use windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_READ;

    let machine = Machine::begin();
    let everyone = windows::sid("S-1-1-0");
    let code = join_code("tunnel.example.test");
    machine.install(&code);
    // An Administrator's hand edit: Everyone may read the tokens, and the service may not read `config.yaml` (not
    // Everyone: the check of the installed binary runs as the caller, whom that would stop).
    let service = reverse_tunnel::account::ensure(service::ACCOUNT).unwrap().sid();
    let config = machine.paths.config_file();
    reverse_tunnel::security::Descriptor::parse(&format!("D:P(D;;FA;;;{service})(A;;FA;;;SY)(A;;FA;;;BA)"))
        .unwrap()
        .apply(&config)
        .unwrap();
    assert_eq!(
        windows::effective_rights(&config, &windows::sid(&service)),
        0,
        "the deny did not reach config.yaml"
    );
    let secrets = machine.paths.secrets_dir.display().to_string();
    output_of("icacls", &[&secrets, "/grant", "*S-1-1-0:(OI)(CI)R"]);
    let token = machine.paths.host_token();
    assert_ne!(
        windows::effective_rights(&token, &everyone),
        0,
        "the stray ACE did not reach the token"
    );

    machine.install(&code);

    assert_eq!(
        windows::effective_rights(&machine.paths.secrets_dir, &everyone),
        0,
        "Everyone has secrets/"
    );
    assert_eq!(windows::effective_rights(&token, &everyone), 0, "Everyone has a token");
    for who in [everyone, windows::sid(&service)] {
        assert_eq!(
            windows::effective_rights(&config, &who) & FILE_GENERIC_READ,
            FILE_GENERIC_READ,
            "a hand-set deny is still on config.yaml"
        );
    }
}

#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
#[cfg(unix)]
fn status_needs_no_elevation() {
    let machine = Machine::begin();
    machine.install(&join_code("tunnel.example.test"));
    machine.wait_for_frpc();
    account::ensure(PROBE).unwrap();
    // The installed binary: the test binary's own directory is in a home directory.
    let installed = service::exe(&machine.paths);
    let as_probe = |command: &str| {
        let out = Command::new("sudo")
            .args(["-n", "-u", PROBE, "--"])
            .arg(&installed)
            .arg(command)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{command} as {PROBE}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };

    let status = as_probe("status");
    assert!(status.contains("service: running"), "{status}");
    assert!(status.contains("\nhash: sha256:"), "{status}");
    assert!(status.contains("bridge: tunnel.example.test"), "{status}");
    assert!(status.contains("certificate: SHA-256 "), "{status}");
    // With `(last`, the log was read.
    assert!(status.contains("supervisor log (last"), "{status}");
}

/// Deletes the scheduled task `name` when it drops, so that a test that panics leaves none registered.
#[cfg(windows)]
struct TaskGuard(&'static str);

#[cfg(windows)]
impl Drop for TaskGuard {
    fn drop(&mut self) {
        let _ = schtasks::delete(self.0);
    }
}

/// Runs `operation` in a child (this test run again, named `test`; path in `CHILD`) on a file this process holds open
/// without delete sharing. The handle is closed only after the child's stderr shows it was refused, then `finished`
/// says what the operation was to do.
#[cfg(windows)]
fn operation_waits_for_the_process_that_holds_the_file_open(
    test: &str,
    operation: fn(&Path),
    finished: fn(&Path) -> bool,
) {
    const CHILD: &str = "RT_OPERATE_ON_THIS";
    if let Some(path) = env::var_os(CHILD) {
        operation(Path::new(&path));
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("held.txt");
    fs::write(&path, "old").unwrap();
    let held = held::open_held(&path);
    let mut child = Command::new(env::current_exe().unwrap())
        .args(["--ignored", "--exact", "--nocapture", test])
        .env(CHILD, &path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let named = path.display().to_string();
    let mut said = Vec::new();
    let refused = BufReader::new(child.stderr.take().unwrap())
        .lines()
        .map_while(Result::ok)
        .inspect(|line| said.push(line.clone()))
        .any(|line| line.contains(&named) && line.contains("waiting until"));
    assert!(refused, "the operation did not say that it waits: {said:?}");
    assert!(
        !finished(&path) && fs::read(&path).unwrap() == b"old",
        "the operation went on while the file was held open"
    );

    drop(held);

    assert!(
        child.wait().unwrap().success(),
        "the operation failed after the file was let go"
    );
    assert!(finished(&path), "the operation did not finish");
}

#[test]
#[ignore = "run by CI's platform job"]
#[cfg(windows)]
fn a_delete_waits_for_the_process_that_holds_the_file_open() {
    operation_waits_for_the_process_that_holds_the_file_open(
        "a_delete_waits_for_the_process_that_holds_the_file_open",
        |path| reverse_tunnel::files::remove_entry(path).unwrap(),
        |path| !path.exists(),
    );
}

#[test]
#[ignore = "run by CI's platform job"]
#[cfg(windows)]
fn a_replace_waits_for_the_process_that_holds_the_file_open() {
    use reverse_tunnel::files::{Perm, Replace, write_atomic};
    operation_waits_for_the_process_that_holds_the_file_open(
        "a_replace_waits_for_the_process_that_holds_the_file_open",
        |path| {
            write_atomic(path, b"new", Perm::new(0o600), Replace::Always).unwrap();
        },
        |path| fs::read(path).is_ok_and(|content| content == b"new"),
    );
}

#[test]
#[ignore = "run by CI's platform job"]
#[cfg(windows)]
fn a_move_aside_waits_for_the_process_that_holds_the_file_open() {
    operation_waits_for_the_process_that_holds_the_file_open(
        "a_move_aside_waits_for_the_process_that_holds_the_file_open",
        |path| {
            reverse_tunnel::leftovers::move_aside(path, path.parent().unwrap()).unwrap();
        },
        |path| !path.exists(),
    );
}

/// The removal's task is registered as SYSTEM: `whoami` in it says so.
#[test]
#[ignore = "registers a real scheduled task; CI's platform job runs it"]
#[cfg(windows)]
fn the_removal_task_runs_as_system() {
    let dir = tempfile::tempdir_in(r"C:\Users\Public").unwrap();
    let answer = dir.path().join("whoami.txt");
    let task = "reverse-tunnel-system-test";
    let _guard = TaskGuard(task);
    schtasks::start(task, &format!(r#"whoami /user > "{}""#, answer.display())).unwrap();

    assert_eq!(wait_until_task_is_over(task), TaskState::Ended(0));

    let said = fs::read_to_string(&answer).unwrap();
    assert!(said.contains("S-1-5-18"), "the task ran as: {said}");
}

/// `command` is `uninstall` run by the installed binary, which the removal deletes and Windows cannot delete while it
/// runs: the removal, run by SYSTEM, renames that image next to the bin dir and deletes it once `uninstall` has exited.
/// Asserts that it ended well and left nothing: not the service, the task, the directories, the `Path` entry or a
/// leftover image, once the removal's task has deleted that.
#[cfg(windows)]
fn assert_uninstalled_by_the_installed_binary(machine: &Machine, command: Command) {
    assert_uninstalled(machine, command);
    windows::wait_until_no_leftover_image_is_left(machine);
}

/// `command` is `uninstall`, which has returned: asserts that it ended well and that the service, the task, the
/// directories and the `Path` entry are gone, whether or not a leftover image still is.
#[cfg(windows)]
fn assert_uninstalled(machine: &Machine, mut command: Command) {
    let said = output_of_success(&mut command);

    assert!(
        said.contains("Removed."),
        "uninstall did not say it removed the host: {said}"
    );
    assert_nothing_left(machine, &said);
}

/// Runs `command`, which must succeed; its stdout and stderr.
#[cfg(windows)]
fn output_of_success(command: &mut Command) -> String {
    let ran = command.output().unwrap();
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr)
    );
    assert!(ran.status.success(), "{command:?} exited with {}: {said}", ran.status);
    said
}

/// The service, the removal's task, the directories and the `Path` entry are gone, whether or not a leftover image
/// still is. `said` is what the removal printed.
#[cfg(windows)]
fn assert_nothing_left(machine: &Machine, said: &str) {
    let removed = matches!(
        machine.manager.status(&machine.id),
        Err(err) if matches!(err.cause(), goetia::Error::NotInstalled { .. })
    );
    assert!(removed, "the service is left: {said}");
    for left in [
        &machine.paths.bin_dir,
        &machine.paths.config_dir,
        &machine.paths.log_dir,
        &machine.paths.bin_dir.with_file_name("reverse-tunnel-uninstall"),
    ] {
        assert!(!left.exists(), "{} is left: {said}", left.display());
    }
    assert_eq!(schtasks::state(schtasks::REMOVAL).unwrap(), TaskState::Gone);
    assert_eq!(
        windows::path_entries_equal_to(&machine.paths.bin_dir),
        0,
        "the Path entry is left"
    );
    assert_eq!(
        windows::machine_path_and_type(),
        machine.path_before,
        "the machine's Path is not as it was before install"
    );
}

#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
#[cfg(windows)]
fn uninstall_run_by_the_installed_binary_by_its_path_removes_the_host_and_the_binary() {
    let machine = Machine::begin();
    machine.install(&join_code("tunnel.example.test"));
    machine.wait_for_frpc();
    let binary = service::exe(&machine.paths);
    let mut uninstall = Command::new(&binary);
    uninstall.arg("uninstall").current_dir(env::temp_dir());
    let scheduled_before = windows::names_scheduled_at_reboot();

    assert_uninstalled_by_the_installed_binary(&machine, uninstall);

    // The removal succeeded, so the system is to delete, at the next boot, the image it renamed. Earlier removals'
    // entries are there too: the image's name is unique by its random id, so it is one not scheduled before.
    let name = binary.file_name().unwrap();
    assert!(
        windows::names_scheduled_at_reboot()
            .iter()
            .any(|scheduled| leftovers::is_leftover_of(OsStr::new(scheduled), name)
                && !scheduled_before.contains(scheduled)),
        "the renamed image is not scheduled for deletion at the next boot"
    );
}

/// `uninstall --finish` while the service and frpc run: goetia's `uninstall` returns while the host and frpc are still
/// ending, and `--finish` waits for them before it deletes their images, so it renames nothing. Run directly, as the
/// removal's task runs it (elevated, from outside the bin dir), so that no sweep deletes a renamed image unseen.
#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
#[cfg(windows)]
fn uninstall_finish_while_the_service_and_frpc_run_renames_no_image() {
    let machine = Machine::begin();
    machine.install(&join_code("tunnel.example.test"));
    machine.wait_for_frpc();
    let mut finish = Command::new(BIN);
    finish.args(["uninstall", "--finish"]).current_dir(env::temp_dir());

    let said = output_of_success(&mut finish);

    assert_nothing_left(&machine, &said);
    assert!(
        !said.contains(install::MOVED_IT_TO),
        "the removal renamed an image it should have waited for: {said}"
    );
}

/// By name, from the environment of a shell opened after `install`, which has the machine's `Path`.
#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
#[cfg(windows)]
fn uninstall_run_by_name_through_the_path_removes_the_host_and_the_binary() {
    let machine = Machine::begin();
    machine.install(&join_code("tunnel.example.test"));
    let cmd = Path::new(&env::var("SystemRoot").unwrap())
        .join("System32")
        .join("cmd.exe");
    let mut uninstall = Command::new(cmd);
    uninstall
        .args(["/c", "reverse-tunnel", "uninstall"])
        .env("PATH", windows::fresh_path())
        .current_dir(env::temp_dir());

    assert_uninstalled_by_the_installed_binary(&machine, uninstall);
}

/// A leftover image of an earlier failed removal is deleted by a later successful one, whichever binary runs it.
#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
#[cfg(windows)]
fn a_later_removal_deletes_the_leftover_image_of_an_earlier_one() {
    let machine = Machine::begin();
    machine.install(&join_code("tunnel.example.test"));
    let leftover = machine.paths.bin_dir.parent().unwrap().join(leftovers::name(
        "earlier",
        service::exe(&machine.paths).file_name().unwrap(),
    ));
    fs::copy(BIN, &leftover).unwrap();
    // Not the installed binary, and not the leftover.
    let mut uninstall = Command::new(BIN);
    uninstall.arg("uninstall").current_dir(env::temp_dir());

    assert_uninstalled_by_the_installed_binary(&machine, uninstall);

    assert!(!leftover.exists());
}

/// A removal that cannot start leaves the installed binary where it is: `uninstall` moves nothing, so the service's
/// image is there for as long as the service is registered.
#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
#[cfg(windows)]
fn a_removal_that_cannot_start_leaves_the_binary_in_place() {
    let machine = Machine::begin();
    machine.install(&join_code("tunnel.example.test"));
    // A directory left in the removal's directory by an earlier failed removal that nothing can delete, and which is
    // not renamed: the hand-off clears the directory first, and fails.
    let removal_dir = machine.paths.bin_dir.with_file_name("reverse-tunnel-uninstall");
    let stuck = removal_dir.join("stuck");
    fs::create_dir_all(&stuck).unwrap();
    let stuck = stuck.join("uninstall.log");
    let _held = Unremovable::new(&stuck);

    let failed = Command::new(service::exe(&machine.paths))
        .arg("uninstall")
        .current_dir(env::temp_dir())
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(!failed.status.success(), "the removal should not start: {stderr}");
    assert!(stderr.contains("the removal may not have started"), "{stderr}");
    assert!(service::exe(&machine.paths).exists(), "the binary was moved: {stderr}");
    // The advice is the one for an installed binary: the text between "to try again" and the cause that follows it.
    let advice = stderr
        .split("to try again ")
        .nth(1)
        .and_then(|rest| rest.split(": moving it aside failed (").next());
    assert_eq!(
        advice,
        Some(install::rerun_uninstall(&machine.paths).as_str()),
        "{stderr}"
    );
    assert!(leftovers::images(&machine.paths).unwrap().is_empty());
    // No removal has begun, so `install` is not refused.
    machine.install(&join_code("tunnel.example.test"));
}

/// A process's working directory keeps that directory from being deleted, and the shell that started `uninstall` stays
/// in it: `uninstall` refuses before it changes anything.
#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
#[cfg(windows)]
fn uninstall_started_in_the_install_directory_refuses_before_changing_anything() {
    let machine = Machine::begin();
    machine.install(&join_code("tunnel.example.test"));

    let refused = Command::new(service::exe(&machine.paths))
        .arg("uninstall")
        .current_dir(&machine.paths.bin_dir)
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success(), "uninstall should refuse: {stderr}");
    assert!(stderr.contains("Change to another directory first"), "{stderr}");
    assert_eq!(machine.status().state, State::Running, "the service was touched");
    assert!(
        !machine.paths.config_dir.join("uninstalling").exists(),
        "the uninstalling marker was written"
    );
    assert!(service::exe(&machine.paths).exists(), "the binary was moved");
}

/// The removal's last step, after its task has deleted itself, deletes the leftover images, however long something
/// holds one and whatever their attributes, as `uninstall`'s own waiter does until it has seen the task gone.
#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
#[cfg(windows)]
fn the_removal_deletes_leftover_images_after_its_task_is_gone() {
    let _machine = Machine::begin();
    let dir = tempfile::tempdir_in(r"C:\Users\Public").unwrap();
    let (copy, log) = (dir.path().join("reverse-tunnel.exe"), dir.path().join("uninstall.log"));
    fs::copy(BIN, &copy).unwrap();
    // Outside the directory the script deletes, as the leftover images are.
    let kept = tempfile::tempdir_in(r"C:\Users\Public").unwrap();
    let image = kept
        .path()
        .join(leftovers::name("test", OsStr::new("reverse-tunnel.exe")));
    fs::copy(BIN, &image).unwrap();
    // Hidden, system and read-only: `del` skips such a file unless it is told to ignore attributes.
    let hidden = kept.path().join(leftovers::name("hidden", OsStr::new("frpc-0.1.exe")));
    fs::write(&hidden, "").unwrap();
    output_of("attrib", &["+h", "+s", "+r", hidden.to_str().unwrap()]);
    // A running image: `del` fails until the test lets go.
    let held = Unremovable::new(&image);
    let task = "reverse-tunnel-leftover-image-test";
    let _guard = TaskGuard(task);
    let script = schtasks::removal_script(&copy, &log, dir.path(), task, kept.path());
    schtasks::start(task, &script).unwrap();

    // The task deletes itself, and its `cmd` goes on, and fails to delete the held image.
    assert_eq!(wait_until_task_is_over(task), TaskState::Gone);
    assert!(image.exists(), "the held image is gone");
    drop(held);

    wait_until("the image is deleted by the task's `cmd`", || !image.exists());
    assert!(!hidden.exists(), "the hidden, read-only leftover is left");
}

/// `install` puts the bin dir on the machine's `Path` once, however often it runs.
#[test]
#[ignore = "installs a real service; CI's platform job runs it"]
#[cfg(windows)]
fn install_puts_the_bin_dir_on_the_machine_path_once() {
    let machine = Machine::begin();
    machine.install(&join_code("tunnel.example.test"));
    assert_eq!(windows::path_entries_equal_to(&machine.paths.bin_dir), 1);

    machine.install(&join_code("tunnel.example.test"));

    assert_eq!(windows::path_entries_equal_to(&machine.paths.bin_dir), 1);
}

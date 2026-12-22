use std::process::Command;

use super::*;
use crate::download::{fetch, host_pin};
use crate::paths::Paths;

const YAML: &str = "\
host: myhost
bridge: tunnel.example.test
default: ssh
services:
  ssh:
    port: 22
    type: tcp
  jellyfin:
    port: 8096
    type: http
";
const WS_PORT: u16 = 41234;

fn render_yaml(yaml: &str) -> String {
    render(&Config::parse(yaml).unwrap(), WS_PORT, &Paths::testing("root"))
}

/// The text of the `[[proxies]]` table named `name`.
fn proxy(out: &str, name: &str) -> String {
    let table = out
        .split("[[proxies]]")
        .find(|t| t.contains(&format!("name = \"{name}\"")))
        .unwrap();
    table.to_string()
}

/// The frp build workflow runs the frpc it builds on testdata/frpc.toml too.
#[test]
fn render_whole_config() {
    let ca = serde_json::to_string(Paths::testing("root").bridge_pem().to_str().unwrap()).unwrap();
    let want = include_str!("testdata/frpc.toml").replace("{ca}", &ca);
    assert_eq!(render_yaml(YAML), want);
}

#[test]
fn render_default_adds_bare_name() {
    let out = render_yaml(&YAML.replace("default: ssh", "default: jellyfin"));
    let default = "customDomains = [\"jellyfin.myhost.tunnel.example.test\", \"myhost.tunnel.example.test\"]";
    assert!(proxy(&out, "jellyfin").contains(default));
    assert!(proxy(&out, "ssh").contains("customDomains = [\"ssh.myhost.tunnel.example.test\"]"));
}

#[test]
fn ws_routes_cover_tcp_services_and_default() {
    let routes = ws_routes(&Config::parse(YAML).unwrap());
    let want = BTreeMap::from([
        ("ssh.myhost.tunnel.example.test".to_string(), 22),
        ("myhost.tunnel.example.test".to_string(), 22),
    ]);
    assert_eq!(routes, want);
}

/// Fetches the host's frpc.
#[test]
#[ignore = "downloads frpc from the network"]
fn frpc_verify_accepts_render() {
    let dir = tempfile::tempdir().unwrap();
    let frpc = fetch(host_pin().unwrap(), dir.path()).unwrap();
    let paths = Paths::testing(dir.path());
    std::fs::create_dir(&paths.config_dir).unwrap();
    std::fs::write(paths.bridge_pem(), include_str!("../server/testdata/bridge.pem")).unwrap();
    let toml = dir.path().join("frpc.toml");
    let out = render(&Config::parse(YAML).unwrap(), WS_PORT, &paths);
    std::fs::write(&toml, out).unwrap();
    let verify = Command::new(frpc).args(["verify", "-c"]).arg(&toml).output().unwrap();
    assert!(
        verify.status.success(),
        "{}{}",
        String::from_utf8_lossy(&verify.stdout),
        String::from_utf8_lossy(&verify.stderr)
    );
}

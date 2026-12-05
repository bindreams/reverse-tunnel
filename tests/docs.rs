//! What the READMEs tell people to type.

const READMES: [(&str, &str); 2] = [
    ("README.md", include_str!("../README.md")),
    ("server/README.md", include_str!("../server/README.md")),
];

/// `ctl` prints join codes wrapped, and bash runs an unquoted second line as a command of its own.
#[test]
fn every_join_code_the_readmes_pass_to_install_is_quoted() {
    for (name, text) in READMES {
        let uses: Vec<(usize, &str)> = text
            .lines()
            .enumerate()
            .flat_map(|(i, line)| line.match_indices("--join").map(move |(at, _)| (i + 1, &line[at..])))
            .collect();
        assert!(!uses.is_empty(), "{name} passes no join code to `--join`");
        for (line, rest) in uses {
            assert!(
                rest.starts_with("--join \""),
                "{name}:{line}: `--join` without a quoted code: {rest}"
            );
        }
    }
}

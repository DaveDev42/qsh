//! The macOS `qsh` binary carries an embedded `Info.plist` with a stable
//! bundle identifier and a Local Network usage string
//! (`crates/qsh-cli/build.rs`), so macOS keeps its Local Network answer
//! across releases instead of asking again after every upgrade.

use std::process::Command;

#[test]
fn the_macos_binary_embeds_an_info_plist_with_a_stable_bundle_identifier() {
    let bin = env!("CARGO_BIN_EXE_qsh");
    let load_commands = Command::new("otool")
        .args(["-l", bin])
        .output()
        .expect("run otool");
    assert!(
        load_commands.status.success(),
        "otool failed: {load_commands:?}"
    );
    let load_commands = String::from_utf8_lossy(&load_commands.stdout);
    assert!(
        load_commands
            .lines()
            .any(|l| l.trim() == "sectname __info_plist"),
        "no __info_plist section in the qsh binary"
    );

    // The section holds the plist bytes as written, so the file contains them.
    let bytes = std::fs::read(bin).expect("read the qsh binary");
    let text = String::from_utf8_lossy(&bytes);
    for needle in [
        "<key>CFBundleIdentifier</key>\n\t<string>io.qsh.qsh</string>".to_owned(),
        "<key>NSLocalNetworkUsageDescription</key>".to_owned(),
        format!(
            "<key>CFBundleShortVersionString</key>\n\t<string>{}</string>",
            env!("CARGO_PKG_VERSION")
        ),
    ] {
        assert!(
            text.contains(&needle),
            "the embedded Info.plist lacks {needle:?}"
        );
    }
}

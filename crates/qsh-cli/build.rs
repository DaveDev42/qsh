//! Embeds an `Info.plist` in the macOS `qsh` binary.
//!
//! macOS asks before a program reaches the local network (Local Network
//! privacy, macOS 15 and later) and remembers the answer per program. A bare
//! Mach-O binary has no bundle identifier, so every release looked like a new
//! program and a `qsh serve` LaunchAgent asked again after each upgrade.
//! Apple's TN3179 says a standalone executable carries its usage string in an
//! `Info.plist` embedded in a `__TEXT,__info_plist` section; that same plist
//! gives the binary a stable `CFBundleIdentifier`, which `codesign` then
//! takes as the signing identifier.
//!
//! The plist is written to `OUT_DIR` with this package's version and linked
//! into the `qsh` binary only. Other targets get nothing.

use std::path::PathBuf;

/// The bundle identifier, kept stable across releases on purpose: changing
/// it makes macOS treat the next release as a new program again.
const BUNDLE_ID: &str = "io.qsh.qsh";

/// Why qsh reaches the local network: the router port mapping (ADR-0064)
/// and direct paths to peers on the same LAN.
const LOCAL_NETWORK_USAGE: &str = "qsh asks your router for a port mapping and connects directly to qsh peers on your local network.";

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }
    let Some(out_dir) = std::env::var_os("OUT_DIR") else {
        return;
    };
    let version = std::env::var("CARGO_PKG_VERSION").unwrap_or_default();
    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleIdentifier</key>
	<string>{BUNDLE_ID}</string>
	<key>CFBundleName</key>
	<string>qsh</string>
	<key>CFBundleInfoDictionaryVersion</key>
	<string>6.0</string>
	<key>CFBundleShortVersionString</key>
	<string>{version}</string>
	<key>CFBundleVersion</key>
	<string>{version}</string>
	<key>NSLocalNetworkUsageDescription</key>
	<string>{LOCAL_NETWORK_USAGE}</string>
</dict>
</plist>
"#
    );
    let path = PathBuf::from(out_dir).join("Info.plist");
    std::fs::write(&path, plist).expect("write Info.plist to OUT_DIR");
    println!(
        "cargo:rustc-link-arg-bin=qsh=-Wl,-sectcreate,__TEXT,__info_plist,{}",
        path.display()
    );
}

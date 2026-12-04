// SPDX-License-Identifier: LGPL-2.1-or-later
//! `ofr doctor`: diagnose the installation and the attached reader.

use anyhow::Result;

use crate::{firmware, storage, ui, usb};

pub fn run(verbose: bool) -> Result<()> {
    println!("\n{}", ui::bold("OpenFingerReader health check"));

    let checks = [
        check_os(),
        check_arch(),
        check_device(),
        check_permissions(),
        check_firmware(),
        check_daemon(),
        check_pam(),
    ];
    let failed = checks.iter().filter(|ok| !**ok).count();

    if verbose {
        ui::heading("Environment");
        ui::kv("State directory", &storage::root().display().to_string());
        ui::kv("Threshold", &format!("{:.2}", crate::threshold()));
        for variant in firmware::Variant::ALL {
            for path in firmware::candidate_paths(variant) {
                let state = match std::fs::read(&path) {
                    Ok(data) if firmware::is_valid(variant, &data) => "valid".to_string(),
                    Ok(_) => "invalid checksum".to_string(),
                    Err(_) => "missing".to_string(),
                };
                ui::kv(&path.display().to_string(), &state);
            }
        }
    }

    if failed == 0 {
        println!(
            "\n{}",
            ui::success_text("Everything looks good. Enroll a finger with `ofr enroll`.")
        );
    } else {
        println!(
            "\n{}",
            ui::dim(&format!(
                "{failed} check(s) need attention. Run the installer with `./install.sh`, \
                 or see README.md → Troubleshooting."
            ))
        );
    }
    Ok(())
}

fn check_os() -> bool {
    let content = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    let mut id = String::new();
    let mut version = String::new();
    let mut pretty = String::new();
    for line in content.lines() {
        if let Some(v) = line.strip_prefix("ID=") {
            id = v.trim_matches('"').to_string();
        } else if let Some(v) = line.strip_prefix("VERSION_ID=") {
            version = v.trim_matches('"').to_string();
        } else if let Some(v) = line.strip_prefix("PRETTY_NAME=") {
            pretty = v.trim_matches('"').to_string();
        }
    }
    let supported = matches!(id.as_str(), "ubuntu" | "kubuntu" | "debian" | "pop");
    let detail = if pretty.is_empty() {
        "unknown Linux distribution (target: Kubuntu x86-64)".to_string()
    } else {
        format!("{pretty} (target: Kubuntu x86-64)")
    };
    ui::check(supported, "Operating system", &detail);
    if let (true, Ok(major)) = (
        supported,
        version.split('.').next().unwrap_or("").parse::<u32>(),
    ) {
        if major < 24 {
            ui::warn("Ubuntu older than 24.04 is untested; the installer may still work.");
        }
    }
    supported
}

fn check_arch() -> bool {
    let arch = std::env::consts::ARCH;
    let ok = arch == "x86_64";
    ui::check(ok, "Architecture", if ok { "x86_64" } else { arch });
    ok
}

fn check_device() -> bool {
    match usb::summary() {
        Ok(Some(dev)) => {
            ui::check(
                true,
                "Fingerprint reader",
                &format!(
                    "2808:93a9  {} (bus {}, address {})",
                    dev.product, dev.bus, dev.address
                ),
            );
            true
        }
        Ok(None) => {
            ui::check(
                false,
                "Fingerprint reader",
                "2808:93a9 not connected — plug the reader into a USB port",
            );
            false
        }
        Err(e) => {
            ui::check(false, "Fingerprint reader", &format!("{e:#}"));
            false
        }
    }
}

fn check_permissions() -> bool {
    // A successful open requires write access to /dev/bus/usb. Running as root
    // always works; otherwise the udev uaccess rule is what grants access.
    let is_root = unsafe { libc::geteuid() } == 0;
    let has_rule = std::path::Path::new("/etc/udev/rules.d/60-openfingerprint.rules").is_file();
    if is_root {
        ui::check(true, "Device permissions", "running as root");
        true
    } else if has_rule {
        ui::check(
            true,
            "Device permissions",
            "udev rule installed (log out/in if access was just granted)",
        );
        true
    } else {
        ui::check(
            false,
            "Device permissions",
            "udev rule missing; run the installer for user-level capture access",
        );
        false
    }
}

fn check_firmware() -> bool {
    let mut any = false;
    let mut all = true;
    for variant in firmware::Variant::ALL {
        match firmware::find(variant) {
            Some(path) => {
                ui::check(
                    true,
                    "Sensor firmware",
                    &format!("{}: {}", variant.label(), path.display()),
                );
                any = true;
            }
            None => {
                ui::check(
                    false,
                    "Sensor firmware",
                    &format!("{}: missing", variant.label()),
                );
                all = false;
            }
        }
    }
    if any && !all {
        ui::warn("install both firmware images with `sudo ofr firmware extract-vendor --install`");
    }
    any
}

fn check_daemon() -> bool {
    let status = std::process::Command::new("systemctl")
        .args(["is-active", "--quiet", "ofrd.service"])
        .status();
    match status {
        Ok(s) if s.success() => {
            ui::check(true, "ofrd daemon", "active");
            true
        }
        _ => {
            ui::check(
                false,
                "ofrd daemon",
                "not running; start it with `sudo systemctl start ofrd`",
            );
            false
        }
    }
}

fn check_pam() -> bool {
    let module = std::path::Path::new("/usr/lib/x86_64-linux-gnu/security/pam_fprintd.so");
    let common = std::fs::read_to_string("/etc/pam.d/common-auth").unwrap_or_default();
    let enabled = common.contains("pam_fprintd");
    if module.is_file() && enabled {
        ui::check(true, "PAM fingerprint login", "enabled in common-auth");
        true
    } else if module.is_file() {
        ui::check(
            false,
            "PAM fingerprint login",
            "run `sudo pam-auth-update --enable fprintd`",
        );
        false
    } else {
        ui::check(
            false,
            "PAM fingerprint login",
            "install libpam-fprintd (the installer does this)",
        );
        false
    }
}

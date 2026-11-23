// SPDX-License-Identifier: LGPL-2.1-or-later
//! Open source userspace driver for the FocalTech FT9201 / FT9338W
//! fingerprint reader (`2808:93a9`), plus an fprintd-compatible D-Bus daemon.

pub mod daemon;
pub mod dbus;
pub mod doctor;
pub mod firmware;
pub mod matcher;
pub mod storage;
pub mod ui;
pub mod usb;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const D_BUS_NAME: &str = "net.reactivated.Fprint";
pub const MANAGER_PATH: &str = "/net/reactivated/Fprint/Manager";
pub const DEVICE_PATH: &str = "/net/reactivated/Fprint/Device/0";

pub const NUM_ENROLL_STAGES: usize = 10;
pub const DEFAULT_THRESHOLD: f64 = 0.65;
pub const MIN_COVERAGE: f64 = 0.55;

/// Threshold, overridable with `OFR_THRESHOLD` (the C driver used
/// `FP_FT9338W_THRESHOLD`).
pub fn threshold() -> f64 {
    std::env::var("OFR_THRESHOLD")
        .or_else(|_| std::env::var("FP_FT9338W_THRESHOLD"))
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|v: &f64| *v > 0.0 && *v < 1.0)
        .unwrap_or(DEFAULT_THRESHOLD)
}

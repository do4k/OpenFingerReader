// SPDX-License-Identifier: LGPL-2.1-or-later
//! D-Bus client for the fprintd-compatible daemon, used by `ofr enroll`,
//! `ofr verify`, `ofr list` and `ofr delete`.

use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use futures_util::StreamExt;
use zbus::zvariant::OwnedObjectPath;
use zbus::{Connection, proxy};

use crate::ui;
use crate::{D_BUS_NAME, MANAGER_PATH, storage};

/// Errors returned by the fprintd-compatible service.
#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "net.reactivated.Fprint.Error")]
pub enum FprintError {
    ClaimDevice(String),
    AlreadyInUse(String),
    PermissionDenied(String),
    NoEnrolledPrints(String),
    NoActionInProgress(String),
    InvalidFingername(String),
    PrintsNotDeleted(String),
    PrintsNotDeletedFromDevice(String),
    FingerAlreadyEnrolled(String),
    Internal(String),
    NoSuchDevice(String),
    #[zbus(error)]
    ZBus(zbus::Error),
}

#[proxy(
    interface = "net.reactivated.Fprint.Manager",
    default_service = "net.reactivated.Fprint",
    default_path = "/net/reactivated/Fprint/Manager"
)]
trait Manager {
    fn get_devices(&self) -> zbus::Result<Vec<OwnedObjectPath>>;
    fn get_default_device(&self) -> zbus::Result<OwnedObjectPath>;
}

#[proxy(
    interface = "net.reactivated.Fprint.Device",
    default_service = "net.reactivated.Fprint"
)]
trait Device {
    fn claim(&self, username: &str) -> zbus::Result<()>;
    fn release(&self) -> zbus::Result<()>;
    fn enroll_start(&self, finger: &str) -> zbus::Result<()>;
    fn enroll_stop(&self) -> zbus::Result<()>;
    fn verify_start(&self, finger: &str) -> zbus::Result<()>;
    fn verify_stop(&self) -> zbus::Result<()>;
    fn list_enrolled_fingers(&self, username: &str) -> zbus::Result<Vec<String>>;
    fn delete_enrolled_fingers(&self, username: &str) -> zbus::Result<()>;
    fn delete_enrolled_fingers2(&self) -> zbus::Result<()>;
    fn delete_enrolled_finger(&self, finger: &str) -> zbus::Result<()>;

    #[zbus(property, name = "name")]
    fn name(&self) -> zbus::Result<String>;
    #[zbus(property, name = "num-enroll-stages")]
    fn num_enroll_stages(&self) -> zbus::Result<i32>;
    #[zbus(property, name = "scan-type")]
    fn scan_type(&self) -> zbus::Result<String>;
    #[zbus(property, name = "finger-present")]
    fn finger_present(&self) -> zbus::Result<bool>;
    #[zbus(property, name = "finger-needed")]
    fn finger_needed(&self) -> zbus::Result<bool>;

    #[zbus(signal)]
    fn enroll_status(&self, result: &str, done: bool) -> zbus::Result<()>;
    #[zbus(signal)]
    fn verify_status(&self, result: &str, done: bool) -> zbus::Result<()>;
    #[zbus(signal)]
    fn verify_finger_selected(&self, finger: &str) -> zbus::Result<()>;
}

pub(crate) async fn connect() -> Result<Connection> {
    if std::env::var_os("OFR_DBUS_SESSION").is_some() {
        Connection::session()
            .await
            .context("connecting to the session bus")
    } else {
        Connection::system()
            .await
            .context("connecting to the system bus")
    }
}

fn map_error(err: zbus::Error) -> anyhow::Error {
    if let zbus::Error::MethodError(name, detail, _) = &err {
        let name = name.as_str();
        let detail = detail.clone().unwrap_or_default();
        return match name {
            "net.reactivated.Fprint.Error.NoEnrolledPrints" => {
                anyhow!("No fingerprints are enrolled.")
            }
            "net.reactivated.Fprint.Error.FingerAlreadyEnrolled" => {
                anyhow!("That finger is already enrolled. Use --replace to enroll it again.")
            }
            "net.reactivated.Fprint.Error.AlreadyInUse" => {
                anyhow!("The reader is busy (another action is running).")
            }
            "net.reactivated.Fprint.Error.PermissionDenied" => anyhow!(
                "Permission denied by the fingerprint service{}",
                if detail.is_empty() {
                    String::new()
                } else {
                    format!(": {detail}")
                }
            ),
            "net.reactivated.Fprint.Error.ClaimDevice" => {
                anyhow!("The fingerprint device is not claimed.")
            }
            "net.reactivated.Fprint.Error.NoSuchDevice" => {
                anyhow!("No fingerprint reader is available.")
            }
            "org.freedesktop.DBus.Error.ServiceUnknown"
            | "org.freedesktop.DBus.Error.NameHasNoOwner" => anyhow!(
                "The OpenFingerReader daemon (ofrd) is not running.\n\
                 Start it with `sudo systemctl start ofrd`, or run `sudo ./install.sh`."
            ),
            _ => anyhow!("{err}"),
        };
    }
    anyhow!("{err}")
}

async fn default_device() -> Result<DeviceProxy<'static>> {
    let conn = connect().await?;
    let manager = ManagerProxy::new(&conn).await.map_err(map_error)?;
    let path = manager.get_default_device().await.map_err(map_error)?;
    DeviceProxy::builder(&conn)
        .path(path)
        .map_err(map_error)?
        .build()
        .await
        .map_err(map_error)
}

pub async fn list_devices() -> Result<Vec<(OwnedObjectPath, String, String)>> {
    let conn = connect().await?;
    let manager = ManagerProxy::new(&conn).await.map_err(map_error)?;
    let paths = manager.get_devices().await.map_err(map_error)?;
    let mut out = Vec::new();
    for path in paths {
        let proxy = DeviceProxy::builder(&conn)
            .path(path.clone())
            .map_err(map_error)?
            .build()
            .await
            .map_err(map_error)?;
        let name = proxy
            .name()
            .await
            .unwrap_or_else(|_| "fingerprint reader".into());
        let scan = proxy.scan_type().await.unwrap_or_else(|_| "press".into());
        out.push((path, name, scan));
    }
    Ok(out)
}

pub fn current_user() -> String {
    if let Ok(user) = std::env::var("OFR_USER") {
        if !user.is_empty() {
            return user;
        }
    }
    if let Ok(user) = std::env::var("SUDO_USER") {
        if !user.is_empty() && user != "root" {
            return user;
        }
    }
    uzers::get_current_username()
        .map(|u| u.to_string_lossy().into_owned())
        .unwrap_or_else(|| "root".to_string())
}

pub fn resolve_user(explicit: Option<&str>) -> String {
    explicit
        .filter(|u| !u.is_empty())
        .map(str::to_string)
        .unwrap_or_else(current_user)
}

pub async fn enrolled(user: &str) -> Result<Vec<String>> {
    let proxy = default_device().await?;
    match proxy.list_enrolled_fingers(user).await {
        Ok(fingers) => Ok(fingers),
        Err(e) => match &e {
            zbus::Error::MethodError(name, _, _)
                if name.as_str() == "net.reactivated.Fprint.Error.NoEnrolledPrints" =>
            {
                Ok(Vec::new())
            }
            _ => Err(map_error(e)),
        },
    }
}

fn progress(stage: usize, total: usize) {
    let total = total.max(1);
    let width = 24usize;
    let filled = (stage * width).div_ceil(total);
    let bar = format!(
        "{}{}",
        "█".repeat(filled.min(width)),
        "░".repeat(width.saturating_sub(filled))
    );
    print!(
        "\r  {} {} {}/{} ",
        ui::cyan(&bar),
        ui::dim("capturing"),
        stage,
        total
    );
    use std::io::Write;
    let _ = std::io::stdout().flush();
}

async fn wait_for_ready(proxy: &DeviceProxy<'_>, timeout: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if proxy.finger_needed().await.unwrap_or(false) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

pub async fn enroll(user: &str, finger: &str, replace: bool) -> Result<()> {
    if !storage::is_finger(finger) {
        bail!(
            "invalid finger {finger:?}; use one of: {}",
            storage::FINGERS.join(", ")
        );
    }

    let proxy = default_device().await?;

    let existing = enrolled(user).await?;
    if existing.iter().any(|f| f == finger) && !replace {
        bail!("{finger} is already enrolled for {user}. Use --replace to enroll it again.");
    }

    proxy.claim(user).await.map_err(map_error)?;

    let total = proxy
        .num_enroll_stages()
        .await
        .ok()
        .filter(|n| *n > 0)
        .unwrap_or(crate::NUM_ENROLL_STAGES as i32) as usize;

    if replace && existing.iter().any(|f| f == finger) {
        if let Err(e) = proxy.delete_enrolled_finger(finger).await {
            ui::warn(&format!(
                "could not replace the old template: {}",
                map_error(e)
            ));
        }
    }

    // Subscribe before EnrollStart so no early stage can be missed.
    let mut stream = proxy.receive_enroll_status().await.map_err(map_error)?;
    if let Err(e) = proxy.enroll_start(finger).await {
        let _ = proxy.release().await;
        return Err(map_error(e));
    }

    if !wait_for_ready(&proxy, Duration::from_secs(20)).await {
        ui::warn("the sensor did not report ready; touch the reader when it is armed");
    }
    ui::info(&format!(
        "Touch the reader with your {} and hold it for 1–2 seconds, then lift.",
        ui::bold(finger)
    ));
    ui::info("Vary the position slightly between touches (centre, tip, sides).");

    let mut stage = 0usize;
    let mut ok = false;
    let mut interrupted = false;

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                interrupted = true;
                break;
            }
            msg = stream.next() => {
                let Some(msg) = msg else { break };
                let args = match msg.args() {
                    Ok(a) => a,
                    Err(e) => {
                        ui::warn(&format!("could not decode enrollment status: {e}"));
                        continue;
                    }
                };
                match args.result {
                    "enroll-stage-passed" => {
                        stage += 1;
                        progress(stage, total);
                    }
                    "enroll-completed" => {
                        println!("\r  {} Enrollment complete ({stage}/{total} images){}",
                            ui::green("✓"), " ".repeat(20));
                        ok = true;
                        break;
                    }
                    "enroll-finger-not-centered" => {
                        println!("\r  {} Finger not centred — place it again{}",
                            ui::yellow("!"), " ".repeat(50));
                    }
                    "enroll-retry-scan" | "enroll-remove-and-retry" => {
                        println!("\r  {} Lift your finger and touch again{}",
                            ui::yellow("!"), " ".repeat(50));
                    }
                    "enroll-failed" | "enroll-unknown-error" => {
                        println!("\r  {} Enrollment failed{}",
                            ui::red("✗"), " ".repeat(50));
                        break;
                    }
                    other => {
                        println!("\r  {} {other}{}", ui::yellow("!"), " ".repeat(50));
                    }
                }
                if args.done {
                    break;
                }
            }
        }
    }

    if interrupted {
        println!();
        ui::warn("Enrollment cancelled.");
    }

    let _ = proxy.enroll_stop().await;
    let _ = proxy.release().await;

    if ok {
        ui::success(&format!("Fingerprint enrolled for {user}."));
        Ok(())
    } else {
        bail!("enrollment did not complete")
    }
}

pub async fn verify(user: &str, finger: &str) -> Result<()> {
    if !storage::is_finger_or_any(finger) {
        bail!(
            "invalid finger {finger:?}; use one of: any, {}",
            storage::FINGERS.join(", ")
        );
    }

    let proxy = default_device().await?;
    let fingers = enrolled(user).await?;
    if fingers.is_empty() {
        bail!("No fingerprints are enrolled for {user}. Run `ofr enroll` first.");
    }
    if finger != "any" && !fingers.iter().any(|f| f == finger) {
        bail!("{finger} is not enrolled for {user}.");
    }

    proxy.claim(user).await.map_err(map_error)?;
    let mut selected = proxy
        .receive_verify_finger_selected()
        .await
        .map_err(map_error)?;
    let mut selected_done = false;
    let mut stream = proxy.receive_verify_status().await.map_err(map_error)?;
    if let Err(e) = proxy.verify_start(finger).await {
        let _ = proxy.release().await;
        return Err(map_error(e));
    }

    if !wait_for_ready(&proxy, Duration::from_secs(20)).await {
        ui::warn("the sensor did not report ready; touch the reader when it is armed");
    }
    ui::info("Touch the reader with the enrolled finger and hold it for 1–2 seconds.");

    let mut ok = false;
    let mut interrupted = false;

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                interrupted = true;
                break;
            }
            msg = selected.next(), if !selected_done => {
                match msg {
                    Some(msg) => {
                        if let Ok(args) = msg.args() {
                            ui::info(&format!("Verifying {}", ui::bold(args.finger)));
                        }
                    }
                    None => selected_done = true,
                }
            }
            msg = stream.next() => {
                let Some(msg) = msg else { break };
                let args = match msg.args() {
                    Ok(a) => a,
                    Err(e) => {
                        ui::warn(&format!("could not decode verification status: {e}"));
                        continue;
                    }
                };
                match args.result {
                    "verify-match" => {
                        println!("  {} Fingerprint matched", ui::green("✓"));
                        ok = true;
                        break;
                    }
                    "verify-no-match" => {
                        println!("  {} Fingerprint did not match", ui::red("✗"));
                        break;
                    }
                    "verify-finger-not-centered" => {
                        println!("  {} Finger not centred — try again", ui::yellow("!"));
                    }
                    "verify-disconnected" => {
                        println!("  {} Reader disconnected", ui::red("✗"));
                        break;
                    }
                    "verify-unknown-error" => {
                        println!("  {} Verification error", ui::red("✗"));
                        break;
                    }
                    other => {
                        println!("  {} {other}", ui::yellow("!"));
                    }
                }
                if args.done {
                    break;
                }
            }
        }
    }

    if interrupted {
        ui::warn("Verification cancelled.");
    }

    let _ = proxy.verify_stop().await;
    let _ = proxy.release().await;

    if ok {
        Ok(())
    } else {
        bail!("verification failed")
    }
}

pub async fn delete(user: &str, finger: Option<&str>) -> Result<()> {
    let proxy = default_device().await?;
    let existing = enrolled(user).await?;
    if existing.is_empty() {
        ui::info(&format!("No fingerprints are enrolled for {user}."));
        return Ok(());
    }
    if let Some(finger) = finger {
        if !existing.iter().any(|f| f == finger) {
            bail!("{finger} is not enrolled for {user}.");
        }
    }

    proxy.claim(user).await.map_err(map_error)?;
    let result = match finger {
        Some(f) => proxy.delete_enrolled_finger(f).await.map_err(map_error),
        None => proxy.delete_enrolled_fingers2().await.map_err(map_error),
    };
    let _ = proxy.release().await;
    result?;

    match finger {
        Some(f) => ui::success(&format!("Removed {f} for {user}.")),
        None => ui::success(&format!(
            "Removed {} fingerprint(s) for {user}.",
            existing.len()
        )),
    }
    Ok(())
}

/// Wait until the daemon has finished starting, used by the installer.
pub async fn wait_ready(timeout: Duration) -> Result<()> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        match list_devices().await {
            Ok(_) => return Ok(()),
            Err(_) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            Err(e) => return Err(e),
        }
    }
}

pub const SERVICE_NAME: &str = D_BUS_NAME;
pub const MANAGER_OBJECT: &str = MANAGER_PATH;

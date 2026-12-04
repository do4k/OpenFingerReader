// SPDX-License-Identifier: LGPL-2.1-or-later
//! `ofr daemon`: an fprintd-compatible D-Bus service backed by our USB driver.
//!
//! The public interface and its semantics mirror fprintd's
//! `net.reactivated.Fprint` service so that `fprintd-enroll`, KDE's Users
//! settings, and `pam_fprintd` work unchanged.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Result;
use futures_util::StreamExt;
use tokio::sync::mpsc;
use zbus::Connection;
use zbus::message::Header;
use zbus::names::BusName;
use zbus::object_server::SignalEmitter;
use zbus::zvariant::{OwnedObjectPath, Value};

use crate::dbus::FprintError;
use crate::matcher::{Shape, coverage, match_score, preprocess};
use crate::usb::{CaptureError, Ft9201};
use crate::{D_BUS_NAME, DEVICE_PATH, MANAGER_PATH, MIN_COVERAGE, NUM_ENROLL_STAGES, storage, usb};

const IFACE: &str = "net.reactivated.Fprint.Device";

#[derive(Debug, Clone, Copy)]
enum ActionKind {
    Enroll,
    Verify,
}

struct ActiveAction {
    id: u64,
    kind: ActionKind,
    cancel: Arc<AtomicBool>,
}

#[derive(Default)]
struct DeviceState {
    claimed_by: Option<String>,
    claim_uid: u32,
    /// Unique D-Bus name of the claiming client, used to drop stale claims
    /// when pam_fprintd disconnects after a successful login.
    claimer_bus: Option<String>,
    busy: Option<ActiveAction>,
    finger_present: bool,
    finger_needed: bool,
}

pub struct Device {
    state: Arc<Mutex<DeviceState>>,
    /// Serialises sensor access between workers. fprintd clients can call
    /// VerifyStop/VerifyStart back-to-back, and the previous worker may still
    /// hold the USB interface while it notices the cancellation.
    usb_lock: Arc<Mutex<()>>,
}

#[derive(Default)]
pub struct Manager;

static NEXT_ACTION_ID: AtomicU64 = AtomicU64::new(1);

fn lock(state: &Arc<Mutex<DeviceState>>) -> std::sync::MutexGuard<'_, DeviceState> {
    state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn action_id() -> u64 {
    NEXT_ACTION_ID.fetch_add(1, Ordering::Relaxed)
}

fn current(state: &Arc<Mutex<DeviceState>>, id: u64) -> bool {
    lock(state).busy.as_ref().is_some_and(|a| a.id == id)
}

fn debug(msg: &str) {
    if std::env::var_os("OFR_DEBUG").is_some() {
        eprintln!("ofrd: {msg}");
    }
}

async fn emit_enroll(conn: &Connection, result: &str, done: bool) {
    if let Ok(emitter) = SignalEmitter::new(conn, DEVICE_PATH) {
        let _ = Device::enroll_status(&emitter, result, done).await;
    }
}

async fn emit_verify(conn: &Connection, result: &str, done: bool) {
    if let Ok(emitter) = SignalEmitter::new(conn, DEVICE_PATH) {
        let _ = Device::verify_status(&emitter, result, done).await;
    }
}

async fn emit_selected(conn: &Connection, finger: &str) {
    if let Ok(emitter) = SignalEmitter::new(conn, DEVICE_PATH) {
        let _ = Device::verify_finger_selected(&emitter, finger).await;
    }
}

async fn emit_props(conn: &Connection, present: bool, needed: bool) {
    let mut changed: HashMap<&str, Value<'_>> = HashMap::new();
    changed.insert("finger-present", Value::from(present));
    changed.insert("finger-needed", Value::from(needed));
    let body = (IFACE, changed, Vec::<&str>::new());
    let _ = conn
        .emit_signal(
            None::<&str>,
            DEVICE_PATH,
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
            &body,
        )
        .await;
}

async fn caller_uid(conn: &Connection, header: &Header<'_>) -> Result<u32, FprintError> {
    let sender = header
        .sender()
        .ok_or_else(|| FprintError::Internal("message has no sender".into()))?;
    let bus_name = BusName::try_from(sender.as_str())
        .map_err(|e| FprintError::Internal(format!("invalid sender name: {e}")))?;
    let proxy = zbus::fdo::DBusProxy::new(conn).await?;
    proxy
        .get_connection_unix_user(bus_name)
        .await
        .map_err(|e| FprintError::Internal(format!("cannot resolve the caller's uid: {e}")))
}

fn username_from_uid(uid: u32) -> Option<String> {
    uzers::get_user_by_uid(uid).map(|u| u.name().to_string_lossy().into_owned())
}

fn user_exists(name: &str) -> bool {
    uzers::get_user_by_name(name).is_some()
}

/// Resolve an empty username (meaning "the caller") to a real one.
fn resolve_username(requested: &str, caller_uid: u32) -> Result<String, FprintError> {
    if requested.is_empty() {
        username_from_uid(caller_uid).ok_or_else(|| {
            FprintError::Internal(format!("cannot resolve uid {caller_uid} to a username"))
        })
    } else if user_exists(requested) {
        Ok(requested.to_string())
    } else {
        Err(FprintError::PermissionDenied(format!(
            "unknown user {requested:?}"
        )))
    }
}

fn authorize(caller_uid: u32, target: &str) -> Result<(), FprintError> {
    if caller_uid == 0 || username_from_uid(caller_uid).as_deref() == Some(target) {
        Ok(())
    } else {
        Err(FprintError::PermissionDenied(format!(
            "not allowed to access fingerprints for {target}"
        )))
    }
}

fn validate_finger(finger: &str, allow_any: bool) -> Result<(), FprintError> {
    if (allow_any && storage::is_finger_or_any(finger)) || storage::is_finger(finger) {
        Ok(())
    } else {
        Err(FprintError::InvalidFingername(format!(
            "invalid finger name {finger:?}"
        )))
    }
}

#[zbus::interface(name = "net.reactivated.Fprint.Manager")]
impl Manager {
    async fn get_devices(&self) -> Vec<OwnedObjectPath> {
        // Check hotplug state on every call so docking/undocking the reader
        // works without restarting the daemon.
        if matches!(usb::find(), Ok(Some(_))) {
            vec![OwnedObjectPath::try_from(DEVICE_PATH).expect("static object path")]
        } else {
            Vec::new()
        }
    }

    async fn get_default_device(&self) -> Result<OwnedObjectPath, FprintError> {
        if matches!(usb::find(), Ok(Some(_))) {
            Ok(OwnedObjectPath::try_from(DEVICE_PATH).expect("static object path"))
        } else {
            Err(FprintError::NoSuchDevice(
                "no fingerprint reader found".into(),
            ))
        }
    }
}

#[zbus::interface(name = "net.reactivated.Fprint.Device")]
impl Device {
    #[zbus(property, name = "name")]
    fn name(&self) -> String {
        usb::PRODUCT.to_string()
    }

    #[zbus(property, name = "num-enroll-stages")]
    fn num_enroll_stages(&self) -> i32 {
        if lock(&self.state).claimed_by.is_some() {
            NUM_ENROLL_STAGES as i32
        } else {
            -1
        }
    }

    #[zbus(property, name = "scan-type")]
    fn scan_type(&self) -> String {
        "press".to_string()
    }

    #[zbus(property, name = "finger-present")]
    fn finger_present(&self) -> bool {
        lock(&self.state).finger_present
    }

    #[zbus(property, name = "finger-needed")]
    fn finger_needed(&self) -> bool {
        lock(&self.state).finger_needed
    }

    async fn claim(
        &self,
        username: String,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), FprintError> {
        let uid = caller_uid(conn, &header).await?;
        let target = resolve_username(&username, uid)?;
        authorize(uid, &target)?;

        let mut state = lock(&self.state);
        if state.claimed_by.is_some() {
            return Err(FprintError::AlreadyInUse(
                "the device is already claimed".into(),
            ));
        }
        if state.busy.is_some() {
            return Err(FprintError::AlreadyInUse(
                "an action is already running".into(),
            ));
        }
        state.claimer_bus = header.sender().map(|s| s.as_str().to_string());
        state.claimed_by = Some(target);
        state.claim_uid = uid;
        debug(&format!(
            "claimed by {} (uid {uid})",
            state.claimed_by.as_deref().unwrap_or("")
        ));
        Ok(())
    }

    async fn release(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), FprintError> {
        let uid = caller_uid(conn, &header).await?;
        {
            let mut state = lock(&self.state);
            let Some(owner) = state.claimed_by.clone() else {
                return Err(FprintError::ClaimDevice("the device is not claimed".into()));
            };
            authorize(uid, &owner)?;

            if let Some(action) = state.busy.take() {
                action.cancel.store(true, Ordering::Relaxed);
            }
            state.claimed_by = None;
            state.claimer_bus = None;
            state.finger_present = false;
            state.finger_needed = false;
        }

        emit_props(conn, false, false).await;
        Ok(())
    }

    async fn enroll_start(
        &self,
        finger: String,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), FprintError> {
        let uid = caller_uid(conn, &header).await?;
        validate_finger(&finger, false)?;

        let (username, id, cancel) = {
            let mut state = lock(&self.state);
            let Some(owner) = state.claimed_by.clone() else {
                return Err(FprintError::ClaimDevice("the device is not claimed".into()));
            };
            authorize(uid, &owner)?;
            if state.busy.is_some() {
                return Err(FprintError::AlreadyInUse(
                    "an action is already running".into(),
                ));
            }
            if storage::exists(&owner, &finger) {
                return Err(FprintError::FingerAlreadyEnrolled(format!(
                    "{finger} is already enrolled for {owner}"
                )));
            }

            let id = action_id();
            let cancel = Arc::new(AtomicBool::new(false));
            state.busy = Some(ActiveAction {
                id,
                kind: ActionKind::Enroll,
                cancel: Arc::clone(&cancel),
            });
            state.finger_present = false;
            state.finger_needed = false;
            (owner, id, cancel)
        };

        emit_props(conn, false, false).await;
        let conn = conn.clone();
        let state = Arc::clone(&self.state);
        let usb_lock = Arc::clone(&self.usb_lock);
        tokio::spawn(async move {
            run_enroll(conn, state, usb_lock, id, username, finger, cancel).await;
        });
        Ok(())
    }

    async fn enroll_stop(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), FprintError> {
        self.stop_action(conn, &header, true).await
    }

    async fn verify_start(
        &self,
        finger: String,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), FprintError> {
        let uid = caller_uid(conn, &header).await?;
        validate_finger(&finger, true)?;

        let (username, id, cancel) = {
            let mut state = lock(&self.state);
            let Some(owner) = state.claimed_by.clone() else {
                return Err(FprintError::ClaimDevice("the device is not claimed".into()));
            };
            authorize(uid, &owner)?;
            if state.busy.is_some() {
                return Err(FprintError::AlreadyInUse(
                    "an action is already running".into(),
                ));
            }

            let fingers = if finger == "any" {
                storage::list(&owner).unwrap_or_default()
            } else {
                vec![finger.clone()]
            };
            if fingers.is_empty() || !fingers.iter().any(|f| storage::exists(&owner, f)) {
                return Err(FprintError::NoEnrolledPrints(format!(
                    "no fingerprints enrolled for {owner}"
                )));
            }

            let id = action_id();
            let cancel = Arc::new(AtomicBool::new(false));
            state.busy = Some(ActiveAction {
                id,
                kind: ActionKind::Verify,
                cancel: Arc::clone(&cancel),
            });
            state.finger_present = false;
            state.finger_needed = false;
            (owner, id, cancel)
        };

        emit_props(conn, false, false).await;
        let conn = conn.clone();
        let state = Arc::clone(&self.state);
        let usb_lock = Arc::clone(&self.usb_lock);
        tokio::spawn(async move {
            run_verify(conn, state, usb_lock, id, username, finger, cancel).await;
        });
        Ok(())
    }

    async fn verify_stop(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), FprintError> {
        self.stop_action(conn, &header, false).await
    }

    async fn list_enrolled_fingers(
        &self,
        username: String,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<Vec<String>, FprintError> {
        let uid = caller_uid(conn, &header).await?;
        let target = resolve_username(&username, uid)?;
        authorize(uid, &target)?;
        let fingers = storage::list(&target).map_err(|e| {
            FprintError::Internal(format!("cannot read fingerprint storage: {e:#}"))
        })?;
        if fingers.is_empty() {
            Err(FprintError::NoEnrolledPrints(format!(
                "no fingerprints enrolled for {target}"
            )))
        } else {
            Ok(fingers)
        }
    }

    async fn delete_enrolled_fingers(
        &self,
        username: String,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), FprintError> {
        let uid = caller_uid(conn, &header).await?;
        let target = resolve_username(&username, uid)?;
        authorize(uid, &target)?;
        storage::delete_all(&target)
            .map_err(|e| FprintError::PrintsNotDeleted(format!("{e:#}")))?;
        Ok(())
    }

    async fn delete_enrolled_fingers2(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), FprintError> {
        let uid = caller_uid(conn, &header).await?;
        let owner = {
            let state = lock(&self.state);
            state
                .claimed_by
                .clone()
                .ok_or_else(|| FprintError::ClaimDevice("the device is not claimed".into()))?
        };
        authorize(uid, &owner)?;
        storage::delete_all(&owner).map_err(|e| FprintError::PrintsNotDeleted(fmt_err(e)))?;
        Ok(())
    }

    #[zbus(signal)]
    async fn enroll_status(
        emitter: &SignalEmitter<'_>,
        result: &str,
        done: bool,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn verify_status(
        emitter: &SignalEmitter<'_>,
        result: &str,
        done: bool,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn verify_finger_selected(
        emitter: &SignalEmitter<'_>,
        finger_name: &str,
    ) -> zbus::Result<()>;

    async fn delete_enrolled_finger(
        &self,
        finger: String,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), FprintError> {
        let uid = caller_uid(conn, &header).await?;
        validate_finger(&finger, false)?;
        let owner = {
            let state = lock(&self.state);
            state
                .claimed_by
                .clone()
                .ok_or_else(|| FprintError::ClaimDevice("the device is not claimed".into()))?
        };
        authorize(uid, &owner)?;
        if !storage::exists(&owner, &finger) {
            return Err(FprintError::NoEnrolledPrints(format!(
                "{finger} is not enrolled for {owner}"
            )));
        }
        storage::delete(&owner, &finger).map_err(|e| FprintError::PrintsNotDeleted(fmt_err(e)))?;
        Ok(())
    }
}

fn fmt_err(e: anyhow::Error) -> String {
    format!("{e:#}")
}

impl Device {
    async fn stop_action(
        &self,
        conn: &Connection,
        header: &Header<'_>,
        enroll: bool,
    ) -> Result<(), FprintError> {
        let uid = caller_uid(conn, header).await?;
        {
            let mut state = lock(&self.state);
            let Some(owner) = state.claimed_by.clone() else {
                // Stop is idempotent: KDE's fingerprint dialog calls it during
                // cleanup even when the action already finished or was never
                // started, and shows any error it receives.
                return Ok(());
            };
            authorize(uid, &owner)?;

            let Some(action) = state.busy.take() else {
                return Ok(());
            };
            let matches = matches!(
                (&action.kind, enroll),
                (ActionKind::Enroll, true) | (ActionKind::Verify, false)
            );
            if !matches {
                // Put it back; stopping the wrong action must not cancel anything.
                state.busy = Some(action);
                return Err(FprintError::NoActionInProgress(
                    "the wrong action is in progress".into(),
                ));
            }
            action.cancel.store(true, Ordering::Relaxed);
            state.finger_present = false;
            state.finger_needed = false;
        }

        emit_props(conn, false, false).await;
        Ok(())
    }
}

/* ------------------------------------------------------------------------- */
/* Worker threads                                                            */
/* ------------------------------------------------------------------------- */

enum Event {
    Ready,
    FingerPresent(bool),
    Stage(usize),
    Retry(String),
    EnrollDone(Shape, Vec<Vec<u8>>),
    EnrollFailed(String),
    VerifyMatch(f64),
    VerifyNoMatch(f64),
    VerifyFailed(String),
    Cancelled,
}

fn remaining(deadline: Instant) -> Option<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() { None } else { Some(left) }
}

fn enroll_worker(
    usb_lock: Arc<Mutex<()>>,
    cancel: Arc<AtomicBool>,
    tx: mpsc::UnboundedSender<Event>,
) {
    let result = (|| -> Result<(), CaptureError> {
        let _sensor_guard = usb_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if cancel.load(Ordering::Relaxed) {
            return Err(CaptureError::Cancelled);
        }
        let mut sensor = Ft9201::open().map_err(CaptureError::Other)?;
        let shape = sensor.info.shape;
        sensor.prepare().map_err(CaptureError::Other)?;
        let _ = tx.send(Event::Ready);

        let deadline = Instant::now() + Duration::from_secs(180);
        let mut images: Vec<Vec<u8>> = Vec::with_capacity(NUM_ENROLL_STAGES);

        while images.len() < NUM_ENROLL_STAGES {
            let Some(left) = remaining(deadline) else {
                let _ = tx.send(Event::EnrollFailed("timed out waiting for a finger".into()));
                return Ok(());
            };
            let frame = match sensor.capture(left, || cancel.load(Ordering::Relaxed))? {
                Some(frame) => frame,
                None => {
                    let _ = tx.send(Event::EnrollFailed("timed out waiting for a finger".into()));
                    return Ok(());
                }
            };
            let _ = tx.send(Event::FingerPresent(true));

            let cov = coverage(&frame, shape);
            debug(&format!(
                "enroll stage {}/{} coverage {cov:.2}",
                images.len() + 1,
                NUM_ENROLL_STAGES
            ));
            if cov < MIN_COVERAGE {
                let _ = tx.send(Event::Retry("enroll-finger-not-centered".into()));
                let _ = sensor.wait_for_lift(
                    remaining(deadline).unwrap_or(Duration::from_secs(3)),
                    || cancel.load(Ordering::Relaxed),
                );
                let _ = tx.send(Event::FingerPresent(false));
                continue;
            }

            images.push(frame);
            let _ = tx.send(Event::Stage(images.len()));
            if images.len() < NUM_ENROLL_STAGES {
                let _ = sensor.wait_for_lift(
                    remaining(deadline).unwrap_or(Duration::from_secs(3)),
                    || cancel.load(Ordering::Relaxed),
                );
                let _ = tx.send(Event::FingerPresent(false));
            }
        }

        let _ = tx.send(Event::EnrollDone(shape, images));
        Ok(())
    })();

    match result {
        Ok(()) => {}
        Err(CaptureError::Cancelled) => {
            let _ = tx.send(Event::Cancelled);
        }
        Err(CaptureError::Timeout) => {
            let _ = tx.send(Event::EnrollFailed("timed out waiting for a finger".into()));
        }
        Err(CaptureError::Other(e)) => {
            let _ = tx.send(Event::EnrollFailed(fmt_err(e)));
        }
    }
}

fn verify_worker(
    usb_lock: Arc<Mutex<()>>,
    username: String,
    finger: String,
    cancel: Arc<AtomicBool>,
    tx: mpsc::UnboundedSender<Event>,
) {
    let result = (|| -> Result<(), CaptureError> {
        let _sensor_guard = usb_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if cancel.load(Ordering::Relaxed) {
            return Err(CaptureError::Cancelled);
        }
        let fingers = if finger == "any" {
            storage::list(&username).map_err(CaptureError::Other)?
        } else {
            vec![finger.clone()]
        };
        let mut stored = Vec::new();
        for f in &fingers {
            match storage::load(&username, f) {
                Ok(template) => stored.push(template),
                Err(e) => debug(&format!("cannot load {f}: {e:#}")),
            }
        }

        let mut sensor = Ft9201::open().map_err(CaptureError::Other)?;
        let shape = sensor.info.shape;
        sensor.prepare().map_err(CaptureError::Other)?;
        let _ = tx.send(Event::Ready);
        let mut templates: Vec<Vec<u8>> = Vec::new();
        for template in stored {
            if template.shape == shape {
                templates.extend(template.images);
            } else {
                debug(&format!(
                    "skipping {}x{} template on a {} sensor",
                    template.shape.w,
                    template.shape.h,
                    shape.label()
                ));
            }
        }
        if templates.is_empty() {
            let _ = tx.send(Event::VerifyFailed(format!(
                "no enrolled fingerprints for {} are readable",
                shape.label()
            )));
            return Ok(());
        }

        let deadline = Instant::now() + Duration::from_secs(60);
        let frame = loop {
            let Some(left) = remaining(deadline) else {
                let _ = tx.send(Event::VerifyFailed("timed out waiting for a finger".into()));
                return Ok(());
            };
            let Some(frame) = sensor.capture(left, || cancel.load(Ordering::Relaxed))? else {
                let _ = tx.send(Event::VerifyFailed("timed out waiting for a finger".into()));
                return Ok(());
            };
            let _ = tx.send(Event::FingerPresent(true));

            let cov = coverage(&frame, shape);
            eprintln!(
                "ofrd: verify frame coverage {cov:.2} ({}x{})",
                shape.w, shape.h
            );
            if cov < MIN_COVERAGE {
                let _ = tx.send(Event::Retry("verify-finger-not-centered".into()));
                let _ = sensor.wait_for_lift(
                    remaining(deadline).unwrap_or(Duration::from_secs(3)),
                    || cancel.load(Ordering::Relaxed),
                );
                let _ = tx.send(Event::FingerPresent(false));
                continue;
            }
            break frame;
        };

        let threshold = crate::threshold();
        let probe = preprocess(&frame, shape);
        let mut best = -1.0f64;
        for (index, template) in templates.iter().enumerate() {
            let templ = preprocess(template, shape);
            let score = match_score(&templ, &probe, threshold);
            eprintln!("ofrd: verify template {index}: score {score:.3}");
            if score > best {
                best = score;
            }
            if best >= threshold {
                break;
            }
        }
        eprintln!(
            "ofrd: verify result: {}x{} templates {} best {best:.3} threshold {threshold:.2}",
            shape.w,
            shape.h,
            templates.len()
        );

        // Give the sensor a moment to see the finger lifted before the next
        // VerifyStart (pam_fprintd retries up to three times).
        let _ = sensor.wait_for_lift(Duration::from_secs(2), || cancel.load(Ordering::Relaxed));
        let _ = tx.send(Event::FingerPresent(false));

        if best >= threshold {
            let _ = tx.send(Event::VerifyMatch(best));
        } else {
            let _ = tx.send(Event::VerifyNoMatch(best));
        }
        Ok(())
    })();

    match result {
        Ok(()) => {}
        Err(CaptureError::Cancelled) => {
            let _ = tx.send(Event::Cancelled);
        }
        Err(CaptureError::Timeout) => {
            let _ = tx.send(Event::VerifyFailed("timed out waiting for a finger".into()));
        }
        Err(CaptureError::Other(e)) => {
            let _ = tx.send(Event::VerifyFailed(fmt_err(e)));
        }
    }
}

async fn run_enroll(
    conn: Connection,
    state: Arc<Mutex<DeviceState>>,
    usb_lock: Arc<Mutex<()>>,
    id: u64,
    username: String,
    finger: String,
    cancel: Arc<AtomicBool>,
) {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let cancel_worker = Arc::clone(&cancel);
    let handle = tokio::task::spawn_blocking(move || enroll_worker(usb_lock, cancel_worker, tx));

    while let Some(event) = rx.recv().await {
        if !current(&state, id) {
            break;
        }
        match event {
            Event::Ready => {
                {
                    let mut s = lock(&state);
                    s.finger_needed = true;
                    s.finger_present = false;
                }
                emit_props(&conn, false, true).await;
            }
            Event::FingerPresent(present) => {
                {
                    let mut s = lock(&state);
                    s.finger_present = present;
                }
                emit_props(&conn, present, true).await;
            }
            Event::Stage(n) => {
                debug(&format!("enroll stage {n}/{NUM_ENROLL_STAGES}"));
                emit_enroll(&conn, "enroll-stage-passed", false).await;
            }
            Event::Retry(status) => {
                emit_enroll(&conn, &status, false).await;
            }
            Event::EnrollDone(shape, images) => {
                match storage::save(&username, &finger, shape, &images) {
                    Ok(path) => {
                        debug(&format!("saved {}", path.display()));
                        emit_enroll(&conn, "enroll-completed", true).await;
                    }
                    Err(e) => {
                        eprintln!("ofrd: cannot save fingerprint: {e:#}");
                        emit_enroll(&conn, "enroll-failed", true).await;
                    }
                }
            }
            Event::EnrollFailed(message) => {
                eprintln!("ofrd: enrollment failed: {message}");
                emit_enroll(&conn, "enroll-failed", true).await;
            }
            Event::Cancelled => {}
            _ => {}
        }
    }

    let _ = handle.await;

    let mut cleared = false;
    {
        let mut s = lock(&state);
        if s.busy.as_ref().is_some_and(|a| a.id == id) {
            s.busy = None;
            s.finger_present = false;
            s.finger_needed = false;
            cleared = true;
        }
    }
    if cleared {
        emit_props(&conn, false, false).await;
    }
}

async fn run_verify(
    conn: Connection,
    state: Arc<Mutex<DeviceState>>,
    usb_lock: Arc<Mutex<()>>,
    id: u64,
    username: String,
    finger: String,
    cancel: Arc<AtomicBool>,
) {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let cancel_worker = Arc::clone(&cancel);
    let worker_finger = finger.clone();
    let handle = tokio::task::spawn_blocking(move || {
        verify_worker(usb_lock, username, worker_finger, cancel_worker, tx)
    });

    while let Some(event) = rx.recv().await {
        if !current(&state, id) {
            break;
        }
        match event {
            Event::Ready => {
                {
                    let mut s = lock(&state);
                    s.finger_needed = true;
                    s.finger_present = false;
                }
                emit_selected(&conn, &finger).await;
                emit_props(&conn, false, true).await;
            }
            Event::FingerPresent(present) => {
                {
                    let mut s = lock(&state);
                    s.finger_present = present;
                }
                emit_props(&conn, present, true).await;
            }
            Event::Retry(status) => {
                emit_verify(&conn, &status, false).await;
            }
            Event::VerifyMatch(score) => {
                debug(&format!("verify match {score:.3}"));
                emit_verify(&conn, "verify-match", true).await;
            }
            Event::VerifyNoMatch(score) => {
                debug(&format!("verify no match {score:.3}"));
                emit_verify(&conn, "verify-no-match", true).await;
            }
            Event::VerifyFailed(message) => {
                eprintln!("ofrd: verification failed: {message}");
                emit_verify(&conn, "verify-unknown-error", true).await;
            }
            Event::Cancelled => {}
            _ => {}
        }
    }

    let _ = handle.await;

    let mut cleared = false;
    {
        let mut s = lock(&state);
        if s.busy.as_ref().is_some_and(|a| a.id == id) {
            s.busy = None;
            s.finger_present = false;
            s.finger_needed = false;
            cleared = true;
        }
    }
    if cleared {
        emit_props(&conn, false, false).await;
    }
}

/* ------------------------------------------------------------------------- */
/* Service startup                                                           */
/* ------------------------------------------------------------------------- */

/// Release a claim when the claiming D-Bus client goes away. pam_fprintd
/// closes the bus on success without calling Release, so this is required for
/// consecutive logins to work.
async fn watch_claimers(conn: Connection, state: Arc<Mutex<DeviceState>>) {
    let proxy = match zbus::fdo::DBusProxy::new(&conn).await {
        Ok(p) => p,
        Err(e) => {
            eprintln!("ofrd: cannot watch D-Bus name owners: {e}");
            return;
        }
    };
    let mut signals = match proxy.receive_name_owner_changed().await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("ofrd: cannot subscribe to NameOwnerChanged: {e}");
            return;
        }
    };

    while let Some(msg) = signals.next().await {
        let Ok(args) = msg.args() else { continue };
        if args
            .new_owner
            .as_ref()
            .is_some_and(|owner| !owner.is_empty())
        {
            continue;
        }

        let mut released = false;
        {
            let mut s = lock(&state);
            if s.claimer_bus.as_deref() == Some(args.name.as_str()) {
                if let Some(action) = s.busy.take() {
                    action.cancel.store(true, Ordering::Relaxed);
                }
                s.claimed_by = None;
                s.claimer_bus = None;
                s.finger_present = false;
                s.finger_needed = false;
                released = true;
            }
        }
        if released {
            debug(&format!("released stale claim held by {}", args.name));
            emit_props(&conn, false, false).await;
        }
    }
}

pub async fn run() -> Result<()> {
    let has_device = usb::find().map(|d| d.is_some()).unwrap_or(false);
    let state = Arc::new(Mutex::new(DeviceState::default()));
    let device = Device {
        state: Arc::clone(&state),
        usb_lock: Arc::new(Mutex::new(())),
    };
    let manager = Manager;

    let builder = if std::env::var_os("OFR_DBUS_SESSION").is_some() {
        zbus::connection::Builder::session()?
    } else {
        zbus::connection::Builder::system()?
    };

    let conn = builder
        .name(D_BUS_NAME)?
        .serve_at(MANAGER_PATH, manager)?
        .serve_at(DEVICE_PATH, device)?
        .build()
        .await?;

    tokio::spawn(watch_claimers(conn.clone(), Arc::clone(&state)));

    eprintln!(
        "ofrd {} ready on {} (device {})",
        crate::VERSION,
        D_BUS_NAME,
        if has_device {
            "2808:93a9 present"
        } else {
            "NOT connected"
        }
    );

    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate())?;
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = term.recv() => {},
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await?;

    eprintln!("ofrd: shutting down");
    Ok(())
}

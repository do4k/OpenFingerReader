// SPDX-License-Identifier: LGPL-2.1-or-later
//! USB protocol for the FocalTech FT9201 / FT9338W / FT9348W (`2808:93a9`).
//!
//! Ported from the libfprint driver `focaltech_ft9338w.c` (LGPL-2.1-or-later,
//! Copyright (C) 2026 jose@digio.es), plus the 96x96 FT9348W boot sequence
//! recovered from FocalTech's own driver.
//!
//! Protocol notes:
//! * the sensor MCU runs from RAM: after power-up the firmware is downloaded
//!   through the USB bridge, read back, then started with `0x40`;
//! * the 88x88 FT9338W uses a 14184-byte image and a bulk read of 7746 bytes;
//! * the 96x96 FT9348W uses a 10752-byte image, an extra boot command, and a
//!   bulk read of 9218 bytes;
//! * with firmware running, vendor requests `0x3a` / `0x3b` read and write
//!   sensor registers, and chip ID `0x20` reads `a5 5a`;
//! * writing `0x76`, `0x1f`, `0x1e` = 1 arms finger detection; `0x43` returns
//!   1 while a finger is present and register `0x1d` becomes 1 when the
//!   processed 8-bit frame is ready;
//! * a frame is fetched with `0x34(0xff)`, `0x34(0x03)`,
//!   `0x35(len, 0x3400)` and a bulk IN on `0x83`; the first two bytes are a
//!   header.

use std::io::{Read, Write};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use nusb::MaybeFuture;
use nusb::io::{EndpointRead, EndpointWrite};
use nusb::transfer::{Bulk, ControlIn, ControlOut, ControlType, In, Out, Recipient};

use crate::firmware::{self, Variant};
use crate::matcher::Shape;

pub const VID: u16 = 0x2808;
pub const PID: u16 = 0x93a9;
pub const PRODUCT: &str = "FocalTech FT9201 Fingerprint Reader";

const EP_IN: u8 = 0x83;
const EP_OUT: u8 = 0x02;
const TIMEOUT: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(20);
const FW_CHUNK: usize = 64;
const IMG_HDR: usize = 2;

const REQ_REG_WRITE_BOOT: u8 = 0x03;
const REQ_BRIDGE_VER: u8 = 0x1a;
const REQ_WAKE: u8 = 0x22;
const REQ_PREPARE: u8 = 0x34;
const REQ_XFER: u8 = 0x35;
const REQ_REG_READ: u8 = 0x3a;
const REQ_REG_WRITE: u8 = 0x3b;
const REQ_RUN_FW: u8 = 0x40;
const REQ_INT_STATUS: u8 = 0x43;
const REQ_BOOT_HOLD: u8 = 0x57;
const REQ_BOOT_EDITION: u8 = 0x60;
const REQ_BOOT_ENTER: u8 = 0x64;
const REQ_BOOT_REG_READ: u8 = 0x68;
const REQ_BOOT_REG_WRITE: u8 = 0x69;

const PREPARE_INIT: u16 = 0x00ff;
const PREPARE_WRITE: u16 = 0x0002;
const PREPARE_READ: u16 = 0x0003;

const REG_CHIP_ID: u8 = 0x20;
const REG_WIDTH: u8 = 0x14;
const REG_HEIGHT: u8 = 0x15;
const REG_FW_VER: u8 = 0x1a;
const REG_STATE: u8 = 0x1d;
const REG_AGC_VER: u8 = 0x3c;
const IMG_ADDR: u16 = 0x3400;
const CHIP_ID: [u8; 2] = [0xa5, 0x5a];

/// Errors that the daemon maps to friendly fprintd status strings.
#[derive(Debug)]
pub enum CaptureError {
    Cancelled,
    Timeout,
    Other(anyhow::Error),
}

impl From<anyhow::Error> for CaptureError {
    fn from(e: anyhow::Error) -> Self {
        CaptureError::Other(e)
    }
}

#[derive(Debug, Clone)]
pub struct SensorInfo {
    pub shape: Shape,
    pub variant: Variant,
    pub firmware_version: u8,
    pub agc_version: u8,
}

#[derive(Debug, Clone)]
pub struct DeviceSummary {
    pub bus: String,
    pub address: String,
    pub product: String,
    pub serial: Option<String>,
}

fn info_summary(info: &nusb::DeviceInfo) -> DeviceSummary {
    DeviceSummary {
        bus: info.busnum().to_string(),
        address: info.device_address().to_string(),
        product: info.product_string().unwrap_or(PRODUCT).to_string(),
        serial: info.serial_number().map(str::to_string),
    }
}

/// List the connected reader, without opening it.
pub fn find() -> Result<Option<nusb::DeviceInfo>> {
    let devices = nusb::list_devices()
        .wait()
        .context("listing USB devices (is /sys/bus/usb available?)")?;
    Ok(devices
        .into_iter()
        .find(|d| d.vendor_id() == VID && d.product_id() == PID))
}

pub fn summary() -> Result<Option<DeviceSummary>> {
    Ok(find()?.as_ref().map(info_summary))
}

pub struct Ft9201 {
    interface: nusb::Interface,
    reader: EndpointRead<Bulk>,
    writer: EndpointWrite<Bulk>,
    last_image: Option<Vec<u8>>,
    /// The first arm after opening needs a quiet settle period before the
    /// low-power finger scan starts; the reference driver sleeps 5 s.
    settled: bool,
    /// The sensor is already armed and ready for the next touch.
    prepared: bool,
    pub info: SensorInfo,
}

impl Ft9201 {
    /// Open and initialise the sensor, selecting the FT9348W (96x96) or
    /// FT9338W (88x88) firmware as appropriate.
    pub fn open() -> Result<Self> {
        let info = find()?
            .context("fingerprint reader 2808:93a9 not found (is it plugged in and powered?)")?;
        let device = info.open().wait().map_err(|e| {
            anyhow::anyhow!(
                "cannot open the fingerprint reader: {e}\n\
                 If this is a permissions problem, run the installer (`sudo ./install.sh`) \
                 to add the udev rule, then log out and back in."
            )
        })?;
        let interface = device
            .claim_interface(0)
            .wait()
            .context("claiming USB interface 0 (is fprintd or another process using it?)")?;

        let mut reader = interface
            .endpoint::<Bulk, In>(EP_IN)
            .context("opening bulk IN endpoint 0x83")?
            .reader(32 * 1024);
        reader.set_read_timeout(TIMEOUT);

        let writer = interface
            .endpoint::<Bulk, Out>(EP_OUT)
            .context("opening bulk OUT endpoint 0x02")?
            .writer(FW_CHUNK);

        let mut sensor = Self {
            interface,
            reader,
            writer,
            last_image: None,
            settled: false,
            prepared: false,
            info: SensorInfo {
                // Replaced during initialisation.
                shape: Shape::FT9348W,
                variant: Variant::Ft9348w,
                firmware_version: 0,
                agc_version: 0,
            },
        };

        sensor.initialize()?;
        Ok(sensor)
    }

    fn ctrl_out(&self, req: u8, value: u16, index: u16) -> Result<()> {
        self.interface
            .control_out(
                ControlOut {
                    control_type: ControlType::Vendor,
                    recipient: Recipient::Device,
                    request: req,
                    value,
                    index,
                    data: &[],
                },
                TIMEOUT,
            )
            .wait()
            .with_context(|| format!("USB control OUT request 0x{req:02x}"))?;
        usb_debug(&format!(
            "out req={req:02x} val={value:04x} idx={index:04x}"
        ));
        Ok(())
    }

    /// Send a request whose STALL is expected (the vendor driver probes 0x6f
    /// on this bridge and ignores the failure).
    fn ctrl_out_tolerate(&self, req: u8, value: u16, index: u16) {
        let _ = self
            .interface
            .control_out(
                ControlOut {
                    control_type: ControlType::Vendor,
                    recipient: Recipient::Device,
                    request: req,
                    value,
                    index,
                    data: &[],
                },
                TIMEOUT,
            )
            .wait();
    }

    fn ctrl_in(&self, req: u8, value: u16, index: u16, len: usize) -> Result<Vec<u8>> {
        let data = self
            .interface
            .control_in(
                ControlIn {
                    control_type: ControlType::Vendor,
                    recipient: Recipient::Device,
                    request: req,
                    value,
                    index,
                    length: len as u16,
                },
                TIMEOUT,
            )
            .wait()
            .with_context(|| format!("USB control IN request 0x{req:02x}"))?;
        if data.len() != len {
            bail!(
                "short control read for 0x{req:02x}: got {} of {len} bytes",
                data.len()
            );
        }
        usb_debug(&format!(
            "in  req={req:02x} val={value:04x} idx={index:04x} len={len} data={}",
            hex(&data)
        ));
        Ok(data)
    }

    fn reg_read(&self, reg: u8, len: usize) -> Result<Vec<u8>> {
        self.ctrl_in(REQ_REG_READ, 0, u16::from(reg), len)
    }

    fn reg_write(&self, reg: u8, value: u8) -> Result<()> {
        self.ctrl_out(REQ_REG_WRITE, u16::from(value), u16::from(reg))
    }

    fn wake(&self) -> Result<()> {
        self.ctrl_out(REQ_WAKE, 0x70, 0x70)?;
        std::thread::sleep(Duration::from_millis(5));
        self.ctrl_out(REQ_WAKE, 0x70, 0x70)
    }

    fn firmware_running(&self) -> Result<bool> {
        self.wake()?;
        Ok(self.reg_read(REG_CHIP_ID, 2)? == CHIP_ID)
    }

    fn read_size(&self) -> Result<(u8, u8)> {
        Ok((
            self.reg_read(REG_WIDTH, 1)?[0],
            self.reg_read(REG_HEIGHT, 1)?[0],
        ))
    }

    fn initialize(&mut self) -> Result<()> {
        // Boot the firmware on every open. This is what both FocalTech's
        // driver and the working reference implementation do; without it the
        // 96x96 scan engine stops detecting fingers after the previous handle
        // is closed.
        match self.try_variant(Variant::Ft9348w) {
            Ok(()) => return Ok(()),
            Err(e) => {
                eprintln!("ofr: FT9348W firmware did not start ({e:#}); trying FT9338W");
            }
        }
        self.try_variant(Variant::Ft9338w)
    }

    fn try_variant(&mut self, variant: Variant) -> Result<()> {
        let firmware = firmware::read(variant)?;
        match variant {
            Variant::Ft9348w => self.download_firmware_9348(&firmware)?,
            Variant::Ft9338w => self.download_firmware_9338(&firmware)?,
        }

        let (w, h) = self.read_size()?;
        let shape = variant.shape();
        if w as usize != shape.w || h as usize != shape.h {
            bail!(
                "{} firmware started but reported {}x{}",
                variant.label(),
                w,
                h
            );
        }
        self.configure(variant)
    }

    fn configure(&mut self, variant: Variant) -> Result<()> {
        if variant == Variant::Ft9338w {
            self.wake()?;
            self.reg_read(0x76, 1)?;
            self.reg_write(0x1e, 0)?;
            self.reg_write(0x1f, 0)?;
            std::thread::sleep(Duration::from_millis(10));
        }

        let firmware_version = self.reg_read(REG_FW_VER, 1)?[0];
        let agc_version = self.reg_read(REG_AGC_VER, 1)?[0];
        let (w, h) = self.read_size()?;

        // Sensor mode setup, values as sent by the vendor driver.
        self.reg_write(0x01, 0x01)?;
        self.reg_write(0x41, 0x0f)?;
        self.reg_write(0x30, 0xbb)?;
        if self.reg_read(0x30, 1)?[0] != 0xbb {
            bail!("sensor mode register readback mismatch");
        }
        if variant == Variant::Ft9348w {
            self.reg_write(0x22, 0x00)?;
            self.reg_write(0x23, 0x0e)?;
        }
        self.reg_read(REG_CHIP_ID, 2)?;

        let shape = variant.shape();
        if w as usize != shape.w || h as usize != shape.h {
            bail!(
                "sensor reported unsupported size {}x{} for {}",
                w,
                h,
                variant.label()
            );
        }

        self.info = SensorInfo {
            shape,
            variant,
            firmware_version,
            agc_version,
        };
        Ok(())
    }

    /// Legacy 88x88 FT9338W download sequence.
    fn download_firmware_9338(&mut self, firmware: &[u8]) -> Result<()> {
        if !crate::firmware::is_valid(Variant::Ft9338w, firmware) {
            bail!("FT9338W firmware is invalid (wrong size or checksum)");
        }
        let mut padded = firmware.to_vec();
        let rem = padded.len() % FW_CHUNK;
        if rem != 0 {
            padded.resize(padded.len() + (FW_CHUNK - rem), 0);
        }

        // Enter boot / download mode.
        self.ctrl_out(REQ_BOOT_ENTER, 0x9001, 0)?;
        let boot = self.ctrl_in(REQ_BOOT_EDITION, 0, 0, 1)?[0];
        self.ctrl_out(REQ_BOOT_HOLD, 0, 0)?;
        std::thread::sleep(Duration::from_millis(12));

        let v = self.ctrl_in(REQ_BOOT_REG_READ, 0, 0xcb, 1)?[0];
        self.ctrl_out(REQ_BOOT_REG_WRITE, u16::from(v), 0xcb)?;
        self.ctrl_out(REQ_BOOT_REG_WRITE, 0x11, 0xfd)?;
        self.ctrl_out(REQ_BOOT_REG_WRITE, 0x11, 0xfe)?;
        self.ctrl_in(REQ_BOOT_REG_READ, 0, 0xfe, 1)?;
        self.wake()?;
        self.reg_read(0x76, 1)?;
        self.reg_write(0x1e, 0)?;
        self.reg_write(0x1f, 0)?;
        std::thread::sleep(Duration::from_millis(10));
        self.ctrl_out(REQ_BOOT_HOLD, 0, 0)?;
        std::thread::sleep(Duration::from_millis(12));
        for (value, reg) in [
            (0xff, 0xc8),
            (0xff, 0xca),
            (0xff, 0xcb),
            (0xbf, 0xb9),
            (0xff, 0xb9),
        ] {
            self.ctrl_out(REQ_REG_WRITE_BOOT, value, reg)?;
        }
        std::thread::sleep(Duration::from_millis(20));

        // Write.
        self.ctrl_out(REQ_PREPARE, PREPARE_INIT, 0)?;
        self.ctrl_out(REQ_PREPARE, PREPARE_WRITE, 0)?;
        let bridge = self.ctrl_in(REQ_BRIDGE_VER, 0, 0, 2)?;
        self.ctrl_out(REQ_XFER, FW_CHUNK as u16, 0)?;

        for chunk in padded.chunks(FW_CHUNK) {
            self.write_bulk(chunk)?;
        }
        std::thread::sleep(Duration::from_millis(5));

        // Read back and verify.
        self.ctrl_out(REQ_PREPARE, PREPARE_INIT, 0)?;
        self.ctrl_out(REQ_PREPARE, PREPARE_READ, 0)?;
        let n = firmware.len() + 2;
        self.ctrl_out(REQ_XFER, n as u16, 0)?;
        let readback = self.read_bulk(n)?;
        if !readback_ok(&padded[..n], &readback) {
            let diff = readback.iter().zip(&padded[..n]).position(|(a, b)| a != b);
            eprintln!(
                "ofr: warning: firmware readback mismatch at byte {diff:?}; starting the firmware anyway"
            );
        }

        // Run.
        std::thread::sleep(Duration::from_millis(150));
        self.ctrl_out(REQ_RUN_FW, 0, 0)?;
        std::thread::sleep(Duration::from_millis(20));
        self.ctrl_out(REQ_RUN_FW, 0, 0)?;
        std::thread::sleep(Duration::from_millis(90));

        for _ in 0..20 {
            if self.firmware_running()? {
                eprintln!(
                    "ofr: sensor firmware loaded (boot 0x{boot:02x}, bridge {})",
                    hex(&bridge)
                );
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        bail!("sensor did not start after FT9338W firmware download")
    }

    /// 96x96 FT9348W download sequence recovered from FocalTech's driver.
    fn download_firmware_9348(&mut self, firmware: &[u8]) -> Result<()> {
        if !crate::firmware::is_valid(Variant::Ft9348w, firmware) {
            bail!("FT9348W firmware is invalid (wrong size or checksum)");
        }
        let mut padded = firmware.to_vec();
        let rem = padded.len() % FW_CHUNK;
        if rem != 0 {
            padded.resize(padded.len() + (FW_CHUNK - rem), 0);
        }

        // The vendor driver probes the newer SIU command first; this bridge
        // stalls it, which is expected.
        self.ctrl_out(REQ_PREPARE, PREPARE_READ, 0)?;
        self.ctrl_out_tolerate(0x6f, 0x0000, 0xff00);
        self.ctrl_out(REQ_PREPARE, PREPARE_READ, 0)?;
        self.ctrl_out_tolerate(0x6f, 0x0020, 0x9180);
        self.ctrl_out(REQ_PREPARE, PREPARE_READ, 0)?;
        self.ctrl_out_tolerate(0x6f, 0x0000, 0xff00);
        self.ctrl_out(REQ_PREPARE, PREPARE_READ, 0)?;
        self.ctrl_out_tolerate(0x6f, 0x0020, 0x9180);
        for _ in 0..4 {
            self.wake()?;
            std::thread::sleep(Duration::from_millis(5));
            self.reg_read(REG_CHIP_ID, 2)?;
        }

        // Vendor bootloader entry.
        self.ctrl_out(REQ_BOOT_ENTER, 0x9001, 0)?;
        std::thread::sleep(Duration::from_millis(20));
        self.ctrl_in(REQ_BOOT_EDITION, 0, 0, 1)?;
        self.ctrl_out(REQ_BOOT_ENTER, 0x0603, 0x00f9)?;
        std::thread::sleep(Duration::from_millis(20));
        self.ctrl_out(REQ_PREPARE, PREPARE_WRITE, 0)?;
        self.ctrl_out(REQ_XFER, 4, 0x85c0)?;
        self.write_bulk(&[0x11, 0xee, 0x02, 0x00])?;
        self.ctrl_out(REQ_REG_WRITE_BOOT, 0x0001, 0x00a4)?;
        self.ctrl_in(0x30, 0, 0x85c0, 2)?;
        self.ctrl_in(0x65, 0, 0x00c8, 1)?;
        self.ctrl_out(0x66, 0x00df, 0x00c8)?;
        self.ctrl_out(0x66, 0x001d, 0x00f1)?;
        self.ctrl_in(0x65, 0, 0x00f4, 1)?;
        self.ctrl_out(0x66, 0x0001, 0x00f4)?;
        self.ctrl_in(0x65, 0, 0x00f3, 1)?;
        self.ctrl_out(0x66, 0x0000, 0x00f4)?;
        self.wake()?;
        self.reg_read(0x76, 1)?;
        self.reg_write(0x1e, 0)?;
        self.reg_write(0x1f, 0)?;
        std::thread::sleep(Duration::from_millis(10));
        self.reg_read(REG_FW_VER, 1)?;
        self.reg_read(REG_AGC_VER, 1)?;
        self.ctrl_out(REQ_BOOT_HOLD, 0, 0)?;
        std::thread::sleep(Duration::from_millis(12));

        self.ctrl_out(REQ_PREPARE, PREPARE_INIT, 0)?;
        self.ctrl_out(REQ_PREPARE, PREPARE_WRITE, 0)?;
        let bridge = self.ctrl_in(REQ_BRIDGE_VER, 0, 0, 2)?;
        self.ctrl_out(REQ_XFER, FW_CHUNK as u16, 0)?;
        for chunk in padded.chunks(FW_CHUNK) {
            self.write_bulk(chunk)?;
        }
        std::thread::sleep(Duration::from_millis(20));
        std::thread::sleep(Duration::from_millis(150));
        self.ctrl_out(REQ_RUN_FW, 0, 0)?;
        std::thread::sleep(Duration::from_millis(20));
        self.ctrl_out(REQ_RUN_FW, 0, 0)?;
        std::thread::sleep(Duration::from_millis(90));

        for _ in 0..40 {
            if self.firmware_running()? {
                eprintln!(
                    "ofr: sensor firmware loaded (FT9348W, bridge {})",
                    hex(&bridge)
                );
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        bail!("sensor did not start after FT9348W firmware download")
    }

    fn write_bulk(&mut self, data: &[u8]) -> Result<()> {
        usb_debug(&format!(
            "bulk out len={} head={}",
            data.len(),
            hex(&data[..data.len().min(8)])
        ));
        self.writer
            .write_all(data)
            .context("sending data over bulk OUT")?;
        self.writer.flush().context("flushing bulk OUT data")
    }

    fn read_bulk(&mut self, len: usize) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; len];
        self.reader
            .read_exact(&mut buf)
            .with_context(|| format!("short bulk IN read ({len} bytes expected)"))?;
        usb_debug(&format!(
            "bulk in  len={len} head={}",
            hex(&buf[..buf.len().min(8)])
        ));
        Ok(buf)
    }

    fn arm(&self) -> Result<()> {
        self.reg_write(0x76, 1)?;
        self.reg_write(0x1f, 1)?;
        self.reg_write(0x1e, 1)?;
        std::thread::sleep(Duration::from_millis(10));
        self.reg_read(REG_STATE, 1)?;
        self.reg_read(REG_CHIP_ID, 2)?;
        Ok(())
    }

    pub fn finger_present(&self) -> Result<bool> {
        Ok(self.ctrl_in(REQ_INT_STATUS, 0, 0, 1)?[0] == 1)
    }

    fn image_ready(&self) -> Result<bool> {
        Ok(self.reg_read(REG_STATE, 1)?[0] == 1)
    }

    fn image_xfer(&self) -> usize {
        self.info.shape.size() + IMG_HDR
    }

    fn read_image(&mut self) -> Result<Option<Vec<u8>>> {
        self.reg_read(REG_CHIP_ID, 2)?;
        self.ctrl_out(REQ_PREPARE, PREPARE_INIT, 0)?;
        self.ctrl_out(REQ_PREPARE, PREPARE_READ, 0)?;
        let size = self.image_xfer();
        self.ctrl_out(REQ_XFER, size as u16, IMG_ADDR)?;
        let data = self.read_bulk(size)?;
        let image = data[IMG_HDR..].to_vec();

        // Re-triggering while the finger is down returns the previous frame.
        if self.last_image.as_deref() == Some(image.as_slice()) {
            return Ok(None);
        }
        self.last_image = Some(image.clone());
        Ok(Some(image))
    }

    /// Arm the scan engine and give the 96x96 firmware time to enter
    /// low-power finger-detect mode. Call this before showing the user a
    /// "touch the reader" prompt.
    pub fn prepare(&mut self) -> Result<()> {
        if self.prepared {
            return Ok(());
        }
        self.arm()?;
        if !self.settled {
            std::thread::sleep(Duration::from_secs(5));
            self.settled = true;
        }
        self.prepared = true;
        Ok(())
    }

    /// Wait for a new finger touch and return a fresh frame.
    ///
    /// Returns `Ok(None)` on timeout and `Err(CaptureError::Cancelled)` when
    /// the caller's cancellation flag is raised.
    pub fn capture(
        &mut self,
        timeout: Duration,
        cancelled: impl Fn() -> bool,
    ) -> std::result::Result<Option<Vec<u8>>, CaptureError> {
        if !self.prepared {
            self.prepare()?;
        }
        self.prepared = false;
        let deadline = Instant::now() + timeout;
        let mut armed = true;
        let mut last_arm = Instant::now();

        loop {
            if cancelled() {
                return Err(CaptureError::Cancelled);
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
            if !armed {
                self.arm()?;
                last_arm = Instant::now();
                armed = true;
            }

            if !self.finger_present()? {
                // A finger that was already present when the sensor armed may
                // not generate an edge. Re-arm periodically (the reference
                // Python implementation does this on every loop).
                if last_arm.elapsed() >= Duration::from_secs(2) {
                    self.arm()?;
                    last_arm = Instant::now();
                }
                std::thread::sleep(POLL);
                continue;
            }

            // Finger detected. The 88x88 firmware sets REG_STATE to 1 when
            // the processed frame is ready. The 96x96 firmware leaves it at
            // 0xa0; FocalTech's driver simply waits ~180 ms and reads.
            if self.info.variant == Variant::Ft9348w {
                std::thread::sleep(Duration::from_millis(180));
            } else {
                let mut ready = false;
                for _ in 0..30 {
                    if cancelled() {
                        return Err(CaptureError::Cancelled);
                    }
                    if self.image_ready()? {
                        ready = true;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                if !ready {
                    // Detection without a processed frame: re-arm and wait again.
                    armed = false;
                    continue;
                }
            }

            if !self.finger_present()? {
                // The finger was lifted before the capture completed; the
                // buffer would be stale/blank.
                armed = false;
                continue;
            }

            if let Some(image) = self.read_image()? {
                return Ok(Some(image));
            }

            // Stale frame while the finger never left the sensor.
            armed = false;
        }
    }

    /// Wait until the finger has been off the sensor for ~600 ms.
    pub fn wait_for_lift(
        &mut self,
        timeout: Duration,
        cancelled: impl Fn() -> bool,
    ) -> std::result::Result<(), CaptureError> {
        let deadline = Instant::now() + timeout;
        self.arm()?;
        let mut quiet_since = Instant::now();

        loop {
            if cancelled() {
                return Err(CaptureError::Cancelled);
            }
            if Instant::now() >= deadline {
                return Ok(());
            }

            if self.finger_present()? {
                self.arm()?;
                quiet_since = Instant::now();
                std::thread::sleep(Duration::from_millis(100));
            } else if quiet_since.elapsed() >= Duration::from_millis(600) {
                return Ok(());
            } else {
                std::thread::sleep(POLL);
            }
        }
    }

    /// Re-arm detection so the sensor is ready for the next touch.
    pub fn rearm(&mut self) -> Result<()> {
        self.arm()
    }
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn usb_debug(msg: &str) {
    if std::env::var_os("OFR_USB_DEBUG").is_some() {
        eprintln!("usb: {msg}");
    }
}

/// Compare the firmware readback with what was written.
///
/// Most units return the bytes unchanged. Some FT9201 bridge revisions return
/// the whole image shifted left by one bit, where the MSB of the next byte is
/// carried into the current byte's LSB. Both forms have been observed on
/// `2808:93a9`, and the definitive success check is the chip ID after `0x40`.
fn readback_ok(expected: &[u8], got: &[u8]) -> bool {
    if expected == got {
        return true;
    }
    if expected.len() != got.len() {
        return false;
    }
    expected.iter().enumerate().all(|(i, &byte)| {
        let next = expected.get(i + 1).copied().unwrap_or(0);
        got[i] == (byte << 1) | (next >> 7)
    })
}

#[cfg(test)]
mod tests {
    use super::readback_ok;

    #[test]
    fn readback_accepts_exact_and_shifted_images() {
        let expected = [0x02u8, 0x32, 0xab, 0x02, 0x34, 0xc9, 0xc2, 0x86];
        assert!(readback_ok(&expected, &expected));

        let mut shifted = [0u8; 8];
        for i in 0..expected.len() {
            let next = expected.get(i + 1).copied().unwrap_or(0);
            shifted[i] = (expected[i] << 1) | (next >> 7);
        }
        assert_eq!(shifted, [0x04, 0x65, 0x56, 0x04, 0x69, 0x93, 0x85, 0x0c]);
        assert!(readback_ok(&expected, &shifted));
        assert!(!readback_ok(&expected, &[0u8; 8]));
    }
}

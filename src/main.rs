// SPDX-License-Identifier: LGPL-2.1-or-later
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};

use openfingerprint::firmware::Variant;
use openfingerprint::matcher::{Shape, coverage};
use openfingerprint::{VERSION, dbus, doctor, firmware, storage, ui, usb};

#[derive(Parser)]
#[command(
    name = "ofr",
    version = VERSION,
    about = "OpenFingerReader — driver and tools for the FocalTech FT9201 (2808:93a9)",
    long_about = "OpenFingerReader makes the cheap FocalTech FT9201 / FT9338W USB fingerprint \
                  reader work on Kubuntu without patching libfprint.\n\n\
                  It provides a native Rust driver, an fprintd-compatible D-Bus daemon, and \
                  enroll/verify commands."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Check the system, the reader, the firmware and the daemon.
    Doctor {
        /// Show searched firmware paths and environment details.
        #[arg(long)]
        verbose: bool,
    },

    /// List fingerprint readers known to the hardware and the daemon.
    Devices {
        /// Exit non-zero unless the daemon reports a usable reader.
        #[arg(long)]
        check: bool,
    },

    /// Open the sensor directly and print its version information.
    Info,

    /// Capture one image from the sensor (useful for debugging).
    Capture {
        /// PNG output path (scaled 4x).
        #[arg(short, long, default_value = "fingerprint.png")]
        out: PathBuf,
        /// Also save the raw 88x88 8-bit image.
        #[arg(long)]
        raw: Option<PathBuf>,
        /// Seconds to wait for a finger.
        #[arg(long, default_value_t = 30)]
        timeout: u64,
    },

    /// Enroll a finger through the daemon (works with PAM/fprintd clients).
    Enroll {
        /// User to enroll the fingerprint for.
        #[arg(short, long)]
        user: Option<String>,
        /// Finger name, e.g. right-index-finger.
        #[arg(short, long, default_value = "right-index-finger")]
        finger: String,
        /// Replace the template if this finger is already enrolled.
        #[arg(long)]
        replace: bool,
    },

    /// Verify a finger through the daemon.
    Verify {
        /// User whose fingerprint should be checked.
        #[arg(short, long)]
        user: Option<String>,
        /// Finger name, or "any".
        #[arg(short, long, default_value = "any")]
        finger: String,
    },

    /// List enrolled fingerprints.
    List {
        /// User whose fingerprints should be listed.
        #[arg(short, long)]
        user: Option<String>,
    },

    /// Delete one or all enrolled fingerprints.
    Delete {
        /// User whose fingerprints should be deleted.
        #[arg(short, long)]
        user: Option<String>,
        /// Single finger to delete.
        #[arg(short, long)]
        finger: Option<String>,
        /// Delete all fingers for the user.
        #[arg(long)]
        all: bool,
        /// Do not ask for confirmation.
        #[arg(short, long)]
        yes: bool,
    },

    /// Sensor firmware utilities.
    Firmware {
        #[command(subcommand)]
        command: FirmwareCommand,
    },

    /// Run the fprintd-compatible D-Bus daemon (usually started by systemd).
    Daemon,
}

#[derive(Subcommand)]
enum FirmwareCommand {
    /// Show where the firmware is searched for and whether it is valid.
    Status,
    /// Extract the firmware from a vendor .deb or libfprint .so file.
    Extract {
        /// Path to the vendor .deb or libfprint shared object.
        path: PathBuf,
        /// Install into /usr/lib/firmware/focaltech (requires root).
        #[arg(long)]
        install: bool,
        /// Directory for the extracted firmware images (default: current directory).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Download the vendor package, verify it, extract the firmware and
    /// optionally install it.
    ExtractVendor {
        /// Install into /usr/lib/firmware/focaltech (requires root).
        #[arg(long)]
        install: bool,
        /// Directory for the extracted firmware images (default: current directory).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Verify and install an existing firmware blob.
    Install {
        /// Path to ft9338_93a9.bin.
        path: PathBuf,
        /// Destination directory or file.
        #[arg(long)]
        dest: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    if let Err(err) = run(cli).await {
        ui::error(&format!("{err:#}"));
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Doctor { verbose } => doctor::run(verbose),

        Command::Devices { check } => devices(check).await,

        Command::Info => info(),

        Command::Capture { out, raw, timeout } => capture(&out, raw.as_deref(), timeout),

        Command::Enroll {
            user,
            finger,
            replace,
        } => {
            let user = dbus::resolve_user(user.as_deref());
            dbus::enroll(&user, &finger, replace).await
        }

        Command::Verify { user, finger } => {
            let user = dbus::resolve_user(user.as_deref());
            dbus::verify(&user, &finger).await
        }

        Command::List { user } => {
            let user = dbus::resolve_user(user.as_deref());
            let fingers = dbus::enrolled(&user).await?;
            if fingers.is_empty() {
                ui::info(&format!("No fingerprints are enrolled for {user}."));
            } else {
                println!("\n{}", ui::bold(&format!("Fingerprints for {user}")));
                for finger in fingers {
                    println!("  {} {}", ui::green("✓"), storage::finger_display(&finger));
                }
                println!();
            }
            Ok(())
        }

        Command::Delete {
            user,
            finger,
            all,
            yes,
        } => {
            let user = dbus::resolve_user(user.as_deref());
            match (finger, all) {
                (Some(finger), false) => dbus::delete(&user, Some(&finger)).await,
                (None, true) => {
                    if !yes && !ui::confirm(&format!("Delete all fingerprints for {user}?"), false)
                    {
                        ui::info("Cancelled.");
                        return Ok(());
                    }
                    dbus::delete(&user, None).await
                }
                (None, false) => bail!("pass --finger NAME or --all"),
                (Some(_), true) => bail!("pass either --finger NAME or --all, not both"),
            }
        }

        Command::Firmware { command } => match command {
            FirmwareCommand::Status => firmware_status(),
            FirmwareCommand::Extract { path, install, out } => {
                firmware_extract(&path, install, out.as_deref())
            }
            FirmwareCommand::ExtractVendor { install, out } => {
                firmware_extract_vendor(install, out.as_deref())
            }
            FirmwareCommand::Install { path, dest } => firmware_install(&path, dest.as_deref()),
        },

        Command::Daemon => openfingerprint::daemon::run().await,
    }
}

async fn devices(check: bool) -> Result<()> {
    println!("\n{}", ui::bold("USB fingerprint readers"));

    match usb::summary()? {
        Some(dev) => {
            ui::success("FocalTech FT9201 / FT9338W found");
            ui::kv("USB ID", "2808:93a9");
            ui::kv("Product", &dev.product);
            ui::kv("Bus / address", &format!("{} / {}", dev.bus, dev.address));
            if let Some(serial) = dev.serial {
                ui::kv("Serial", &serial);
            }
        }
        None => {
            ui::warn("No 2808:93a9 reader connected.");
        }
    }

    let mut daemon_ok = false;
    match dbus::list_devices().await {
        Ok(devices) => {
            println!("\n{}", ui::bold("Daemon devices"));
            if devices.is_empty() {
                ui::warn("The daemon reports no devices.");
            } else {
                daemon_ok = true;
            }
            for (path, name, scan) in devices {
                ui::kv("Object", path.as_str());
                ui::kv("Name", &name);
                ui::kv("Scan type", &scan);
            }
        }
        Err(e) => {
            println!("\n{}", ui::bold("Daemon devices"));
            ui::warn(&format!("{e:#}"));
        }
    }

    println!();
    if check && !daemon_ok {
        bail!(
            "the OpenFingerReader daemon does not report a reader; \
             run `ofr doctor --verbose` and `sudo journalctl -u ofrd`"
        );
    }
    Ok(())
}

fn info() -> Result<()> {
    let summary = usb::summary()?.context("no 2808:93a9 reader connected")?;
    ui::info(&format!(
        "{} on bus {} address {}",
        summary.product, summary.bus, summary.address
    ));

    let sensor = usb::Ft9201::open().context("opening the sensor")?;
    let info = &sensor.info;
    ui::success("Sensor initialised");
    ui::kv("Chip ID", "a5 5a");
    ui::kv("Sensor", info.variant.label());
    ui::kv("Image size", &info.shape.label());
    ui::kv(
        "Firmware version",
        &format!("0x{:02x}", info.firmware_version),
    );
    ui::kv("AGC version", &format!("0x{:02x}", info.agc_version));
    for variant in Variant::ALL {
        if let Some(path) = firmware::find(variant) {
            ui::kv(
                "Firmware file",
                &format!("{}: {}", variant.label(), path.display()),
            );
        }
    }
    Ok(())
}

fn capture(out: &Path, raw: Option<&Path>, timeout_secs: u64) -> Result<()> {
    let mut sensor = usb::Ft9201::open().context("opening the sensor")?;
    ui::info("Arming the sensor (this takes a few seconds)…");
    sensor.prepare().context("arming the sensor")?;
    ui::info(&format!(
        "Place a finger on the reader (waiting up to {timeout_secs}s)…"
    ));
    let spinner = ui::Spinner::start("waiting for a finger");
    let result = sensor.capture(Duration::from_secs(timeout_secs), || false);
    spinner.stop();

    let image = match result {
        Ok(Some(image)) => image,
        Ok(None) => bail!("timed out waiting for a finger"),
        Err(usb::CaptureError::Cancelled) => bail!("cancelled"),
        Err(usb::CaptureError::Timeout) => bail!("timed out waiting for a finger"),
        Err(usb::CaptureError::Other(e)) => return Err(e),
    };

    let shape = sensor.info.shape;
    let cov = coverage(&image, shape);
    let min = image.iter().copied().min().unwrap_or(0);
    let max = image.iter().copied().max().unwrap_or(0);
    let mut unique = image.clone();
    unique.sort_unstable();
    unique.dedup();

    write_png(out, &image, shape)?;
    ui::success(&format!("Saved {}", out.display()));
    if let Some(raw_path) = raw {
        std::fs::write(raw_path, &image)
            .with_context(|| format!("writing {}", raw_path.display()))?;
        ui::success(&format!("Saved {}", raw_path.display()));
    }

    ui::kv(
        "Coverage",
        &format!("{cov:.2} (minimum for enrollment: 0.55)"),
    );
    ui::kv("Pixel range", &format!("{min}..{max}"));
    ui::kv("Unique values", &unique.len().to_string());
    if cov < openfingerprint::MIN_COVERAGE {
        ui::warn("Low coverage — place the finger more centrally and with more pressure.");
    }
    Ok(())
}

fn write_png(path: &Path, image: &[u8], shape: Shape) -> Result<()> {
    let scale = 4usize;
    let width = (shape.w * scale) as u32;
    let height = (shape.h * scale) as u32;
    let mut pixels = vec![0u8; (width * height) as usize];

    for y in 0..shape.h * scale {
        for x in 0..shape.w * scale {
            pixels[y * width as usize + x] = image[(y / scale) * shape.w + (x / scale)];
        }
    }

    let file =
        std::fs::File::create(path).with_context(|| format!("creating {}", path.display()))?;
    let writer = std::io::BufWriter::new(file);
    let mut encoder = png::Encoder::new(writer, width, height);
    encoder.set_color(png::ColorType::Grayscale);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().context("writing PNG header")?;
    writer
        .write_image_data(&pixels)
        .context("writing PNG data")?;
    Ok(())
}

fn firmware_status() -> Result<()> {
    println!("\n{}", ui::bold("Sensor firmware"));
    let mut all_ok = true;
    for variant in Variant::ALL {
        let mut found = false;
        for path in firmware::candidate_paths(variant) {
            let (ok, detail) = match std::fs::read(&path) {
                Ok(data) if firmware::is_valid(variant, &data) => {
                    found = true;
                    (true, "valid".to_string())
                }
                Ok(data) => (
                    false,
                    format!(
                        "invalid: {} bytes, sha256 {}",
                        data.len(),
                        &firmware::sha256_hex(&data)[..16]
                    ),
                ),
                Err(_) => (false, "missing".to_string()),
            };
            ui::check(ok, &path.display().to_string(), &detail);
        }
        if !found {
            ui::check(false, &format!("{} firmware", variant.label()), "missing");
            all_ok = false;
        }
    }
    if all_ok {
        ui::success("Both sensor firmware images are available.");
        Ok(())
    } else {
        bail!("firmware is missing; run `sudo ofr firmware extract-vendor --install`")
    }
}

fn require_root(action: &str) -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("{action} requires root; try `sudo ofr {action}`");
    }
    Ok(())
}

fn firmware_extract(path: &Path, install: bool, out: Option<&Path>) -> Result<()> {
    ui::info(&format!("Reading {}", path.display()));
    let blobs = firmware::extract_all_from_file(path)?;
    finish_firmware(blobs, install, out)
}

fn firmware_extract_vendor(install: bool, out: Option<&Path>) -> Result<()> {
    let tmp = std::env::temp_dir().join(format!("ofr-vendor-{}.deb", std::process::id()));
    ui::info("Downloading FocalTech's driver package (2.3 MB)…");
    firmware::fetch_vendor_deb(&tmp)?;
    ui::success("Vendor package checksum verified");

    let result = firmware::extract_all_from_file(&tmp);
    let _ = std::fs::remove_file(&tmp);
    finish_firmware(result?, install, out)
}

fn finish_firmware(
    blobs: Vec<(Variant, Vec<u8>)>,
    install: bool,
    out: Option<&Path>,
) -> Result<()> {
    if blobs.is_empty() {
        bail!("no firmware images were found");
    }
    for (variant, data) in &blobs {
        if !firmware::is_valid(*variant, data) {
            bail!(
                "extracted {} firmware has the wrong size or checksum",
                variant.label()
            );
        }
        ui::success(&format!(
            "Extracted {} ({} bytes, sha256 {})",
            variant.label(),
            data.len(),
            &firmware::sha256_hex(data)[..16]
        ));
    }

    if install {
        require_root("firmware extract --install")?;
        for (variant, data) in &blobs {
            let path = firmware::install(data, *variant, None)?;
            ui::success(&format!("Installed {}", path.display()));
        }
    } else {
        let dir = out
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        for (variant, data) in &blobs {
            let path = dir.join(variant.file_name());
            std::fs::write(&path, data).with_context(|| format!("writing {}", path.display()))?;
            ui::success(&format!("Saved {}", path.display()));
        }
        ui::info("Install them with `sudo ofr firmware install <file>`.");
    }
    Ok(())
}

fn firmware_install(path: &Path, dest: Option<&Path>) -> Result<()> {
    require_root("firmware install")?;
    let data = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let variant = Variant::ALL
        .iter()
        .copied()
        .find(|variant| firmware::is_valid(*variant, &data))
        .context("file is not a known FT9201 firmware image")?;
    let path = firmware::install(&data, variant, dest)?;
    ui::success(&format!(
        "Installed {} ({})",
        path.display(),
        variant.label()
    ));
    Ok(())
}

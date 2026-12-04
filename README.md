# OpenFingerReader

A native **Rust** driver and fprintd-compatible daemon for the cheap
**FocalTech FT9201 / FT9338W / FT9348W** USB fingerprint reader
(`2808:93a9`), the "Windows Hello" style reader sold under many names.

Both known sensor variants are supported:

| Variant | Image | Firmware |
| --- | --- | --- |
| FT9338W | 88×88 | 14184 bytes |
| FT9348W | 96×96 | 10752 bytes |

The driver boots the firmware on every open and auto-detects the sensor size.

It gives you fingerprint **login, lock screen, `sudo` and polkit** on
**Kubuntu x86-64**, without patching libfprint or installing C/GLib build
dependencies.

```
$ lsusb | grep 2808
Bus 001 Device 049: ID 2808:93a9 Focal-systems.Corp FT9201Fingerprint.
```

```
$ ofr doctor
OpenFingerReader health check
  ✓ Operating system        Kubuntu 26.10 (target: Kubuntu x86-64)
  ✓ Architecture            x86_64
  ✓ Fingerprint reader      2808:93a9 (bus 1, address 49)
  ✓ Device permissions      udev rule installed
  ✓ Sensor firmware         /usr/lib/firmware/focaltech/ft9338_93a9.bin
  ✓ ofrd daemon             active
  ✓ PAM fingerprint login   enabled in common-auth
```

## Why a rewrite?

The existing libfprint patch needs `libcairo2-dev`, `libglib2.0-dev`,
`libgusb-dev`, `libgudev-1.0-dev` and friends. On some Ubuntu releases those
packages cannot be installed at the same time as the installed `libx11-6`
(the `libx11-dev` exact-version dependency fails), which makes `apt` refuse the
whole install before the driver is even built.

OpenFingerReader does not touch libfprint. The USB protocol, the image
matcher, the template storage and the fprintd D-Bus API are all implemented in
Rust. The only system packages needed at runtime are `libpam-fprintd` (for PAM)
and the usual desktop tools. USB access uses pure-Rust [`nusb`][nusb], so there
is no libusb/GLib/cairo development dependency to break `apt`.

## Status

| Feature | Status |
| --- | --- |
| USB protocol (wake, firmware, capture) | ✅ |
| Firmware download + checksum verification | ✅ |
| 88×88 / 96×96 image capture and quality check | ✅ |
| 10-touch enrollment | ✅ |
| Verify / identify | ✅ |
| fprintd-compatible D-Bus service | ✅ |
| `fprintd-enroll`, `fprintd-verify`, KDE Users settings | ✅ |
| PAM login, lock screen, `sudo`, polkit | ✅ |
| Target | Kubuntu / Ubuntu x86-64 |

The matcher is a Rust port of the image-correlation matcher from
[sevir/fingerprint_reader_FocalTech_FT9201][upstream]. It is validated against
the original C implementation: scores agree to ~1e-8.

## Install

### One command

```bash
curl -fsSL https://raw.githubusercontent.com/do4k/OpenFingerReader/main/install.sh | bash
```

### From a checkout

```bash
git clone https://github.com/do4k/OpenFingerReader
cd OpenFingerReader
./install.sh
```

The installer:

1. checks Kubuntu/Ubuntu and x86-64, and installs only the packages it needs
   (`libpam-fprintd`, `usbutils`, `build-essential`, `curl`, `git`);
2. installs Rust via rustup if `cargo` is missing or older than 1.85;
3. builds `ofr` in release mode;
4. installs `/usr/local/bin/ofr`, `ofrd.service`, the D-Bus service file and a
   narrow udev rule for the reader;
5. stops and masks the distribution `fprintd` service (it does not support
   this sensor and would fight for the same D-Bus name);
6. downloads FocalTech's driver package, verifies its SHA-256, extracts the
   sensor firmware and installs it;
7. enables the `pam_fprintd` profile;
8. offers to enroll your right index finger and test it.

Options:

```
--enroll        enroll after install
--no-enroll     skip enrollment
--yes           assume yes
--no-deps       do not install system packages
--uninstall     remove OpenFingerReader
--purge         with --uninstall, remove templates and firmware
--debug         show commands
```

You can also run the installer from a pipe and still get the enrollment
prompt: it reads from `/dev/tty`. Running the script with `sudo` is refused on
purpose; it asks for sudo only for the steps that need root.

## Usage

```bash
ofr doctor                      # health check
ofr devices                     # USB + D-Bus devices
ofr info                        # sensor firmware/AGC versions
ofr capture -o finger.png       # save a 4x debug capture
ofr enroll -f right-index-finger
ofr enroll -f left-thumb --replace
ofr verify                      # any enrolled finger
ofr verify -f right-index-finger
ofr list
ofr delete -f left-thumb
ofr delete --all
ofr firmware status
```

Enrollment captures **10 touches**. Vary the position between touches
(centre, tip, left/right side): the sensor only sees about 5 mm of the finger,
so covering more area during enrollment means fewer rejections later.

`fprintd-enroll`, `fprintd-verify`, `fprintd-list` and KDE's
*System Settings → Users → Fingerprint* also work, because the daemon
implements the normal `net.reactivated.Fprint` API.

## How it works

```
┌──────────────┐   D-Bus net.reactivated.Fprint   ┌──────────────┐
│ pam_fprintd  │ ───────────────────────────────► │     ofrd     │
│ KDE Users    │ ◄─────────────────────────────── │  (root)      │
│ fprintd-*    │        Enroll/Verify signals     │              │
└──────────────┘                                  └──────┬───────┘
                                                         │ USB 2808:93a9
                                                  ┌──────▼───────┐
                                                  │  FT9201 /    │
                                                  │  FT9338W     │
                                                  └──────────────┘
```

* The sensor has **no firmware in flash**. On every power-up the daemon
  downloads the 14184-byte blob into the sensor's RAM, reads it back, and
  starts it.
* Frames are 88×88 or 96×96 8-bit grayscale, depending on the sensor variant.
  Enrollment stores 10 of them per finger in
  `/var/lib/openfingerprint/<user>/<finger>.ofp` (root only, checksummed, with
  the dimensions in the header).
* Verification band-pass filters the probe and the templates (difference of
  Gaussians), divides by the local RMS, then searches ±20° rotation and ±20 px
  translation for the best normalised cross-correlation. The default accept
  threshold is **0.65**; a frame needs **0.55** block coverage.
* The daemon implements fprintd's `Manager`/`Device` interfaces, including
  `Claim`, `Release`, `EnrollStart/Stop`, `VerifyStart/Stop`,
  `ListEnrolledFingers`, deletion and the `EnrollStatus`/`VerifyStatus`/
  `VerifyFingerSelected` signals. It releases a stale claim when the claiming
  client disconnects, which is what `pam_fprintd` relies on after a successful
  login.

### Firmware

The firmware is FocalTech's property and is **not distributed in this
repository**. `install.sh` downloads the vendor's libfprint package, verifies
its SHA-256, extracts **both** firmware images and verifies their own
SHA-256 hashes before installing them. To do it manually:

```bash
sudo ofr firmware extract-vendor --install
```

## Configuration

| Variable | Meaning |
| --- | --- |
| `OFR_THRESHOLD` | Match threshold, default `0.65` (higher = stricter) |
| `FP_FT9338W_THRESHOLD` | Same, for compatibility with the C driver |
| `FP_FOCALTECH_FW_DIR` | Extra firmware directory to search |
| `OFR_STATE_DIR` | Template directory (default `/var/lib/openfingerprint`) |
| `OFR_DEBUG` | Verbose daemon logging |
| `OFR_USER` | Default user for CLI commands |
| `OFR_DBUS_SESSION` | Use the session bus (development/testing) |

To tune the threshold in the daemon:

```bash
sudo systemctl edit ofrd
```

```ini
[Service]
Environment=OFR_THRESHOLD=0.70
```

Then `sudo systemctl restart ofrd`.

## Notes and limitations

* While installed, `ofrd` **replaces the distribution fprintd** so that PAM,
  KDE and the `fprintd-*` tools talk to this driver. Only the FT9201
  (`2808:93a9`, both FT9338W and FT9348W variants) is exposed. If you also use a different fingerprint reader,
  uninstall OpenFingerReader (`./install.sh --uninstall`) before relying on it.
* Enrolling a finger replaces any previous template for that finger only when
  you pass `--replace` (or delete it first).
* The firmware is downloaded again after the sensor loses USB power (boot,
  suspend, docking). This adds about a second to the first action.

## Security

* Templates are enrollment **images**, not vendor templates. They contain
  fingerprint data and are stored root-only in `/var/lib/openfingerprint`
  (mode 0700 directories, 0600 files).
* The matcher is our own; this is not FocalTech's closed algorithm. It was
  designed for convenience login, not high-security identification.
* Use the fingerprint as a convenience for login/unlock. If you need a second
  factor for `sudo` on a sensitive machine, do not rely on it alone.
* Logging in with a fingerprint does **not** unlock the KDE/GNOME keyring,
  because the keyring needs your password. This is a PAM limitation, not a
  driver bug.

## Troubleshooting

**`ofr doctor`**

Start here. It checks the OS, architecture, USB device, udev permissions,
firmware checksum, daemon and PAM profile.

**The reader is not detected**

```bash
lsusb -d 2808:93a9
sudo journalctl -u ofrd -b
```

If `lsusb` shows it but `ofr info` says permission denied, log out and back in
after installation so the udev `uaccess` ACL is applied, or run `ofr doctor`
as root once.

**`apt` refuses to install development packages**

That is one of the reasons this project exists. OpenFingerReader does not need
them. If your apt state is already broken, fix it with:

```bash
sudo apt --fix-broken install
```

**The daemon is not running**

```bash
sudo systemctl start ofrd
sudo journalctl -u ofrd -f
```

**Fingerprint login does not appear**

```bash
sudo pam-auth-update --enable fprintd
```

Check that `/etc/pam.d/common-auth` contains `pam_fprintd.so`. SDDM's PAM
service and KDE's lock screen both include `common-auth`.

**Enrollment keeps saying the finger is not centred**

Place the finger flatter and more centrally, with a little pressure. On the
96×96 FT9348W, keep the finger still for a moment; the firmware boots before
the first touch and the scan is edge-triggered. The
coverage check wants textured ridges in at least 55% of the frame. Dry fingers
sometimes need a light breath.

**Verification rejects too often**

Re-enroll with `--replace`, varying the finger position, or lower the
threshold slightly (e.g. `0.62`) via the service override above.

**Switching back to the distribution fprintd**

```bash
./install.sh --uninstall
```

This restores fprintd's D-Bus service file, unmasks `fprintd.service` and
disables the PAM profile.

## Development

```bash
cargo build --release
cargo test
cargo run --release -- doctor
```

Test the D-Bus service without installing it (no root required for the D-Bus
parts; USB access still needs permissions):

```bash
OFR_STATE_DIR="$PWD/.state" OFR_DBUS_SESSION=1 cargo run -- daemon
# in another terminal, in the same session bus:
OFR_STATE_DIR="$PWD/.state" OFR_DBUS_SESSION=1 cargo run -- list
```

USB access still needs the udev rule (or root), and the firmware must be
available in one of the usual paths or via `FP_FOCALTECH_FW_DIR`.

The matcher can be compared with the original C implementation:

```bash
cargo run --release --example matcher_scores
```

Layout:

```
src/matcher.rs      image preprocessing + correlation matcher
src/usb.rs          FT9201 USB protocol, firmware download, capture
src/firmware.rs     locate/extract/verify the proprietary firmware
src/storage.rs      versioned, checksummed template container
src/daemon.rs       fprintd-compatible D-Bus service + capture workers
src/dbus.rs         D-Bus client used by the CLI
src/doctor.rs       diagnostics
install.sh          one-shot installer / uninstaller
packaging/          systemd unit, D-Bus service file, udev rule
```

## Credits

* [sevir/fingerprint_reader_FocalTech_FT9201][upstream] — reverse-engineered
  protocol and the original C libfprint driver/matcher (LGPL-2.1+), by
  jose@digio.es.
* [libfprint] and [fprintd] — the interfaces and the PAM module this daemon is
  compatible with.
* [nusb] — pure-Rust USB access.
* [zbus] — pure-Rust D-Bus.

## License

Driver, daemon and tools: **LGPL-2.1-or-later**, the same as libfprint and the
upstream port. See [LICENSE](LICENSE).

The sensor firmware remains FocalTech's property and is not part of this
repository or its license.

[upstream]: https://github.com/sevir/fingerprint_reader_FocalTech_FT9201
[libfprint]: https://fprint.freedesktop.org/
[fprintd]: https://fprint.freedesktop.org/
[nusb]: https://github.com/kevinmehall/nusb
[zbus]: https://github.com/dbus2/zbus

// SPDX-License-Identifier: LGPL-2.1-or-later
//! Sensor firmware handling.
//!
//! The FT9338W keeps its firmware in RAM only, so it must be downloaded after
//! every power loss. FocalTech's firmware blob is proprietary and is not
//! redistributed here. It is extracted from the vendor's libfprint build and
//! verified against a fixed SHA-256 before use.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};

pub const FW_NAME: &str = "ft9338_93a9.bin";
pub const FW_SIZE: usize = 14184;
pub const FW_SHA256: &str = "ca4490163a1754639e945da3bd6ecbb4a498138962d611fc825dc129819efc46";

pub const VENDOR_DEB_URL: &str = "https://github.com/ryenyuku/libfprint-ft9201/releases/download/1.94.4_20250219/libfprint-2-2_1.94.4+tod1-0ubuntu1.22.04.2_amd64_20250219.deb";
pub const VENDOR_DEB_SHA256: &str =
    "fe8c5ebb685718075e1fc04f10378c001e149b80c283d2891318a50e0588401a";

/// Search locations, in the same order as the libfprint driver.
pub const SEARCH_DIRS: &[&str] = &[
    "/usr/local/lib/firmware/focaltech",
    "/lib/firmware/focaltech",
    "/usr/lib/firmware/focaltech",
];

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    format!("{:x}", hasher.finalize())
}

pub fn is_valid(data: &[u8]) -> bool {
    data.len() == FW_SIZE && sha256_hex(data) == FW_SHA256
}

/// Candidate firmware paths, honouring `FP_FOCALTECH_FW_DIR` like the C driver.
pub fn candidate_paths() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Ok(dir) = std::env::var("FP_FOCALTECH_FW_DIR") {
        if !dir.is_empty() {
            dirs.push(PathBuf::from(dir));
        }
    }
    dirs.extend(SEARCH_DIRS.iter().map(PathBuf::from));
    dirs.into_iter().map(|d| d.join(FW_NAME)).collect()
}

/// Return the first valid firmware file, ignoring missing or corrupt ones.
pub fn find() -> Option<PathBuf> {
    candidate_paths()
        .into_iter()
        .find(|p| fs::read(p).map(|data| is_valid(&data)).unwrap_or(false))
}

/// Return a valid firmware path or a helpful error.
pub fn require() -> Result<PathBuf> {
    if let Some(path) = find() {
        return Ok(path);
    }

    let mut msg = String::from(
        "Sensor firmware ft9338_93a9.bin was not found or failed its checksum.\n\
         It is extracted from FocalTech's proprietary driver package:\n\n  \
         sudo ofr firmware extract-vendor\n\n\
         Searched:\n",
    );
    for path in candidate_paths() {
        msg.push_str(&format!("  {}\n", path.display()));
    }
    bail!("{msg}");
}

pub fn read() -> Result<Vec<u8>> {
    let path = require()?;
    let data = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
    if !is_valid(&data) {
        bail!("{} is corrupt (checksum mismatch)", path.display());
    }
    Ok(data)
}

/// Extract the firmware blob from a `.deb` or a raw libfprint shared library.
pub fn extract_from_file(path: &Path) -> Result<Vec<u8>> {
    let data = fs::read(path).with_context(|| format!("reading {}", path.display()))?;

    if data.starts_with(b"!<arch>\n") || path.extension().is_some_and(|e| e == "deb") {
        extract_from_deb(path)
    } else {
        find_in_bytes(&data).with_context(|| {
            format!(
                "firmware signature not found in {} (is this the right libfprint?)",
                path.display()
            )
        })
    }
}

fn extract_from_deb(deb: &Path) -> Result<Vec<u8>> {
    let tmp = std::env::temp_dir().join(format!(
        "ofr-fw-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));

    let result = (|| -> Result<Vec<u8>> {
        fs::create_dir_all(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
        let status = Command::new("dpkg-deb")
            .arg("-x")
            .arg(deb)
            .arg(&tmp)
            .status()
            .context("running dpkg-deb (is dpkg installed?)")?;
        if !status.success() {
            bail!("dpkg-deb could not unpack {}", deb.display());
        }

        // Prefer libfprint, but scan every extracted file for the signature.
        let mut files = Vec::new();
        collect_files(&tmp, &mut files)?;
        files.sort_by_key(|p| {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name.starts_with("libfprint") { 0 } else { 1 }
        });

        for file in files {
            let Ok(bytes) = fs::read(&file) else { continue };
            if let Some(fw) = find_in_bytes(&bytes) {
                return Ok(fw);
            }
        }
        bail!(
            "the firmware blob was not found in {} (unknown vendor build?)",
            deb.display()
        )
    })();

    let _ = fs::remove_dir_all(&tmp);
    result
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for entry in fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            collect_files(&path, out)?;
        } else if entry.file_type()?.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

/// Find the firmware inside an arbitrary binary by signature and checksum.
pub fn find_in_bytes(data: &[u8]) -> Option<Vec<u8>> {
    const SIGNATURE: [u8; 8] = [0x02, 0x32, 0xab, 0x02, 0x34, 0xc9, 0xc2, 0x86];
    const KNOWN_OFFSET: usize = 0x1F93A0;

    let mut candidates = vec![KNOWN_OFFSET];
    let mut i = 0usize;
    while let Some(pos) = find_subslice(&data[i..], &SIGNATURE) {
        let pos = i + pos;
        candidates.push(pos);
        i = pos + 1;
    }

    for off in candidates {
        if off + FW_SIZE > data.len() {
            continue;
        }
        let fw = &data[off..off + FW_SIZE];
        if is_valid(fw) {
            return Some(fw.to_vec());
        }
    }
    None
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Write verified firmware to the system firmware directory (requires root).
pub fn install(data: &[u8], dest: Option<&Path>) -> Result<PathBuf> {
    if !is_valid(data) {
        bail!("refusing to install firmware with the wrong size or checksum");
    }

    let dest = match dest {
        Some(p) => p.to_path_buf(),
        None => PathBuf::from(SEARCH_DIRS[2]).join(FW_NAME),
    };
    let dir = dest
        .parent()
        .context("firmware destination has no parent")?;
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    fs::write(&dest, data).with_context(|| format!("writing {}", dest.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o644));
    }

    Ok(dest)
}

/// Download the vendor `.deb` with curl and verify its SHA-256.
pub fn fetch_vendor_deb(dest: &Path) -> Result<()> {
    let status = Command::new("curl")
        .args([
            "--fail",
            "--location",
            "--silent",
            "--show-error",
            "--retry",
            "3",
            "--output",
        ])
        .arg(dest)
        .arg(VENDOR_DEB_URL)
        .status()
        .context("running curl")?;
    if !status.success() {
        bail!("could not download the vendor driver package");
    }

    let data = fs::read(dest).with_context(|| format!("reading {}", dest.display()))?;
    let got = sha256_hex(&data);
    if got != VENDOR_DEB_SHA256 {
        bail!("vendor package checksum mismatch\n  expected {VENDOR_DEB_SHA256}\n  got      {got}");
    }
    Ok(())
}

/// Read at most `len` bytes from a reader (used by firmware tests).
pub fn read_exact_vec(mut reader: impl Read, len: usize) -> std::io::Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    Ok(buf)
}

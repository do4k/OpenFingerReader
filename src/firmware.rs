// SPDX-License-Identifier: LGPL-2.1-or-later
//! Sensor firmware handling.
//!
//! The FT9338W/FT9348W keep their firmware in RAM only, so it must be
//! downloaded after every power loss. FocalTech's firmware blobs are
//! proprietary and are not redistributed here. They are extracted from the
//! vendor's libfprint build and verified against fixed SHA-256 hashes.
//!
//! The vendor `.so` contains two images:
//!   * FT9338W 88x88, 14184 bytes at 0x1F93A0
//!   * FT9348W 96x96, 10752 bytes at 0x1FF540
//!
//! The FT9348W image is tried first; the 88x88 image is the fallback.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};

use crate::matcher::Shape;

pub const VENDOR_DEB_URL: &str = "https://github.com/ryenyuku/libfprint-ft9201/releases/download/1.94.4_20250219/libfprint-2-2_1.94.4+tod1-0ubuntu1.22.04.2_amd64_20250219.deb";
pub const VENDOR_DEB_SHA256: &str =
    "fe8c5ebb685718075e1fc04f10378c001e149b80c283d2891318a50e0588401a";

/// Search locations, in the same order as the libfprint driver.
pub const SEARCH_DIRS: &[&str] = &[
    "/usr/local/lib/firmware/focaltech",
    "/lib/firmware/focaltech",
    "/usr/lib/firmware/focaltech",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Variant {
    Ft9338w,
    Ft9348w,
}

impl Variant {
    /// Most specific/newest first.
    pub const ALL: [Variant; 2] = [Variant::Ft9348w, Variant::Ft9338w];

    pub fn shape(self) -> Shape {
        match self {
            Variant::Ft9338w => Shape::FT9338W,
            Variant::Ft9348w => Shape::FT9348W,
        }
    }

    pub fn file_name(self) -> &'static str {
        match self {
            Variant::Ft9338w => "ft9338_93a9.bin",
            Variant::Ft9348w => "ft9348_93a9.bin",
        }
    }

    pub fn size(self) -> usize {
        match self {
            Variant::Ft9338w => 14184,
            Variant::Ft9348w => 10752,
        }
    }

    pub fn sha256(self) -> &'static str {
        match self {
            Variant::Ft9338w => "ca4490163a1754639e945da3bd6ecbb4a498138962d611fc825dc129819efc46",
            Variant::Ft9348w => "d0311cd3a4f8d1d696f5c261b7e7c52f5a29bd0f2454723d120e4b3f5b27179a",
        }
    }

    pub fn known_offset(self) -> usize {
        match self {
            Variant::Ft9338w => 0x1F93A0,
            Variant::Ft9348w => 0x1FF540,
        }
    }

    pub fn signature(self) -> &'static [u8] {
        match self {
            Variant::Ft9338w => &[0x02, 0x32, 0xab, 0x02, 0x34, 0xc9, 0xc2, 0x86],
            Variant::Ft9348w => &[0x02, 0x00, 0x66, 0x02, 0x27, 0x1f, 0x0b, 0x80],
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Variant::Ft9338w => "FT9338W 88x88",
            Variant::Ft9348w => "FT9348W 96x96",
        }
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    format!("{:x}", hasher.finalize())
}

pub fn is_valid(variant: Variant, data: &[u8]) -> bool {
    data.len() == variant.size() && sha256_hex(data) == variant.sha256()
}

/// Candidate firmware paths for a variant, honouring `FP_FOCALTECH_FW_DIR`.
pub fn candidate_paths(variant: Variant) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Ok(dir) = std::env::var("FP_FOCALTECH_FW_DIR") {
        if !dir.is_empty() {
            dirs.push(PathBuf::from(dir));
        }
    }
    dirs.extend(SEARCH_DIRS.iter().map(PathBuf::from));
    dirs.into_iter()
        .map(|d| d.join(variant.file_name()))
        .collect()
}

/// Return the first valid firmware file for a variant, ignoring missing/corrupt files.
pub fn find(variant: Variant) -> Option<PathBuf> {
    candidate_paths(variant).into_iter().find(|p| {
        fs::read(p)
            .map(|data| is_valid(variant, &data))
            .unwrap_or(false)
    })
}

/// All valid firmware variants that are present.
pub fn find_any() -> Vec<(Variant, PathBuf)> {
    let mut out = Vec::new();
    for variant in Variant::ALL {
        if let Some(path) = find(variant) {
            out.push((variant, path));
        }
    }
    out
}

/// Return a valid firmware path for a variant or a helpful error.
pub fn require(variant: Variant) -> Result<PathBuf> {
    if let Some(path) = find(variant) {
        return Ok(path);
    }

    let mut msg = format!(
        "Sensor firmware {} was not found or failed its checksum.\n\
         It is extracted from FocalTech's proprietary driver package:\n\n  \
         sudo ofr firmware extract-vendor --install\n\n\
         Searched:\n",
        variant.file_name()
    );
    for path in candidate_paths(variant) {
        msg.push_str(&format!("  {}\n", path.display()));
    }
    bail!("{msg}");
}

pub fn read(variant: Variant) -> Result<Vec<u8>> {
    let path = require(variant)?;
    let data = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
    if !is_valid(variant, &data) {
        bail!("{} is corrupt (checksum mismatch)", path.display());
    }
    Ok(data)
}

/// Extract every known firmware image from a `.deb` or a raw libfprint `.so`.
pub fn extract_all_from_file(path: &Path) -> Result<Vec<(Variant, Vec<u8>)>> {
    let data = fs::read(path).with_context(|| format!("reading {}", path.display()))?;

    if data.starts_with(b"!<arch>\n") || path.extension().is_some_and(|e| e == "deb") {
        extract_from_deb(path)
    } else {
        let mut out = Vec::new();
        for variant in Variant::ALL {
            if let Some(blob) = find_in_bytes(&data, variant) {
                out.push((variant, blob));
            }
        }
        if out.is_empty() {
            bail!(
                "no known firmware signature found in {} (is this the right libfprint?)",
                path.display()
            );
        }
        Ok(out)
    }
}

pub fn extract_variant(path: &Path, variant: Variant) -> Result<Vec<u8>> {
    let all = extract_all_from_file(path)?;
    all.into_iter()
        .find(|(v, _)| *v == variant)
        .map(|(_, blob)| blob)
        .with_context(|| {
            format!(
                "{} firmware not found in {}",
                variant.label(),
                path.display()
            )
        })
}

fn extract_from_deb(deb: &Path) -> Result<Vec<(Variant, Vec<u8>)>> {
    let tmp = std::env::temp_dir().join(format!(
        "ofr-fw-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));

    let result = (|| -> Result<Vec<(Variant, Vec<u8>)>> {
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

        let mut files = Vec::new();
        collect_files(&tmp, &mut files)?;
        files.sort_by_key(|p| {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name.starts_with("libfprint") { 0 } else { 1 }
        });

        let mut found: Vec<(Variant, Vec<u8>)> = Vec::new();
        for file in files {
            let Ok(bytes) = fs::read(&file) else { continue };
            for variant in Variant::ALL {
                if found.iter().any(|(v, _)| *v == variant) {
                    continue;
                }
                if let Some(blob) = find_in_bytes(&bytes, variant) {
                    found.push((variant, blob));
                }
            }
        }
        if found.is_empty() {
            bail!(
                "no known firmware images were found in {} (unknown vendor build?)",
                deb.display()
            );
        }
        Ok(found)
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

/// Find a firmware variant inside an arbitrary binary by signature and checksum.
pub fn find_in_bytes(data: &[u8], variant: Variant) -> Option<Vec<u8>> {
    let size = variant.size();
    let signature = variant.signature();
    let mut candidates = vec![variant.known_offset()];
    let mut i = 0usize;
    while let Some(pos) = find_subslice(&data[i..], signature) {
        let pos = i + pos;
        candidates.push(pos);
        i = pos + 1;
    }

    for off in candidates {
        if off + size > data.len() {
            continue;
        }
        let fw = &data[off..off + size];
        if is_valid(variant, fw) {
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
pub fn install(data: &[u8], variant: Variant, dest: Option<&Path>) -> Result<PathBuf> {
    if !is_valid(variant, data) {
        bail!(
            "refusing to install {} firmware with the wrong size or checksum",
            variant.label()
        );
    }

    let dest = match dest {
        Some(p) => p.to_path_buf(),
        None => PathBuf::from(SEARCH_DIRS[2]).join(variant.file_name()),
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

/// Read at most `len` bytes from a reader (used by tests).
pub fn read_exact_vec(mut reader: impl Read, len: usize) -> std::io::Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    Ok(buf)
}

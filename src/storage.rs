// SPDX-License-Identifier: LGPL-2.1-or-later
//! Template storage.
//!
//! The daemon stores the raw enrollment images (10 x 88 x 88 bytes) in a small
//! versioned container. Files live under `/var/lib/openfingerprint` and are
//! only readable by root, matching fprintd's storage model.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};

use crate::matcher::{IMG_H, IMG_SIZE, IMG_W};

const MAGIC: &[u8; 8] = b"OFRPRINT";
const VERSION: u8 = 1;
const HEADER_LEN: usize = 16;

pub const FINGERS: &[&str] = &[
    "left-thumb",
    "left-index-finger",
    "left-middle-finger",
    "left-ring-finger",
    "left-little-finger",
    "right-thumb",
    "right-index-finger",
    "right-middle-finger",
    "right-ring-finger",
    "right-little-finger",
];

pub fn is_finger(name: &str) -> bool {
    FINGERS.contains(&name)
}

pub fn is_finger_or_any(name: &str) -> bool {
    name == "any" || is_finger(name)
}

pub fn finger_display(name: &str) -> String {
    match name {
        "any" => "any finger".to_string(),
        other => other.replace('-', " "),
    }
}

/// Root of the template store. `OFR_STATE_DIR` overrides it for tests and
/// development.
pub fn root() -> PathBuf {
    std::env::var_os("OFR_STATE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/openfingerprint"))
}

fn valid_username(username: &str) -> bool {
    !username.is_empty()
        && username != "."
        && username != ".."
        && !username.contains('/')
        && !username.contains('\0')
}

fn user_dir(username: &str) -> Result<PathBuf> {
    if !valid_username(username) {
        bail!("invalid username {username:?}");
    }
    Ok(root().join(username))
}

fn template_path(username: &str, finger: &str) -> Result<PathBuf> {
    if !is_finger(finger) {
        bail!("invalid finger name {finger:?}");
    }
    Ok(user_dir(username)?.join(format!("{finger}.ofp")))
}

fn ensure_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path).with_context(|| format!("creating {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

pub fn encode(images: &[Vec<u8>]) -> Result<Vec<u8>> {
    if images.is_empty() {
        bail!("template must contain at least one image");
    }
    let mut out = Vec::with_capacity(HEADER_LEN + images.len() * IMG_SIZE + 32);
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.push(IMG_W as u8);
    out.push(IMG_H as u8);
    out.push(images.len() as u8);
    out.extend_from_slice(&[0u8; 4]);

    for image in images {
        if image.len() != IMG_SIZE {
            bail!("template image has the wrong size");
        }
        out.extend_from_slice(image);
    }

    let digest = Sha256::digest(&out);
    out.extend_from_slice(&digest);
    Ok(out)
}

pub fn decode(data: &[u8]) -> Result<Vec<Vec<u8>>> {
    if data.len() < HEADER_LEN + 32 {
        bail!("template file is truncated");
    }
    if &data[..8] != MAGIC {
        bail!("not an OpenFingerReader template");
    }
    if data[8] != VERSION {
        bail!("unsupported template version {}", data[8]);
    }
    if data[9] as usize != IMG_W || data[10] as usize != IMG_H {
        bail!("template image size is not {IMG_W}x{IMG_H}");
    }
    let count = data[11] as usize;
    if count == 0 {
        bail!("template contains no images");
    }

    let body_len = HEADER_LEN + count * IMG_SIZE;
    if data.len() != body_len + 32 {
        bail!("template file has an unexpected size");
    }

    let expected = Sha256::digest(&data[..body_len]);
    if expected[..] != data[body_len..] {
        bail!("template checksum mismatch");
    }

    let mut images = Vec::with_capacity(count);
    for i in 0..count {
        let start = HEADER_LEN + i * IMG_SIZE;
        images.push(data[start..start + IMG_SIZE].to_vec());
    }
    Ok(images)
}

pub fn save(username: &str, finger: &str, images: &[Vec<u8>]) -> Result<PathBuf> {
    ensure_dir(&root())?;
    let dir = user_dir(username)?;
    ensure_dir(&dir)?;
    let path = template_path(username, finger)?;
    let data = encode(images)?;

    let tmp = dir.join(format!(".{finger}.tmp-{}", std::process::id()));
    let mut file = fs::File::create(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
    file.write_all(&data)?;
    file.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &path).with_context(|| format!("installing {}", path.display()))?;
    Ok(path)
}

pub fn load(username: &str, finger: &str) -> Result<Vec<Vec<u8>>> {
    let path = template_path(username, finger)?;
    let data = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
    decode(&data)
}

pub fn exists(username: &str, finger: &str) -> bool {
    template_path(username, finger)
        .map(|p| p.is_file())
        .unwrap_or(false)
}

pub fn list(username: &str) -> Result<Vec<String>> {
    let dir = user_dir(username)?;
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut found = Vec::new();
    for finger in FINGERS {
        if dir.join(format!("{finger}.ofp")).is_file() {
            found.push((*finger).to_string());
        }
    }
    Ok(found)
}

pub fn delete(username: &str, finger: &str) -> Result<()> {
    let path = template_path(username, finger)?;
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("removing {}", path.display())),
    }
}

pub fn delete_all(username: &str) -> Result<usize> {
    let mut n = 0;
    for finger in list(username)? {
        delete(username, &finger)?;
        n += 1;
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn temp_root() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ofr-store-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn round_trip() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = temp_root();
        // SAFETY: ENV_LOCK serialises every test that reads the variable.
        unsafe { std::env::set_var("OFR_STATE_DIR", &dir) };

        let images = vec![vec![7u8; IMG_SIZE], vec![9u8; IMG_SIZE]];
        let path = save("alice", "right-index-finger", &images).unwrap();
        assert!(path.is_file());
        assert_eq!(load("alice", "right-index-finger").unwrap(), images);
        assert_eq!(list("alice").unwrap(), vec!["right-index-finger"]);
        assert!(exists("alice", "right-index-finger"));
        delete("alice", "right-index-finger").unwrap();
        assert!(list("alice").unwrap().is_empty());

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_traversal() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert!(user_dir("../etc").is_err());
        assert!(template_path("root", "../x").is_err());
    }

    #[test]
    fn detects_corruption() {
        let mut data = encode(&[vec![1u8; IMG_SIZE]]).unwrap();
        let last = data.len() - 1;
        data[last] ^= 0xff;
        assert!(decode(&data).is_err());
    }
}

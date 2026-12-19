//! Shipped create-once audit key custody initialization command (roadmap 2k).
//!
//! Reads the custody passphrase exclusively from a private input stream (stdin
//! pipe), never from argv, environment variables, or logs.
use humanymous_runtime::{
    audit::keys::{
        custody::{Custody, Owner},
        open,
    },
    gateway::custody_init::create_custody_once,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read},
    path::Path,
};
use zeroize::Zeroizing;

/// Maximum passphrase length accepted from stdin (bytes, before optional newline).
const MAX_PASSPHRASE_BYTES: usize = 4096;

/// Public receipt emitted after `custody-init` creates `keys.sealed`.
/// Contains only non-secret verification material.
#[derive(Debug, Serialize)]
pub struct CustodyReceipt {
    /// Always `true` when `keys.sealed` was freshly created.
    pub created: bool,
    /// Hex-encoded 32-byte Ed25519 writer verification key.
    pub writer_public_key: String,
}

/// Non-secret custody directory status emitted by `humanymous keys inspect`.
#[derive(Debug, Serialize)]
pub struct CustodyInspection {
    /// Whether `keys.sealed` exists as a regular file.
    pub sealed_present: bool,
    /// SHA-256 hex digest of `keys.sealed`, when present.
    pub sealed_sha256: Option<String>,
    /// Whether an interrupted `keys.pending` rotation artifact exists.
    pub pending_present: bool,
    /// SHA-256 hex digest of `keys.pending`, when present.
    pub pending_sha256: Option<String>,
}

/// Non-secret receipt emitted by `humanymous keys verify-passphrase`.
#[derive(Debug, Serialize)]
pub struct PassphraseVerification {
    /// `true` when `keys.sealed` decrypted and authenticated cleanly.
    pub valid: bool,
    /// Hex-encoded 32-byte Ed25519 writer verification key.
    pub writer_public_key: String,
}

/// Non-secret commitment emitted by `humanymous keys prepare-rotation`.
#[derive(Debug, Serialize)]
pub struct RotationPreparation {
    /// Dual-control approval commitment target for `Action::RotatePassphrase`.
    pub target_commitment: String,
}

/// Read the custody passphrase from a private pipe, trimming at most one
/// trailing `\n` or `\r\n`. Empty or oversized input fails closed.
pub fn read_passphrase(input: impl Read) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    input
        .take((MAX_PASSPHRASE_BYTES + 2) as u64)
        .read_to_end(&mut bytes)?;
    let len = bytes.len();
    if bytes.ends_with(b"\r\n") {
        bytes.truncate(len - 2);
    } else if bytes.ends_with(b"\n") {
        bytes.truncate(len - 1);
    }
    if bytes.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "custody passphrase required on stdin",
        ));
    }
    if bytes.len() > MAX_PASSPHRASE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "custody passphrase exceeds budget",
        ));
    }
    Ok(bytes)
}

/// Create `keys.sealed` once in `directory` for `owner` using the passphrase
/// read from `input`.
pub fn init_custody(
    directory: &Path,
    owner: Owner,
    input: impl Read,
) -> io::Result<CustodyReceipt> {
    let passphrase = read_passphrase(input)?;
    let writer_public = create_custody_once(directory, owner, &passphrase)?;
    Ok(CustodyReceipt {
        created: true,
        writer_public_key: hex::encode(writer_public),
    })
}

fn sha256_file_optional(path: &Path) -> io::Result<Option<String>> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => {
            let file = fs::File::open(path)?;
            let mut bytes = Vec::new();
            file.take(1 << 20).read_to_end(&mut bytes)?;
            Ok(Some(hex::encode(Sha256::digest(&bytes))))
        }
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "custody artifact must be a regular file",
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Inspect a custody directory without secrets or side effects.
pub fn inspect_custody(directory: &Path) -> io::Result<CustodyInspection> {
    let sealed_sha256 = sha256_file_optional(&directory.join("keys.sealed"))?;
    let pending_sha256 = sha256_file_optional(&directory.join("keys.pending"))?;
    Ok(CustodyInspection {
        sealed_present: sealed_sha256.is_some(),
        sealed_sha256,
        pending_present: pending_sha256.is_some(),
        pending_sha256,
    })
}

/// Pair of zeroizing old and new passphrases for key rotation.
pub type PassphrasePair = (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>);

/// Read two newline-separated passphrases (`old\nnew\n`) from a private pipe.
pub fn read_passphrase_pair(input: impl Read) -> io::Result<PassphrasePair> {
    let mut raw = Zeroizing::new(Vec::new());
    input
        .take((MAX_PASSPHRASE_BYTES * 2 + 6) as u64)
        .read_to_end(&mut raw)?;
    let text = std::str::from_utf8(&raw)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "passphrases must be UTF-8"))?;
    let mut lines = text.lines();
    let old = lines.next().unwrap_or("");
    let new = lines.next().unwrap_or("");
    if old.is_empty() || new.is_empty() || lines.next().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected exactly two newline-separated passphrases on stdin",
        ));
    }
    if old.len() > MAX_PASSPHRASE_BYTES || new.len() > MAX_PASSPHRASE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "custody passphrase exceeds budget",
        ));
    }
    Ok((
        Zeroizing::new(old.as_bytes().to_vec()),
        Zeroizing::new(new.as_bytes().to_vec()),
    ))
}

/// Verify that the passphrase read from `input` authenticates `keys.sealed`.
pub fn verify_passphrase(directory: &Path, input: impl Read) -> io::Result<PassphraseVerification> {
    let passphrase = read_passphrase(input)?;
    let sealed = fs::read(directory.join("keys.sealed"))?;
    let material = open(&sealed, &passphrase).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "sealed custody authentication failed",
        )
    })?;
    let writer_public = ed25519_dalek::SigningKey::from_bytes(material.signing_seed())
        .verifying_key()
        .to_bytes();
    Ok(PassphraseVerification {
        valid: true,
        writer_public_key: hex::encode(writer_public),
    })
}

/// Prepare a passphrase rotation candidate and return its deterministic
/// dual-control `target_commitment` without modifying `keys.sealed`.
pub fn prepare_rotation(
    directory: &Path,
    owner: Owner,
    input: impl Read,
) -> io::Result<RotationPreparation> {
    let (old_pass, new_pass) = read_passphrase_pair(input)?;
    let mut custody = Custody::acquire(directory, owner)?;
    let prepared = custody.prepare_rotation(&old_pass, &new_pass)?;
    Ok(RotationPreparation {
        target_commitment: prepared.target().to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::fs;
    #[cfg(unix)]
    use std::path::PathBuf;
    #[cfg(unix)]
    use std::sync::atomic::{AtomicU64, Ordering};

    #[cfg(unix)]
    static COUNTER: AtomicU64 = AtomicU64::new(0);

    #[cfg(unix)]
    struct Scratch(PathBuf);
    #[cfg(unix)]
    impl Scratch {
        fn new() -> Self {
            use std::os::unix::fs::PermissionsExt;
            let base = fs::canonicalize(std::env::temp_dir()).unwrap();
            let path = base.join(format!(
                "humanymous-cli-custody-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }
    }
    #[cfg(unix)]
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn read_passphrase_trims_single_newline_and_refuses_empty_or_oversized() {
        assert_eq!(
            &*read_passphrase(&b"secret-passphrase-123456\n"[..]).unwrap(),
            b"secret-passphrase-123456"
        );
        assert_eq!(
            &*read_passphrase(&b"secret-passphrase-123456\r\n"[..]).unwrap(),
            b"secret-passphrase-123456"
        );
        assert!(read_passphrase(&b""[..]).is_err());
        assert!(read_passphrase(&b"\n"[..]).is_err());
        let oversized = vec![b'a'; MAX_PASSPHRASE_BYTES + 1];
        assert!(read_passphrase(&oversized[..]).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn init_custody_creates_once_and_refuses_existing() {
        use std::os::unix::fs::PermissionsExt;
        let dir = Scratch::new();
        let keys = dir.0.join("keys");
        fs::create_dir(&keys).unwrap();
        fs::set_permissions(&keys, fs::Permissions::from_mode(0o700)).unwrap();
        let pass = b"strong-passphrase-for-cli-custody-init-2026!\n";
        let receipt = init_custody(&keys, Owner::CurrentUser, &pass[..]).unwrap();
        assert!(receipt.created);
        assert_eq!(receipt.writer_public_key.len(), 64);
        assert!(keys.join("keys.sealed").exists());
        assert_eq!(
            init_custody(&keys, Owner::CurrentUser, &pass[..])
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        let inspected = inspect_custody(&keys).unwrap();
        assert!(inspected.sealed_present);
        assert!(!inspected.pending_present);
        assert!(inspected.sealed_sha256.is_some());

        let verified = verify_passphrase(&keys, &pass[..]).unwrap();
        assert!(verified.valid);
        assert_eq!(verified.writer_public_key, receipt.writer_public_key);
        assert!(verify_passphrase(&keys, &b"wrong-passphrase\n"[..]).is_err());

        let pair = b"strong-passphrase-for-cli-custody-init-2026!\nnew-strong-passphrase-2026!\n";
        let prepared = prepare_rotation(&keys, Owner::CurrentUser, &pair[..]).unwrap();
        assert!(!prepared.target_commitment.is_empty());
    }
}

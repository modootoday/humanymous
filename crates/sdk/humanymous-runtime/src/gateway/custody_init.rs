//! Create-once sealed audit key custody initialization (roadmap 2k).
//!
//! Creates `keys.sealed` exactly once inside an already provisioned owner-only
//! directory using the frozen audit-key envelope. Existing, pending, symlinked
//! or permission-widened custody is refused fail-closed.
use crate::audit::keys::{
    KeyMaterial,
    custody::{Custody, Owner},
};
use ed25519_dalek::SigningKey;
use std::{fs, io, path::Path};
use zeroize::Zeroizing;

/// Minimum passphrase length for newly initialized custody (bytes).
pub const MIN_PASSPHRASE_BYTES: usize = 16;
/// Maximum passphrase length accepted by the frozen custody envelope (bytes).
pub const MAX_PASSPHRASE_BYTES: usize = 4096;

/// Create `keys.sealed` once in an already provisioned owner-only `directory`.
///
/// Refuses symlinks, non-directories, permission-widened directories, existing
/// `keys.sealed`, pending `keys.pending`, and passphrases that fail the
/// custody passphrase policy (16..=4096 bytes, no NUL). Returns only the
/// 32-byte Ed25519 writer verifying key.
pub fn create_custody_once(
    directory: &Path,
    owner: Owner,
    passphrase: &[u8],
) -> io::Result<[u8; 32]> {
    if passphrase.len() < MIN_PASSPHRASE_BYTES
        || passphrase.len() > MAX_PASSPHRASE_BYTES
        || passphrase.contains(&0)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "custody passphrase fails policy (require 16..=4096 non-NUL bytes)",
        ));
    }
    let meta = fs::symlink_metadata(directory)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "custody directory must be a real owner-only directory",
        ));
    }
    if path_present(&directory.join("keys.sealed"))? {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "custody already exists; refusing overwrite",
        ));
    }
    if path_present(&directory.join("keys.pending"))? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "pending custody transaction requires explicit recovery",
        ));
    }
    let mut custody = Custody::acquire(directory, owner)?;
    if path_present(&directory.join("keys.sealed"))? {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "custody already exists; refusing overwrite",
        ));
    }
    if path_present(&directory.join("keys.pending"))? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "pending custody transaction requires explicit recovery",
        ));
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    let mut hmac = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut seed[..])
        .map_err(|_| io::Error::other("signing key entropy unavailable"))?;
    getrandom::fill(&mut hmac[..]).map_err(|_| io::Error::other("hmac key entropy unavailable"))?;
    let writer_public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    let (_, durability) = custody.load_or_create(passphrase, || {
        KeyMaterial::new(*seed, hmac.to_vec(), None, None)
    })?;
    if durability.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "custody already exists; refusing overwrite",
        ));
    }
    Ok(writer_public)
}

fn path_present(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::audit::log::{SealedLog, SealedLogOptions, UnlockCredential};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            let base = fs::canonicalize(std::env::temp_dir()).unwrap();
            let path = base.join(format!(
                "humanymous-custody-init-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            }
            Self(path)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const STRONG_PASS: &[u8] = b"strong-passphrase-for-custody-init-test-2026!";

    #[test]
    fn create_once_creates_sealed_custody_and_refuses_existing() {
        let dir = Scratch::new();
        let keys = dir.0.join("keys");
        fs::create_dir(&keys).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&keys, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let public_key = create_custody_once(&keys, Owner::CurrentUser, STRONG_PASS).unwrap();
        assert!(keys.join("keys.sealed").exists());
        assert_ne!(public_key, [0u8; 32]);

        let err = create_custody_once(&keys, Owner::CurrentUser, STRONG_PASS).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
    }

    #[test]
    fn refuses_pending_custody_transaction() {
        let dir = Scratch::new();
        let keys = dir.0.join("keys");
        fs::create_dir(&keys).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&keys, fs::Permissions::from_mode(0o700)).unwrap();
        }
        fs::write(keys.join("keys.pending"), b"pending").unwrap();
        let err = create_custody_once(&keys, Owner::CurrentUser, STRONG_PASS).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(!keys.join("keys.sealed").exists());
    }

    #[test]
    fn refuses_weak_or_empty_passphrase() {
        let dir = Scratch::new();
        let keys = dir.0.join("keys");
        fs::create_dir(&keys).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&keys, fs::Permissions::from_mode(0o700)).unwrap();
        }
        for bad in [&b""[..], &b"short"[..]] {
            assert!(create_custody_once(&keys, Owner::CurrentUser, bad).is_err());
            assert!(!keys.join("keys.sealed").exists());
        }
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinked_and_permission_widened_directory() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = Scratch::new();
        let real = dir.0.join("real");
        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
        let link = dir.0.join("link");
        symlink(&real, &link).unwrap();
        assert!(create_custody_once(&link, Owner::CurrentUser, STRONG_PASS).is_err());
        assert!(!real.join("keys.sealed").exists());

        let wide = dir.0.join("wide");
        fs::create_dir(&wide).unwrap();
        fs::set_permissions(&wide, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(create_custody_once(&wide, Owner::CurrentUser, STRONG_PASS).is_err());
        assert!(!wide.join("keys.sealed").exists());
    }

    #[test]
    fn created_custody_opens_with_sealed_log() {
        let dir = Scratch::new();
        let keys = dir.0.join("keys");
        let wal = dir.0.join("wal");
        fs::create_dir(&keys).unwrap();
        fs::create_dir(&wal).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&keys, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(&wal, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let public_key = create_custody_once(&keys, Owner::CurrentUser, STRONG_PASS).unwrap();
        let mut pass = Zeroizing::new(String::from_utf8(STRONG_PASS.to_vec()).unwrap());
        let options = SealedLogOptions {
            key_directory: keys,
            wal_directory: wal,
            owner: Owner::CurrentUser,
            node_id: "node-1".into(),
            checkpoint_every: 1,
            allow_new_history: true,
            trusted_head: None,
            require_external_witness: false,
        };
        let log = SealedLog::open(&options, UnlockCredential::Utf8(&mut pass), None).unwrap();
        assert_eq!(log.sequence(), 0);
        drop(log);
        assert_ne!(public_key, [0u8; 32]);
    }
}

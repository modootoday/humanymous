//! Shipped create-once audit key custody initialization command (roadmap 2k).
//!
//! Reads the custody passphrase exclusively from a private input stream (stdin
//! pipe), never from argv, environment variables, or logs.
use humanymous_runtime::{audit::keys::custody::Owner, gateway::custody_init::create_custody_once};
use serde::Serialize;
use std::{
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
    }
}

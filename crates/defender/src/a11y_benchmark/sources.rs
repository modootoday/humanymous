//! Fail-closed Tier 1 submodule verification and Tier 2 non-Git archive manifest loader.
//!
//! Mirrors the gitlink integrity contract of `sot:root/ip-reputation` for
//! `third_party/a11y-research/*`.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fmt, fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

/// Repository-relative directory holding pinned Tier 1 accessibility research gitlinks.
pub const SUBMODULE_ROOT: &str = "third_party/a11y-research";
/// Repository-relative path to the Tier 2 checksum-pinned non-Git dataset manifest.
pub const NON_GIT_MANIFEST_PATH: &str = "third_party/a11y-research/non-git-datasets.json";
/// Expected schema version for `non-git-datasets.json`.
pub const NON_GIT_MANIFEST_SCHEMA: &str = "humanymous.a11y-non-git-datasets/1";
/// Maximum archive size read into memory during verification (256 MiB).
pub const MAX_ARCHIVE_BYTES: usize = 256 << 20;

/// Registry specification for one Tier 1 pinned Git submodule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResearchSubmoduleSpec {
    /// Directory name beneath [`SUBMODULE_ROOT`].
    pub name: &'static str,
    /// Upstream Git URL recorded in `.gitmodules`.
    pub repository: &'static str,
    /// Upstream license or terms summary.
    pub license: &'static str,
    /// Benchmark role description.
    pub role: &'static str,
    /// Required relative file that must exist when the submodule is initialized.
    pub sentinel_file: &'static str,
}

impl ResearchSubmoduleSpec {
    /// Repository-relative path of this submodule.
    pub fn submodule_path(&self) -> String {
        format!("{SUBMODULE_ROOT}/{}", self.name)
    }
}

/// Complete registry of Tier 1 pinned accessibility/behavioral research submodules.
pub const RESEARCH_SUBMODULES: &[ResearchSubmoduleSpec] = &[
    ResearchSubmoduleSpec {
        name: "w3c-aria-at",
        repository: "https://github.com/w3c/aria-at.git",
        license: "W3C Document License",
        role: "W3C ARIA-AT APG assistive-technology assertions",
        sentinel_file: "tests/apg/horizontal-slider/data/assertions.csv",
    },
    ResearchSubmoduleSpec {
        name: "w3c-captcha-accessibility",
        repository: "https://github.com/w3c/captcha-accessibility.git",
        license: "W3C Document License",
        role: "W3C APA Inaccessibility of CAPTCHA specification reference",
        sentinel_file: "index.html",
    },
    ResearchSubmoduleSpec {
        name: "balabit-mouse",
        repository: "https://github.com/balabit/Mouse-Dynamics-Challenge.git",
        license: "Public research challenge data (pointer-only, no redistribution)",
        role: "Real human pointer trajectories (Pointer cohort FP benchmark)",
        sentinel_file: "public_labels.csv",
    },
    ResearchSubmoduleSpec {
        name: "balabit-chaoshen-dfl",
        repository: "https://github.com/margitantal68/mouse_dynamics_balabit_chaoshen_dfl.git",
        license: "Public academic research code (pointer-only, no redistribution)",
        role: "Multi-corpus Balabit/ChaoShen/DFL mouse-dynamics evaluation reference",
        sentinel_file: "README.md",
    },
    ResearchSubmoduleSpec {
        name: "ucsf-parkinsons-input",
        repository: "https://github.com/ucsfdigitalhealth/Structured-Parkinson-s-Dataset-from-Keyboard-and-Mouse-Inputs-using-Remote-Assessment-Website.git",
        license: "MIT",
        role: "Real Parkinson's and control remote keyboard/mouse timing (AtypicalMotor and Keyboard cohorts)",
        sentinel_file: "dataset/01_raw_dataset.csv",
    },
    ResearchSubmoduleSpec {
        name: "sapimouse",
        repository: "https://github.com/margitantal68/sapimouse.git",
        license: "Apache-2.0",
        role: "SapiMouse research metadata and windowed delta blocks",
        sentinel_file: "README.md",
    },
    ResearchSubmoduleSpec {
        name: "sapiagent",
        repository: "https://github.com/margitantal68/sapiagent.git",
        license: "Public academic research code (pointer-only, no redistribution)",
        role: "SapiAgent synthetic mouse trajectory endpoint statistics",
        sentinel_file: "statistics/actions_start_stop_1min.csv",
    },
    ResearchSubmoduleSpec {
        name: "delbot-mouse",
        repository: "https://github.com/chrisgdt/DELBOT-Mouse.git",
        license: "MIT",
        role: "Real web-browser human (desktop/trackpad/mobile/VM) vs bot (GAN/NaturalMouseMotion/PyHM/PyNput) mouse trajectories",
        sentinel_file: "python/dataset.tar.gz",
    },
    ResearchSubmoduleSpec {
        name: "becaptcha-mouse",
        repository: "https://github.com/BiDAlab/BeCAPTCHA-Mouse.git",
        license: "Academic research reference (pointer-only, no redistribution)",
        role: "BiDAlab BeCAPTCHA-Mouse neuromotor/GAN human vs bot benchmark metadata",
        sentinel_file: "README.md",
    },
    ResearchSubmoduleSpec {
        name: "humidb",
        repository: "https://github.com/BiDAlab/HuMIdb.git",
        license: "Academic research reference (pointer-only, no redistribution)",
        role: "BiDAlab HuMIdb mobile touchscreen human interaction benchmark metadata",
        sentinel_file: "README.md",
    },
    ResearchSubmoduleSpec {
        name: "switch-access",
        repository: "https://github.com/leifcr/switch_access.git",
        license: "GPL / open-source web switch-scanning module (pointer-only)",
        role: "Web switch-scanning zero-motor assistive navigation reference",
        sentinel_file: "README.md",
    },
    ResearchSubmoduleSpec {
        name: "single-switch-mouse",
        repository: "https://github.com/bobparadiso/SingleSwitchMouseControl.git",
        license: "MIT",
        role: "Single-switch hardware mouse emulator parameters (axis-aligned assistive pointer)",
        sentinel_file: "SingleSwitchMouseControl.ino",
    },
    ResearchSubmoduleSpec {
        name: "guidepup-virtual-screen-reader",
        repository: "https://github.com/guidepup/virtual-screen-reader.git",
        license: "MIT",
        role: "DOM-level virtual screen reader reference harness",
        sentinel_file: "package.json",
    },
    ResearchSubmoduleSpec {
        name: "guidepup",
        repository: "https://github.com/guidepup/guidepup.git",
        license: "MIT",
        role: "Cross-platform VoiceOver and NVDA automation driver reference",
        sentinel_file: "package.json",
    },
    ResearchSubmoduleSpec {
        name: "guidepup-aria-at-tests",
        repository: "https://github.com/guidepup/aria-at-tests.git",
        license: "MIT",
        role: "Automated ARIA-AT screen-reader test runner reference",
        sentinel_file: "package.json",
    },
    ResearchSubmoduleSpec {
        name: "tactual",
        repository: "https://github.com/tactual-dev/tactual.git",
        license: "Apache-2.0",
        role: "Keyboard and accessibility-tree navigation cost measurement reference",
        sentinel_file: "package.json",
    },
    ResearchSubmoduleSpec {
        name: "aalto-136m-keystrokes",
        repository: "https://github.com/aalto-ui/136m-keystrokes.git",
        license: "MIT",
        role: "Aalto 136M Keystrokes typing-test collector and schema reference (requires git core.longpaths=true on Windows)",
        sentinel_file: "README.md",
    },
    ResearchSubmoduleSpec {
        name: "mind2web",
        repository: "https://github.com/OSU-NLP-Group/Mind2Web.git",
        license: "MIT",
        role: "Human-demonstrated real-website task trajectories for T4 comparison",
        sentinel_file: "README.md",
    },
    ResearchSubmoduleSpec {
        name: "webarena",
        repository: "https://github.com/web-arena-x/webarena.git",
        license: "Apache-2.0",
        role: "Reproducible local web environment and AXTree agent benchmark reference (T4 ceiling)",
        sentinel_file: "README.md",
    },
    ResearchSubmoduleSpec {
        name: "osworld",
        repository: "https://github.com/xlang-ai/OSWorld.git",
        license: "Apache-2.0",
        role: "OS and browser human vs agent trajectory benchmark reference (T4 ceiling)",
        sentinel_file: "README.md",
    },
    ResearchSubmoduleSpec {
        name: "windows-agent-arena",
        repository: "https://github.com/microsoft/WindowsAgentArena.git",
        license: "MIT",
        role: "Windows desktop/browser agent benchmark reference (T4 ceiling)",
        sentinel_file: "README.md",
    },
    ResearchSubmoduleSpec {
        name: "workarena",
        repository: "https://github.com/ServiceNow/WorkArena.git",
        license: "Apache-2.0 / ServiceNow research terms",
        role: "Enterprise multi-step web workflow agent benchmark reference (T4 ceiling)",
        sentinel_file: "CITATION.cff",
    },
];

/// Verified Tier 1 submodule checkout metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedSubmodule {
    /// Submodule short name.
    pub name: String,
    /// Repository-relative path.
    pub path: String,
    /// Verified absolute directory on disk.
    pub directory: PathBuf,
    /// Verified 40-character hexadecimal commit matching the superproject gitlink.
    pub commit: String,
}

/// Fail-closed errors returned when verifying Tier 1 submodules or Tier 2 archives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceError {
    /// Submodule directory is missing or has no initialized git checkout.
    SubmoduleNotInitialized {
        /// Submodule path.
        path: String,
    },
    /// Superproject gitlink entry could not be read from `HEAD`.
    SubmoduleGitlinkUnreadable {
        /// Submodule path.
        path: String,
    },
    /// Checked-out commit inside the submodule differs from the pinned gitlink.
    SubmoduleHeadMismatch {
        /// Submodule path.
        path: String,
        /// Pinned gitlink commit.
        expected: String,
        /// Actual checked-out commit.
        actual: String,
    },
    /// Submodule working tree contains local uncommitted modifications.
    SubmoduleDirty {
        /// Submodule path.
        path: String,
    },
    /// Expected sentinel or data file is missing inside the submodule.
    SubmoduleFileMissing {
        /// Submodule path.
        path: String,
        /// Relative file path missing inside the submodule.
        file: String,
    },
    /// Non-Git manifest is missing, unreadable, or violates schema invariants.
    ManifestInvalid(String),
    /// Operator-cached non-Git archive failed read or bounded-size validation.
    ArchiveUnreadable(String),
    /// Operator-cached non-Git archive SHA-256 differs from manifest digest.
    ArchiveSha256Mismatch {
        /// Expected hex SHA-256 digest.
        expected: String,
        /// Actual hex SHA-256 digest.
        actual: String,
    },
}

impl SourceError {
    /// Stable machine-readable refusal reason matching `sot:root/a11y-offline-benchmark`.
    pub const fn reason_code(&self) -> &'static str {
        match self {
            Self::SubmoduleNotInitialized { .. } => "submodule_not_initialized",
            Self::SubmoduleGitlinkUnreadable { .. } => "submodule_gitlink_unreadable",
            Self::SubmoduleHeadMismatch { .. } => "submodule_head_mismatch",
            Self::SubmoduleDirty { .. } => "submodule_dirty",
            Self::SubmoduleFileMissing { .. } => "submodule_file_missing",
            Self::ManifestInvalid(_) => "manifest_invalid",
            Self::ArchiveUnreadable(_) => "archive_unreadable",
            Self::ArchiveSha256Mismatch { .. } => "archive_sha256_mismatch",
        }
    }
}

impl fmt::Display for SourceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SubmoduleNotInitialized { path } => {
                write!(formatter, "submodule_not_initialized: {path}")
            }
            Self::SubmoduleGitlinkUnreadable { path } => {
                write!(formatter, "submodule_gitlink_unreadable: {path}")
            }
            Self::SubmoduleHeadMismatch {
                path,
                expected,
                actual,
            } => write!(
                formatter,
                "submodule_head_mismatch: {path} (expected {expected}, actual {actual})"
            ),
            Self::SubmoduleDirty { path } => write!(formatter, "submodule_dirty: {path}"),
            Self::SubmoduleFileMissing { path, file } => {
                write!(formatter, "submodule_file_missing: {path}/{file}")
            }
            Self::ManifestInvalid(detail) => write!(formatter, "manifest_invalid: {detail}"),
            Self::ArchiveUnreadable(detail) => write!(formatter, "archive_unreadable: {detail}"),
            Self::ArchiveSha256Mismatch { expected, actual } => write!(
                formatter,
                "archive_sha256_mismatch: expected {expected}, actual {actual}"
            ),
        }
    }
}

impl std::error::Error for SourceError {}

/// Tier 2 non-Git dataset manifest (`third_party/a11y-research/non-git-datasets.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NonGitManifest {
    /// Schema version string; must equal [`NON_GIT_MANIFEST_SCHEMA`].
    pub schema: String,
    /// Governing SoT identifier.
    pub canon: String,
    /// Gitignored local cache root for operator downloads.
    pub local_cache_dir: String,
    /// Registered non-Git research datasets.
    pub datasets: Vec<NonGitDatasetEntry>,
}

/// One dataset entry in [`NonGitManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NonGitDatasetEntry {
    /// Stable identifier.
    pub id: String,
    /// Human-readable dataset title.
    pub title: String,
    /// Upstream version or release identifier.
    pub version: String,
    /// Upstream source URL.
    pub url: String,
    /// Upstream license or terms summary.
    pub license: String,
    /// Expected parser format identifier.
    pub format: String,
    /// Applicable benchmark cohorts.
    pub cohorts: Vec<String>,
    /// Relative path beneath `local_cache_dir`.
    pub cache_path: String,
    /// Optional pinned lowercase hex SHA-256 for archive verification.
    pub sha256: Option<String>,
    /// Provenance notes.
    pub notes: String,
}

fn run_git(directory: &Path, args: &[&str]) -> Option<Vec<u8>> {
    let output = Command::new("git")
        .args(args)
        .current_dir(directory)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    output.status.success().then_some(output.stdout)
}

fn is_hex_sha(text: &str) -> bool {
    text.len() == 40
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn checkout_commit(directory: &Path) -> Option<String> {
    if !directory.join(".git").exists() {
        return None;
    }
    let out = run_git(directory, &["rev-parse", "--verify", "HEAD"])?;
    let commit = String::from_utf8(out).ok()?.trim().to_owned();
    is_hex_sha(&commit).then_some(commit)
}

fn superproject_gitlink(repo_root: &Path, submodule_path: &str) -> Option<String> {
    let out = run_git(repo_root, &["ls-tree", "HEAD", "--", submodule_path])?;
    let line = String::from_utf8(out).ok()?;
    let line = line.lines().next()?;
    let (meta, _) = line.split_once('\t')?;
    let mut parts = meta.split_whitespace();
    let mode = parts.next()?;
    let kind = parts.next()?;
    let sha = parts.next()?;
    (mode == "160000" && kind == "commit" && is_hex_sha(sha)).then(|| sha.to_owned())
}

fn superproject_staged_gitlink(repo_root: &Path, submodule_path: &str) -> Option<String> {
    let out = run_git(repo_root, &["ls-files", "--stage", "--", submodule_path])?;
    let line = String::from_utf8(out).ok()?;
    let line = line.lines().next()?;
    let (meta, _) = line.split_once('\t')?;
    let mut parts = meta.split_whitespace();
    let mode = parts.next()?;
    let sha = parts.next()?;
    (mode == "160000" && is_hex_sha(sha)).then(|| sha.to_owned())
}

fn checkout_clean(directory: &Path) -> bool {
    run_git(
        directory,
        &["status", "--porcelain", "--untracked-files=normal"],
    )
    .is_some_and(|out| out.is_empty())
}

/// Fail-closed verification of one Tier 1 pinned submodule under `repo_root`.
pub fn verify_submodule(
    repo_root: &Path,
    spec: &ResearchSubmoduleSpec,
) -> Result<VerifiedSubmodule, SourceError> {
    let rel_path = spec.submodule_path();
    let directory = repo_root.join(&rel_path);
    let Some(commit) = checkout_commit(&directory) else {
        return Err(SourceError::SubmoduleNotInitialized { path: rel_path });
    };
    let expected = superproject_gitlink(repo_root, &rel_path)
        .or_else(|| superproject_staged_gitlink(repo_root, &rel_path))
        .ok_or_else(|| SourceError::SubmoduleGitlinkUnreadable {
            path: rel_path.clone(),
        })?;
    if expected != commit {
        return Err(SourceError::SubmoduleHeadMismatch {
            path: rel_path,
            expected,
            actual: commit,
        });
    }
    if !checkout_clean(&directory) {
        return Err(SourceError::SubmoduleDirty { path: rel_path });
    }
    if !directory.join(spec.sentinel_file).is_file() {
        return Err(SourceError::SubmoduleFileMissing {
            path: rel_path,
            file: spec.sentinel_file.to_owned(),
        });
    }
    Ok(VerifiedSubmodule {
        name: spec.name.to_owned(),
        path: rel_path,
        directory,
        commit,
    })
}

/// Load and validate the Tier 2 non-Git dataset manifest.
pub fn load_non_git_manifest(repo_root: &Path) -> Result<NonGitManifest, SourceError> {
    let path = repo_root.join(NON_GIT_MANIFEST_PATH);
    let bytes = fs::read(&path).map_err(|err| SourceError::ManifestInvalid(err.to_string()))?;
    let manifest: NonGitManifest = serde_json::from_slice(&bytes)
        .map_err(|err| SourceError::ManifestInvalid(err.to_string()))?;
    if manifest.schema != NON_GIT_MANIFEST_SCHEMA {
        return Err(SourceError::ManifestInvalid(format!(
            "unexpected schema {}",
            manifest.schema
        )));
    }
    if manifest.datasets.is_empty() {
        return Err(SourceError::ManifestInvalid(
            "manifest declares zero datasets".to_owned(),
        ));
    }
    for entry in &manifest.datasets {
        if entry.id.trim().is_empty() || entry.url.trim().is_empty() {
            return Err(SourceError::ManifestInvalid(
                "dataset entry missing id or url".to_owned(),
            ));
        }
        if let Some(digest) = &entry.sha256 {
            let valid = digest.len() == 64
                && digest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
            if !valid {
                return Err(SourceError::ManifestInvalid(format!(
                    "invalid sha256 pin for {}",
                    entry.id
                )));
            }
        }
    }
    Ok(manifest)
}

/// Read an operator-cached non-Git file and verify its SHA-256 digest when pinned.
pub fn verify_cached_archive(
    path: &Path,
    expected_sha256: Option<&str>,
) -> Result<Vec<u8>, SourceError> {
    let meta = fs::metadata(path).map_err(|err| SourceError::ArchiveUnreadable(err.to_string()))?;
    if meta.len() as usize > MAX_ARCHIVE_BYTES {
        return Err(SourceError::ArchiveUnreadable(format!(
            "archive exceeds {} bytes",
            MAX_ARCHIVE_BYTES
        )));
    }
    let bytes = fs::read(path).map_err(|err| SourceError::ArchiveUnreadable(err.to_string()))?;
    if let Some(expected) = expected_sha256 {
        let actual = hex::encode(Sha256::digest(&bytes));
        if actual != expected {
            return Err(SourceError::ArchiveSha256Mismatch {
                expected: expected.to_owned(),
                actual,
            });
        }
    }
    Ok(bytes)
}

#![forbid(unsafe_code)]

use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::{
    Component,
    AuthenticatedManifest,
    IntegrityReport,
    IntegrityError,
    MAX_COMPONENTS,
    valid_name,
};

pub const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_TOTAL_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_DEPTH: usize = 16;
pub const MAX_ENTRIES: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskError {
    Io,
    InvalidRoot,
    InvalidName,
    ForbiddenLink,
    UnsupportedType,
    Capacity,
    FileTooLarge,
    TotalTooLarge,
    ChangedDuringRead,
    Integrity(IntegrityError),
}

impl From<io::Error> for DiskError {
    fn from(_: io::Error) -> Self {
        Self::Io
    }
}

fn forbidden_link(meta: &Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;

        const REPARSE_POINT: u32 = 0x400;

        if meta.file_attributes() & REPARSE_POINT != 0 {
            return true;
        }
    }

    false
}

fn checked_metadata(
    path: &Path,
) -> Result<Metadata, DiskError> {

    let meta = fs::symlink_metadata(path)?;

    if forbidden_link(&meta) {
        return Err(DiskError::ForbiddenLink);
    }

    Ok(meta)
}

fn check_root(root: &Path) -> Result<(), DiskError> {
    if !root.is_absolute() {
        return Err(DiskError::InvalidRoot);
    }

    for part in root.components() {
        if matches!(
            part,
            std::path::Component::ParentDir |
            std::path::Component::CurDir
        ) {
            return Err(DiskError::InvalidRoot);
        }
    }

    for ancestor in root.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }

        let meta = checked_metadata(ancestor)?;

        if !meta.is_dir() {
            return Err(DiskError::InvalidRoot);
        }
    }

    Ok(())
}

fn stable_metadata(
    before: &Metadata,
    after: &Metadata,
) -> Result<bool, DiskError> {

    if !before.is_file() || !after.is_file() {
        return Ok(false);
    }

    if forbidden_link(before) || forbidden_link(after) {
        return Ok(false);
    }

    Ok(
        before.len() == after.len()
        && before.modified()? == after.modified()?
    )
}

fn hash_reader<R: Read>(
    mut reader: R,
    limit: u64,
) -> Result<([u8;32],u64),DiskError> {

    let mut buffer = [0u8; 65536];
    let mut hasher = Sha256::new();
    let mut total = 0u64;

    loop {
        let count = reader.read(&mut buffer)?;

        if count == 0 {
            break;
        }

        total = total.checked_add(count as u64)
            .ok_or(DiskError::Capacity)?;

        if total > limit {
            return Err(DiskError::FileTooLarge);
        }

        hasher.update(&buffer[..count]);
    }

    Ok((hasher.finalize().into(),total))
}

fn hash_file(
    path: &Path,
    remaining_budget: u64,
) -> Result<([u8;32],u64),DiskError> {

    let before = checked_metadata(path)?;

    if !before.is_file() {
        return Err(DiskError::UnsupportedType);
    }

    if before.len() > MAX_FILE_BYTES {
        return Err(DiskError::FileTooLarge);
    }

    if before.len() > remaining_budget {
        return Err(DiskError::TotalTooLarge);
    }

    let mut file = File::open(path)?;
    let opened = file.metadata()?;

    if !stable_metadata(&before,&opened)? {
        return Err(DiskError::ChangedDuringRead);
    }

    let limit = MAX_FILE_BYTES.min(remaining_budget);

    let (digest,count) = hash_reader(&mut file,limit)?;

    let after_handle = file.metadata()?;
    let after_path = checked_metadata(path)?;

    if count != before.len()
        || !stable_metadata(&before,&after_handle)?
        || !stable_metadata(&before,&after_path)?
    {
        return Err(DiskError::ChangedDuringRead);
    }

    Ok((digest,count))
}

#[derive(Debug)]
pub struct DiskSnapshot {
    components: Vec<Component>,
    bytes_read: u64,
}

impl DiskSnapshot {
    pub fn components(&self) -> &[Component] {
        &self.components
    }

    pub fn bytes_read(&self) -> u64 {
        self.bytes_read
    }
}

struct Scanner {
    components: Vec<Component>,
    bytes_read: u64,
    entries: usize,
}

impl Scanner {
    fn visit(
        &mut self,
        directory: &Path,
        prefix: &str,
        depth: usize,
    ) -> Result<(),DiskError> {

        if depth > MAX_DEPTH {
            return Err(DiskError::Capacity);
        }

        let before = checked_metadata(directory)?;

        if !before.is_dir() {
            return Err(DiskError::UnsupportedType);
        }

        let mut children: Vec<(String,PathBuf)> = Vec::new();

        for item in fs::read_dir(directory)? {
            let item = item?;

            self.entries = self.entries.checked_add(1)
                .ok_or(DiskError::Capacity)?;

            if self.entries > MAX_ENTRIES {
                return Err(DiskError::Capacity);
            }

            let name = item.file_name()
                .into_string()
                .map_err(|_| DiskError::InvalidName)?;

            let relative = if prefix.is_empty() {
                name
            } else {
                format!("{}/{}",prefix,name)
            };

            if !valid_name(&relative) {
                return Err(DiskError::InvalidName);
            }

            children.push((relative,item.path()));
        }

        children.sort_by(|a,b| a.0.cmp(&b.0));

        for (relative,path) in children {
            let meta = checked_metadata(&path)?;

            if meta.is_dir() {
                self.visit(&path,&relative,depth+1)?;
            } else if meta.is_file() {

                if self.components.len() >= MAX_COMPONENTS {
                    return Err(DiskError::Capacity);
                }

                let remaining = MAX_TOTAL_BYTES
                    .checked_sub(self.bytes_read)
                    .ok_or(DiskError::TotalTooLarge)?;

                let (digest,count) =
                    hash_file(&path,remaining)?;

                self.bytes_read = self.bytes_read
                    .checked_add(count)
                    .ok_or(DiskError::TotalTooLarge)?;

                self.components.push(Component {
                    name: relative,
                    digest,
                });
            } else {
                return Err(DiskError::UnsupportedType);
            }
        }

        let after = checked_metadata(directory)?;

        if !after.is_dir()
            || before.modified()? != after.modified()?
        {
            return Err(DiskError::ChangedDuringRead);
        }

        Ok(())
    }
}

pub fn inspect_disk(
    root: &Path,
) -> Result<DiskSnapshot,DiskError> {

    check_root(root)?;

    let mut scanner = Scanner {
        components: Vec::new(),
        bytes_read: 0,
        entries: 0,
    };

    scanner.visit(root,"",0)?;

    check_root(root)?;

    scanner.components.sort_by(
        |a,b| a.name.cmp(&b.name)
    );

    Ok(DiskSnapshot {
        components: scanner.components,
        bytes_read: scanner.bytes_read,
    })
}

pub fn verify_disk(
    manifest: &AuthenticatedManifest<'_>,
    root: &Path,
) -> Result<IntegrityReport,DiskError> {

    let snapshot = inspect_disk(root)?;

    manifest.inspect(snapshot.components())
        .map_err(DiskError::Integrity)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{digest,Manifest,FindingKind};
    use ed25519_dalek::{Signer,SigningKey};
    use std::sync::atomic::{AtomicU64,Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(
                format!(
                    "novbit_integrity_r2_{}_{}_{}",
                    std::process::id(),
                    std::time::SystemTime::now()
                        .duration_since(
                            std::time::UNIX_EPOCH
                        ).unwrap().as_nanos(),
                    NEXT.fetch_add(1,Ordering::Relaxed)
                )
            );

            fs::create_dir(&root).unwrap();

            Self(root)
        }

        fn put(&self,name: &str,data: &[u8]) {
            fs::write(self.0.join(name),data).unwrap();
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn streaming_sha256() {
        let data = vec![42u8;200000];

        let (hash,count) =
            hash_reader(&data[..],300000).unwrap();

        assert_eq!(hash,digest(&data));
        assert_eq!(count,200000);
    }

    #[test]
    fn streaming_limit() {
        assert_eq!(
            hash_reader(&[42u8;100][..],99),
            Err(DiskError::FileTooLarge)
        );
    }

    #[test]
    fn relative_root_refused() {
        assert!(matches!(
            inspect_disk(Path::new("relative")),
            Err(DiskError::InvalidRoot)
        ));
    }

    #[test]
    fn empty_directory() {
        let fixture = Fixture::new();

        let snapshot =
            inspect_disk(&fixture.0).unwrap();

        assert!(snapshot.components().is_empty());
        assert_eq!(snapshot.bytes_read(),0);
    }

    #[test]
    fn real_file_digest() {
        let fixture = Fixture::new();

        fixture.put("core.bin",b"novbit");

        let snapshot =
            inspect_disk(&fixture.0).unwrap();

        assert_eq!(snapshot.components().len(),1);
        assert_eq!(
            snapshot.components()[0].digest,
            digest(b"novbit")
        );
        assert_eq!(snapshot.bytes_read(),6);
    }

    #[test]
    fn nested_directory() {
        let fixture = Fixture::new();

        fs::create_dir(fixture.0.join("src")).unwrap();

        fixture.put("src/core.rs",b"source");

        let snapshot =
            inspect_disk(&fixture.0).unwrap();

        assert_eq!(
            snapshot.components()[0].name,
            "src/core.rs"
        );
    }

    #[test]
    fn deterministic_order() {
        let fixture = Fixture::new();

        fixture.put("z.bin",b"z");
        fixture.put("a.bin",b"a");

        let snapshot =
            inspect_disk(&fixture.0).unwrap();

        assert_eq!(snapshot.components()[0].name,"a.bin");
        assert_eq!(snapshot.components()[1].name,"z.bin");
    }

    #[test]
    fn invalid_name_refused() {
        let fixture = Fixture::new();

        fixture.put("UPPER.bin",b"data");

        assert!(matches!(
            inspect_disk(&fixture.0),
            Err(DiskError::InvalidName)
        ));
    }

    #[test]
    fn total_budget_refused() {
        let fixture = Fixture::new();

        fixture.put("core.bin",b"1234");

        assert_eq!(
            hash_file(&fixture.0.join("core.bin"),3),
            Err(DiskError::TotalTooLarge)
        );
    }

    #[test]
    fn oversized_file_refused() {
        let fixture = Fixture::new();

        let path = fixture.0.join("large.bin");

        File::create(&path).unwrap()
            .set_len(MAX_FILE_BYTES+1).unwrap();

        assert_eq!(
            hash_file(&path,MAX_TOTAL_BYTES),
            Err(DiskError::FileTooLarge)
        );
    }

    #[test]
    fn authenticated_disk_verification() {
        let fixture = Fixture::new();

        fixture.put("core.bin",b"original");

        let manifest = Manifest::new(
            [31;32],
            1,
            &[Component {
                name: "core.bin".into(),
                digest: digest(b"original"),
            }]
        ).unwrap();

        let key = SigningKey::from_bytes(&[17;32]);

        let signature =
            key.sign(&manifest.signing_bytes()).to_bytes();

        let authenticated = manifest.authenticate(
            &key.verifying_key(),
            [31;32],
            1,
            &signature,
        ).unwrap();

        assert!(
            verify_disk(&authenticated,&fixture.0)
                .unwrap().is_clean()
        );

        fixture.put("core.bin",b"modified");

        let report =
            verify_disk(&authenticated,&fixture.0).unwrap();

        assert_eq!(
            report.findings()[0].kind,
            FindingKind::Modified
        );

        fs::remove_file(
            fixture.0.join("core.bin")
        ).unwrap();

        let report =
            verify_disk(&authenticated,&fixture.0).unwrap();

        assert_eq!(
            report.findings()[0].kind,
            FindingKind::Missing
        );

        fixture.put("core.bin",b"original");
        fixture.put("unknown.bin",b"unknown");

        let report =
            verify_disk(&authenticated,&fixture.0).unwrap();

        assert_eq!(
            report.findings()[0].kind,
            FindingKind::Unknown
        );
    }
}
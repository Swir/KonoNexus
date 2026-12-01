use anyhow::{Context, Result};
use std::{fs, io::Write, path::Path, time::Duration};
use tempfile::{NamedTempFile, TempPath};

pub(crate) fn stage_file(path: &Path, contents: &[u8]) -> Result<TempPath> {
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).with_context(|| format!("failed to create {}", parent.display()))?;
    let mut pending = NamedTempFile::new_in(parent)
        .with_context(|| format!("failed to stage {}", path.display()))?;
    pending
        .write_all(contents)
        .with_context(|| format!("failed to write {}", path.display()))?;
    pending
        .as_file()
        .sync_all()
        .with_context(|| format!("failed to sync {}", path.display()))?;
    Ok(pending.into_temp_path())
}

pub(crate) fn write_atomic(path: &Path, contents: &[u8]) -> Result<()> {
    let mut pending = stage_file(path, contents)?;
    let mut retries = 0;
    loop {
        match pending.persist(path) {
            Ok(()) => return Ok(()),
            Err(error)
                if retries < 20
                    && cfg!(windows)
                    && matches!(error.error.raw_os_error(), Some(5 | 32 | 33)) =>
            {
                // Windows readers can briefly prevent a destination from being replaced.
                pending = error.path;
                retries += 1;
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) => {
                return Err(error.error)
                    .with_context(|| format!("failed to publish {}", path.display()))
            }
        }
    }
}

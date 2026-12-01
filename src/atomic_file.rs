use anyhow::{Context, Result};
use std::{fs, io::Write, path::Path};
#[cfg(windows)]
use std::{
    io,
    time::{Duration, Instant},
};
use tempfile::{NamedTempFile, TempPath};

pub(crate) fn stage_file(path: &Path, contents: &[u8]) -> Result<TempPath> {
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).with_context(|| format!("failed to create {}", parent.display()))?;
    #[cfg(not(windows))]
    let pending = NamedTempFile::new_in(parent);
    // Keep the normal Windows file attributes when publishing by handle.
    #[cfg(windows)]
    let pending: io::Result<NamedTempFile> = tempfile::Builder::new().make_in(parent, |path| {
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(path)
    });
    let mut pending = pending.with_context(|| format!("failed to stage {}", path.display()))?;
    pending
        .write_all(contents)
        .with_context(|| format!("failed to write {}", path.display()))?;
    pending
        .as_file()
        .sync_all()
        .with_context(|| format!("failed to sync {}", path.display()))?;
    Ok(pending.into_temp_path())
}

#[cfg(not(windows))]
pub(crate) fn write_atomic(path: &Path, contents: &[u8]) -> Result<()> {
    stage_file(path, contents)?
        .persist(path)
        .with_context(|| format!("failed to publish {}", path.display()))
}

#[cfg(windows)]
pub(crate) fn write_atomic(path: &Path, contents: &[u8]) -> Result<()> {
    let mut pending = stage_file(path, contents)?;
    let deadline = Instant::now() + Duration::from_millis(1500);
    let mut delay = Duration::from_millis(5);
    loop {
        match replace_windows(&pending, path) {
            Ok(()) => {
                pending.disable_cleanup(true);
                return Ok(());
            }
            Err(error) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() || !retryable_replace_error(path, &error) {
                    return Err(error)
                        .with_context(|| format!("failed to publish {}", path.display()));
                }
                // Competing renames or readers without delete sharing can block
                // replacement. Retry using the same fully written file.
                std::thread::sleep(delay.min(remaining));
                delay = (delay * 2).min(Duration::from_millis(50));
            }
        }
    }
}

#[cfg(windows)]
fn retryable_replace_error(path: &Path, error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(5 | 32 | 33))
        && !fs::symlink_metadata(path)
            .is_ok_and(|metadata| metadata.is_dir() || metadata.permissions().readonly())
}

#[cfg(windows)]
fn replace_windows(source: &Path, dest: &Path) -> io::Result<()> {
    use std::mem::{align_of, offset_of, size_of};
    use std::os::windows::{ffi::OsStrExt, fs::OpenOptionsExt, io::AsRawHandle};
    use windows_sys::Win32::{
        Foundation::{ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED},
        Storage::FileSystem::{
            FileRenameInfoEx, SetFileInformationByHandle, DELETE, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_RENAME_INFO,
        },
        System::WindowsProgramming::{
            FILE_RENAME_FLAG_POSIX_SEMANTICS, FILE_RENAME_FLAG_REPLACE_IF_EXISTS,
        },
    };
    let handle = fs::OpenOptions::new()
        .access_mode(DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(source)?;
    let name: Vec<u16> = std::path::absolute(dest)?
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect();
    if name[..name.len() - 1].contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let offset = offset_of!(FILE_RENAME_INFO, FileName);
    let len = (offset + size_of_val(name.as_slice())).max(size_of::<FILE_RENAME_INFO>());
    let buffer_len = u32::try_from(len).map_err(|_| io::ErrorKind::InvalidInput)?;
    const { assert!(align_of::<usize>() >= align_of::<FILE_RENAME_INFO>()) };
    let mut buffer = vec![0usize; len.div_ceil(size_of::<usize>())];
    let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    // SAFETY: the zeroed native-word buffer is aligned for the header and holds
    // the complete UTF-16 filename including its terminator. The buffer and
    // file handle remain valid for this synchronous API call.
    let result = unsafe {
        (*info).Anonymous.Flags =
            FILE_RENAME_FLAG_REPLACE_IF_EXISTS | FILE_RENAME_FLAG_POSIX_SEMANTICS;
        (*info).FileNameLength = ((name.len() - 1) * 2) as u32;
        let filename = info.cast::<u8>().add(offset).cast::<u16>();
        name.as_ptr().copy_to_nonoverlapping(filename, name.len());
        SetFileInformationByHandle(
            handle.as_raw_handle(),
            FileRenameInfoEx,
            info.cast(),
            buffer_len,
        )
    };
    if result != 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if matches!(
        error.raw_os_error().map(|code| code as u32),
        Some(ERROR_NOT_SUPPORTED | ERROR_INVALID_FUNCTION | ERROR_INVALID_PARAMETER)
    ) {
        drop(handle);
        // Older Windows versions and filesystems can lack extended rename.
        return fs::rename(source, dest);
    }
    Err(error)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::os::windows::fs::OpenOptionsExt;
    use std::sync::mpsc;

    #[test]
    fn replacement_publishes_new_contents_while_shared_reader_finishes_old_file() {
        use std::io::Read;
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_TEMPORARY;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("snapshot.json");
        write_atomic(&path, b"old").unwrap();
        let mut reader = fs::File::open(&path).unwrap();
        write_atomic(&path, b"new").unwrap();
        let mut old = Vec::new();
        reader.read_to_end(&mut old).unwrap();
        assert_eq!(old, b"old");
        assert_eq!(fs::read(&path).unwrap(), b"new");
        assert_eq!(
            fs::metadata(&path).unwrap().file_attributes() & FILE_ATTRIBUTE_TEMPORARY,
            0
        );
    }

    #[test]
    fn replacement_waits_for_reader_to_release_delete_sharing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("snapshot.json");
        fs::write(&path, b"original").unwrap();
        let reader = fs::OpenOptions::new()
            .read(true)
            .share_mode(1) // FILE_SHARE_READ, no FILE_SHARE_DELETE
            .open(&path)
            .unwrap();
        std::thread::scope(|scope| {
            let (finished, result) = mpsc::channel();
            let path = &path;
            scope.spawn(move || finished.send(write_atomic(path, b"updated")).unwrap());
            assert!(matches!(
                result.recv_timeout(Duration::from_millis(400)),
                Err(mpsc::RecvTimeoutError::Timeout)
            ));
            assert_eq!(fs::read(path).unwrap(), b"original");
            drop(reader);
            result.recv().unwrap().unwrap();
        });
        assert_eq!(fs::read(path).unwrap(), b"updated");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}

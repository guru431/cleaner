//! Host file operations for init, backup and master key rotation.
//! Never unlink the service lock. A second process may already have it open.
use super::Obj;
use pyo3::{exceptions::PyValueError, prelude::*};
#[cfg(unix)]
use std::fs::File;
use std::fs::OpenOptions;
use std::path::PathBuf;

pub(super) fn exclusive<T>(
    cfg: &Obj<'_>,
    busy: &'static str,
    run: impl FnOnce() -> PyResult<T>,
) -> PyResult<T> {
    let path: PathBuf = cfg.getattr("db_path")?.extract()?;
    if !path.exists() {
        return Err(PyValueError::new_err(format!(
            "базы нет: {}; сначала выполните init",
            path.display()
        )));
    }
    let mut name = path.into_os_string();
    name.push(".lock");
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(3); // FILE_SHARE_READ | FILE_SHARE_WRITE, no delete sharing
    }
    let lock = options
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(name)?;
    lock.try_lock().map_err(|_| PyValueError::new_err(busy))?;
    let result = run();
    // On Windows closing a handle may release file locks asynchronously.
    lock.unlock()?;
    result
}

pub(super) fn publish(staged: &Obj<'_>, target: &Obj<'_>) -> PyResult<()> {
    // Windows rename fails when the destination exists. POSIX rename would
    // replace it, so create a hard link on the same filesystem instead.
    #[cfg(windows)]
    staged.call_method1("rename", (target,))?;
    #[cfg(not(windows))]
    std::fs::hard_link(staged.extract::<PathBuf>()?, target.extract::<PathBuf>()?)?;
    Ok(())
}

#[cfg(unix)]
fn create(file: &Obj<'_>, _windows_private: &Obj<'_>) -> PyResult<File> {
    use std::os::unix::fs::OpenOptionsExt;
    Ok(OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(file.extract::<PathBuf>()?)?)
}

// Keep os.fsync as the host durability primitive. The same operation is
// used for key files, database creation and the parent directory on Unix.
#[pyfunction]
#[pyo3(signature = (windows_private, path, data, *, durable=false))]
pub(super) fn write_private(
    windows_private: &Obj<'_>,
    path: &Obj<'_>,
    data: &[u8],
    durable: bool,
) -> PyResult<()> {
    let py = path.py();
    let os = py.import("os")?;
    // Only clean up a file after our exclusive create has succeeded.
    #[cfg(windows)]
    let fd = windows_private.call1((path,))?;
    #[cfg(unix)]
    let mut file = create(path, windows_private)?;
    let write = || -> PyResult<()> {
        #[cfg(windows)]
        {
            let handle = match os.call_method1("fdopen", (&fd, "wb")) {
                Ok(handle) => handle,
                Err(err) => {
                    let _ = os.call_method1("close", (&fd,));
                    return Err(err);
                }
            };
            crate::service::managed(handle, |handle| {
                handle.call_method1("write", (data,))?;
                if durable {
                    handle.call_method0("flush")?;
                    os.call_method1("fsync", (fd,))?;
                }
                Ok(())
            })?;
        }
        #[cfg(unix)]
        {
            use std::{io::Write, os::fd::AsRawFd};
            file.write_all(data)?;
            if durable {
                os.call_method1("fsync", (file.as_raw_fd(),))?;
                let parent = File::open(path.getattr("parent")?.extract::<PathBuf>()?)?;
                os.call_method1("fsync", (parent.as_raw_fd(),))?;
            }
            drop(file);
        }
        Ok(())
    };
    if let Err(err) = write() {
        let _ = path.call_method0("unlink");
        return Err(err);
    }
    Ok(())
}

#[pyfunction]
pub(super) fn cli_secret(py: Python<'_>, path: Option<PathBuf>, prompt: &str) -> PyResult<String> {
    if let Some(path) = path.filter(|p| !p.as_os_str().is_empty()) {
        let text = py.detach(|| std::fs::read_to_string(path))?;
        let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
        return Ok(text
            .split([
                '\n', '\r', '\x0b', '\x0c', '\x1c', '\x1d', '\x1e', '\u{85}', '\u{2028}',
                '\u{2029}',
            ])
            .next()
            .unwrap_or_default()
            .into());
    }
    let ask = py.import("getpass")?.getattr("getpass")?;
    let first = ask.call1((prompt,))?;
    if first.ne(ask.call1(("Ещё раз: ",))?)? {
        return Err(PyValueError::new_err("пароли не совпадают"));
    }
    first.extract()
}

//! Shared build and evaluation source identity. The extension's own build
//! stamp is computed before loading it, then included as a separate field.
use pyo3::prelude::*;
use sha2::{Digest, Sha256};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

fn collect(root: &Path, dir: &Path, paths: &mut Vec<(String, PathBuf)>) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_name() == "__pycache__" || (dir == root && entry.file_name() == "_native") {
            continue;
        }
        if entry.file_type()?.is_dir() {
            collect(root, &path, paths)?;
        } else if path.is_file() {
            let name = path
                .strip_prefix(root)
                .expect("path under root")
                .to_str()
                .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
            paths.push((name.replace(std::path::MAIN_SEPARATOR, "/"), path));
        }
    }
    Ok(())
}

fn fingerprint(root: &Path, subdirs: &[String], stamp: Option<&str>) -> io::Result<(String, f64)> {
    let mut files = vec![];
    if subdirs.is_empty() {
        collect(root, root, &mut files)?;
    } else {
        for dir in subdirs {
            let path = root.join(dir);
            if path.is_dir() {
                collect(root, &path, &mut files)?;
            }
        }
    }
    files.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let mut sha = Sha256::new();
    if let Some(stamp) = stamp {
        sha.update(b"rust\0");
        sha.update(stamp);
        sha.update([0]);
    }
    let mut newest = UNIX_EPOCH;
    for (name, path) in files {
        sha.update(name);
        sha.update([0]);
        let bytes = fs::read(&path)?;
        let mut start = 0;
        for (i, pair) in bytes.windows(2).enumerate() {
            if pair == b"\r\n" {
                sha.update(&bytes[start..i]);
                start = i + 1;
            }
        }
        sha.update(&bytes[start..]);
        sha.update([0]);
        newest = newest.max(fs::metadata(path)?.modified()?);
    }
    Ok((
        format!("{:x}", sha.finalize()),
        newest
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64(),
    ))
}

#[pyfunction]
fn source_fingerprint(
    py: Python<'_>,
    root: PathBuf,
    subdirs: Vec<String>,
    stamp: Option<String>,
) -> PyResult<(String, f64)> {
    Ok(py.detach(|| fingerprint(&root, &subdirs, stamp.as_deref()))?)
}
pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(source_fingerprint, m)?)
}

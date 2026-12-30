//! Offline verification of the pinned Cleaner model distributions.
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::Read,
    path::Path,
};

const MANIFEST: &str = ".cleaner-manifest.json";
const LINK: &str = "Ссылки в каталоге модели запрещены";
const IO: &str = "не удалось прочитать файл модели";
const DAMAGED: &str = "нет манифеста или он повреждён";

#[derive(Deserialize)]
pub struct Spec {
    pub directory: String,
    source: String,
    revision: String,
    required: Vec<String>,
    hashes: Vec<String>,
}

#[derive(Deserialize)]
struct Manifest {
    source: String,
    revision: String,
    files: BTreeMap<String, String>,
}

pub fn specs() -> Vec<Spec> {
    serde_json::from_str(include_str!("../../cleaner/data/model-specs.json")).expect("model specs")
}

fn metadata(path: &Path) -> Result<fs::Metadata, &'static str> {
    let stat = fs::symlink_metadata(path).map_err(|_| IO)?;
    if stat.is_symlink() {
        return Err(LINK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // Reject NTFS junctions and other reparse points as well.
        if stat.file_attributes() & 0x400 != 0 {
            return Err(LINK);
        }
    }
    Ok(stat)
}

pub fn hash_file(path: &Path) -> Result<String, &'static str> {
    if !metadata(path)?.is_file() {
        return Err(IO);
    }
    let mut file = File::open(path).map_err(|_| IO)?;
    let mut digest = Sha256::new();
    let mut buffer = vec![0; 1 << 20];
    loop {
        let size = file.read(&mut buffer).map_err(|_| IO)?;
        if size == 0 {
            break;
        }
        digest.update(&buffer[..size]);
    }
    Ok(format!("{:x}", digest.finalize()))
}

fn files(root: &Path) -> Result<BTreeMap<String, String>, &'static str> {
    let mut result = BTreeMap::new();
    let mut todo = vec![root.to_owned()];
    while let Some(dir) = todo.pop() {
        let entries = fs::read_dir(dir).map_err(|_| IO)?;
        for entry in entries {
            let path = entry.map_err(|_| IO)?.path();
            let stat = metadata(&path)?;
            if stat.is_dir() {
                todo.push(path);
            } else if !stat.is_file() {
                return Err(IO);
            } else if path.file_name().is_some_and(|name| name != MANIFEST) {
                let name = path
                    .strip_prefix(root)
                    .map_err(|_| IO)?
                    .to_str()
                    .ok_or(IO)?;
                result.insert(
                    name.replace(std::path::MAIN_SEPARATOR, "/"),
                    hash_file(&path)?,
                );
            }
        }
    }
    Ok(result)
}

pub fn verify(models: &Path, spec: &Spec) -> Result<(), String> {
    let root = models.join(&spec.directory);
    match metadata(&root) {
        Err(LINK) => return Err(LINK.into()),
        Ok(stat) if stat.is_dir() => (),
        _ => return Err("нет каталога: выполните models download".into()),
    }
    let path = root.join(MANIFEST);
    let meta = metadata(&path).map_err(|err| if err == LINK { LINK } else { DAMAGED })?;
    if !meta.is_file() || meta.len() > 1 << 20 {
        return Err(DAMAGED.into());
    }
    let manifest: Manifest =
        serde_json::from_reader(File::open(&path).map_err(|_| DAMAGED)?).map_err(|_| DAMAGED)?;
    let expected = manifest.files;
    if expected.is_empty() || manifest.source != spec.source || manifest.revision != spec.revision {
        return Err("неверный источник, ревизия или состав модели".into());
    }
    if spec
        .required
        .iter()
        .any(|name| !expected.contains_key(name))
    {
        return Err("в манифесте нет обязательного файла".into());
    }
    // Approved distributions have ASCII filenames. Never open a path taken
    // from a manifest, even one whose entries look like valid digests.
    let encoded = serde_json::to_vec(&expected).map_err(|_| DAMAGED)?;
    let digest = format!("{:x}", Sha256::digest(&encoded));
    if !spec.hashes.contains(&digest) {
        return Err("контрольные суммы не совпадают с закреплёнными".into());
    }
    let actual = files(&root)?;
    let mut errors = Vec::new();
    for (key, value) in &expected {
        if actual.get(key).is_some_and(|v| v != value) {
            errors.push(format!("изменён файл {key}"));
        }
    }
    for key in expected.keys().filter(|k| !actual.contains_key(*k)) {
        errors.push(format!("нет файла {key}"));
    }
    if actual.keys().any(|k| !expected.contains_key(k)) {
        errors.push("лишние файлы модели".into());
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

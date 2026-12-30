//! Commands already independent of the Python host.
use cleaner_core::{models, settings};
use std::{env, fs, path::PathBuf, process::ExitCode};

const USAGE: &str = "cleaner [--config FILE] models verify [--only rubert-base-pii-ner|gliner-pii-base-v1.0|docling]";

fn run() -> Result<bool, String> {
    let mut args = env::args_os().skip(1).peekable();
    if args.peek().is_some_and(|s| s == "--help" || s == "-h") {
        println!("{USAGE}");
        return Ok(true);
    }
    let config = if args.peek().is_some_and(|s| s == "--config") {
        args.next();
        Some(args.next().ok_or(USAGE)?)
    } else {
        env::var_os("CLEANER_CONFIG").filter(|s| !s.is_empty())
    };
    if !args.next().is_some_and(|s| s == "models") || !args.next().is_some_and(|s| s == "verify") {
        return Err(USAGE.into());
    }
    let specs = models::specs();
    let only = match args.next() {
        None => None,
        Some(s) if s == "--only" => Some(
            args.next()
                .and_then(|s| s.into_string().ok())
                .ok_or(USAGE)?,
        ),
        _ => return Err(USAGE.into()),
    };
    if args.next().is_some()
        || only
            .as_ref()
            .is_some_and(|name| !specs.iter().any(|s| s.directory == *name))
    {
        return Err(USAGE.into());
    }
    let toml = if let Some(path) = config {
        fs::read_to_string(path).map_err(|_| "не удалось прочитать cleaner.toml")?
    } else {
        String::new()
    };
    let dir = PathBuf::from(settings::parse(&toml)?.models_dir);
    let mut success = true;
    for spec in specs
        .iter()
        .filter(|s| only.as_ref().is_none_or(|name| s.directory == *name))
    {
        let status = models::verify(&dir, spec);
        success &= status.is_ok();
        println!(
            "{}: {}",
            spec.directory,
            status.err().as_deref().unwrap_or("OK")
        );
    }
    Ok(success)
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(2)
        }
    }
}

//! Operations which depend on protected host files. The host keeps its
//! platform ACL, fsync and process lock implementations, as well as the
//! SQLite and model adapters. CLI contexts always propagate errors.
use super::Obj;
use crate::service::fields;
use pyo3::{
    exceptions::{PyFileExistsError, PyOSError, PyValueError},
    prelude::*,
    types::{PyBytes, PyDict},
};

fn managed<'py, T>(context: Obj<'py>, run: impl FnOnce(Obj<'py>) -> PyResult<T>) -> PyResult<T> {
    let py = context.py();
    let resource = context.call_method0("__enter__")?;
    let result = run(resource);
    match &result {
        Ok(_) => context.call_method1("__exit__", (py.None(), py.None(), py.None()))?,
        Err(e) => {
            context.call_method1("__exit__", (e.get_type(py), e.value(py), e.traceback(py)))?
        }
    };
    result
}

fn print(py: Python<'_>, message: &str, error: bool) -> PyResult<()> {
    let options = PyDict::new(py);
    if error {
        options.set_item("file", py.import("sys")?.getattr("stderr")?)?;
        options.set_item("flush", true)?;
    }
    py.import("builtins")?
        .call_method("print", (message,), Some(&options))?;
    Ok(())
}

fn exists(path: &Obj<'_>) -> PyResult<bool> {
    Ok(
        path.call_method0("exists")?.is_truthy()?
            || path.call_method0("is_symlink")?.is_truthy()?,
    )
}

fn sidecars<'py>(path: &Obj<'py>) -> PyResult<Vec<Obj<'py>>> {
    let factory = path.py().import("pathlib")?.getattr("Path")?;
    ["-wal", "-shm", "-journal"]
        .into_iter()
        .map(|suffix| factory.call1((format!("{path}{suffix}"),)))
        .collect()
}

fn has_journal(files: &[Obj<'_>]) -> PyResult<bool> {
    for file in files {
        if exists(file)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn write_env(cli: &Obj<'_>, file: &Obj<'_>, key: &Obj<'_>) -> PyResult<()> {
    let py = cli.py();
    let line = cli.getattr("crypto")?.call_method1("key_line", (key,))?;
    let bytes = line
        .call_method1("__add__", ("\n",))?
        .call_method1("encode", ("ascii",))?;
    cli.call_method(
        "_write_private",
        (file, bytes),
        Some(&fields!(py, "durable" => true)),
    )?;
    Ok(())
}

#[pyfunction]
fn init_command(cli: &Obj<'_>, args: &Obj<'_>) -> PyResult<i32> {
    let py = cli.py();
    let cfg = cli.call_method1("_config", (args,))?;
    let db = cfg.getattr("db_path")?;
    let env = cli.call_method1("Path", (args.getattr("env_file")?,))?;
    if db.call_method0("exists")?.is_truthy()? {
        return Err(PyValueError::new_err(format!("база уже есть: {db}")));
    }
    if env.call_method0("exists")?.is_truthy()? {
        return Err(PyValueError::new_err(format!("файл ключа уже есть: {env}")));
    }
    let auth = cli.getattr("auth")?;
    let login = auth.call_method1("local_login", (args.getattr("admin")?,))?;
    let password = cli.call_method1(
        "_secret",
        (
            args.getattr("password_file")?,
            format!("Пароль администратора {login}: "),
        ),
    )?;
    let hash = auth.call_method1("hash_password", (password,))?;
    cfg.getattr("data_dir")?.call_method(
        "mkdir",
        (),
        Some(&fields!(py, "mode" => 0o700, "parents" => true, "exist_ok" => true)),
    )?;
    let key = cli.getattr("crypto")?.call_method0("new_key")?;
    let files = sidecars(&db)?;
    // Reserve the shared DB path even if concurrent invocations have
    // different environment files. Never clean up another invocation's files.
    cli.call_method1("_write_private", (&db, PyBytes::new(py, b"")))?;
    let mut created = vec![db.clone()];
    let initialize = || -> PyResult<()> {
        if has_journal(&files)? {
            return Err(PyValueError::new_err(format!(
                "рядом с {db} уже есть журнал SQLite; проверьте его перед init"
            )));
        }
        write_env(cli, &env, &key)?;
        created.extend(files.iter().cloned());
        created.push(env.clone());
        managed(
            cli.call_method1("_repository", (&cfg, key, true))?,
            |repo| {
                let uid = repo.call_method1("create_local_user", (login, hash, "admin"))?;
                repo.call_method(
                    "audit",
                    ("user_created",),
                    Some(&fields!(py, "target" => uid, "role" => "admin", "by" => "init")),
                )?;
                Ok(())
            },
        )
    };
    if let Err(error) = initialize() {
        for file in created {
            if let Err(e) = file.call_method("unlink", (), Some(&fields!(py, "missing_ok" => true)))
                && !e.is_instance_of::<PyOSError>(py)
            {
                return Err(e);
            }
        }
        return Err(error);
    }
    print(py, &format!("База создана: {db}"), false)?;
    print(
        py,
        &format!(
            "Главный ключ записан в {env}. Сохраните копию: python -m cleaner key export <файл>"
        ),
        false,
    )?;
    Ok(0)
}

fn rotate(cli: &Obj<'_>, args: &Obj<'_>) -> PyResult<i32> {
    let py = cli.py();
    let env = args.getattr("env_file")?;
    if !env.is_truthy()? {
        return Err(PyValueError::new_err(
            "для rotate укажите --env-file: новый файл для нового ключа",
        ));
    }
    let env = cli.call_method1("Path", (env,))?;
    let cfg = cli.call_method1("_config", (args,))?;
    let busy = "служба работает: остановите её (systemctl stop cleaner.service) — она держит прежний ключ в памяти";
    let sqlite_error = py.import("sqlite3")?.getattr("Error")?;
    let crypto = cli.getattr("crypto")?;
    let (chats, truncated, audit_failed) =
        managed(cli.call_method1("_service_lock", (&cfg, busy))?, |_| {
            let key = crypto.call_method0("new_key")?;
            let old = crypto.call_method0("master_key_from_env")?;
            let mut written = false;
            let mut committed = false;
            let result = managed(cli.call_method1("_repository", (&cfg, &old))?, |repo| {
                write_env(cli, &env, &key)?;
                written = true;
                let chats = repo.call_method1("rotate_master", (key,))?;
                committed = true;
                let wal = match repo.call_method0("truncate_wal") {
                    Ok(status) => status.extract::<String>()?,
                    Err(e) if e.matches(py, &sqlite_error)? => "busy".to_owned(),
                    Err(e) => return Err(e),
                };
                let details = fields!(py, "chats" => &chats, "wal" => &wal, "by" => "cli");
                let audit_failed =
                    match repo.call_method("audit", ("master_key_rotated",), Some(&details)) {
                        Ok(_) => false,
                        Err(e) if e.matches(py, &sqlite_error)? => true,
                        Err(e) => return Err(e),
                    };
                Ok((chats, wal == "truncated", audit_failed))
            });
            if result.is_err() && written && !committed {
                // An interrupt can land after COMMIT. Check persisted wrappers
                // on a new connection before considering removal of the new key.
                let check = cli
                    .call_method1("_check_live_database_key", (cfg.getattr("db_path")?, old))
                    .and_then(|_| env.call_method0("unlink"));
                if let Err(e) = check
                    && !e.is_instance_of::<PyOSError>(py)
                    && !e.is_instance_of::<PyValueError>(py)
                    && !e.matches(py, &sqlite_error)?
                    && !e.matches(py, crypto.getattr("CryptoError")?)?
                {
                    return Err(e);
                }
                if env.call_method0("exists")?.is_truthy()? {
                    print(
                        py,
                        &format!(
                            "Проверьте, какой ключ открывает базу. Новый ключ сохранён в {env}."
                        ),
                        true,
                    )?;
                }
            }
            result
        })?;
    print(
        py,
        &format!(
            "Главный ключ сменён: новый — в {env}, прежний базу больше не открывает. Ключей чатов: {chats}."
        ),
        false,
    )?;
    print(
        py,
        "Подставьте его в окружение службы и выгрузите заново: python -m cleaner key export <файл>",
        false,
    )?;
    if audit_failed {
        print(
            py,
            "ошибка: ключ уже сменён, но аудит смены записать не удалось",
            true,
        )?;
    }
    if !truncated {
        print(
            py,
            "ошибка: журнал WAL не усечён — базу держит другое соединение (backup, eval), и прежние обёртки ключей остаются в cleaner.db-wal до контрольной точки. Освободите базу и выполните key checkpoint с новым ключом в окружении.",
            true,
        )?;
    }
    Ok(if audit_failed || !truncated { 2 } else { 0 })
}

#[pyfunction]
fn master_command(cli: &Obj<'_>, args: &Obj<'_>) -> PyResult<i32> {
    let py = cli.py();
    let crypto = cli.getattr("crypto")?;
    let action = args.getattr("action")?.extract::<String>()?;
    match action.as_str() {
        "rotate" => return rotate(cli, args),
        "check" => {
            let path = cli.call_method1("_config", (args,))?.getattr("db_path")?;
            let count = cli.call_method1(
                "_check_live_database_key",
                (path, crypto.call_method0("master_key_from_env")?),
            )?;
            print(
                py,
                &format!("Главный ключ проверен: обёрток ключей чатов {count}."),
                false,
            )?;
        }
        "checkpoint" => {
            let cfg = cli.call_method1("_config", (args,))?;
            managed(
                cli.call_method1(
                    "_service_lock",
                    (&cfg, "остановите службу перед обслуживанием WAL"),
                )?,
                |_| {
                    managed(cli.call_method1("_repository", (&cfg,))?, |repo| {
                        if repo.call_method0("truncate_wal")?.ne("truncated")? {
                            return Err(PyValueError::new_err(
                                "журнал WAL занят: закройте другие соединения с базой",
                            ));
                        }
                        repo.call_method(
                            "audit",
                            ("master_key_checkpoint",),
                            Some(&fields!(py, "wal" => "truncated", "by" => "cli")),
                        )?;
                        Ok(())
                    })
                },
            )?;
        }
        "import" | "export" => {
            let name = args.getattr("file")?;
            if !name.is_truthy()? {
                return Err(PyValueError::new_err(format!(
                    "для {action} укажите файл ключа"
                )));
            }
            let passphrase = cli.call_method1(
                "_secret",
                (args.getattr("passphrase_file")?, "Пароль файла ключа: "),
            )?;
            let file = cli.call_method1("Path", (name,))?;
            if action == "export" {
                let min = cli
                    .getattr("auth")?
                    .getattr("MIN_PASSWORD")?
                    .extract::<usize>()?;
                if passphrase.len()? < min {
                    return Err(PyValueError::new_err(format!(
                        "пароль файла ключа короче {min} знаков"
                    )));
                }
                let blob = crypto.call_method1(
                    "export_key",
                    (crypto.call_method0("master_key_from_env")?, passphrase),
                )?;
                cli.call_method(
                    "_write_private",
                    (file, blob),
                    Some(&fields!(py, "durable" => true)),
                )?;
            } else {
                let env = args.getattr("env_file")?;
                if !env.is_truthy()? {
                    return Err(PyValueError::new_err("для import укажите --env-file"));
                }
                let key = crypto
                    .call_method1("import_key", (file.call_method0("read_bytes")?, passphrase))?;
                write_env(cli, &cli.call_method1("Path", (env,))?, &key)?;
            }
        }
        _ => return Err(PyValueError::new_err("unknown key action")),
    }
    Ok(0)
}

#[pyfunction]
fn backup_command(cli: &Obj<'_>, args: &Obj<'_>) -> PyResult<i32> {
    let py = cli.py();
    let target = cli.call_method1("Path", (args.getattr("target")?,))?;
    if exists(&target)? {
        return Err(PyFileExistsError::new_err(format!(
            "файл уже есть: {target}"
        )));
    }
    let files = sidecars(&target)?;
    if has_journal(&files)? {
        return Err(PyValueError::new_err(
            "рядом с назначением уже есть журнал SQLite: выберите другой путь",
        ));
    }
    let crypto = cli.getattr("crypto")?;
    let key = crypto.call_method0("master_key_from_env")?;
    let options = fields!(py, "prefix" => ".cleaner-backup-", "dir" => target.getattr("parent")?);
    managed(
        cli.call_method("TemporaryDirectory", (), Some(&options))?,
        |directory| {
            let staged = cli.call_method1("Path", (directory, "backup.db"))?;
            cli.call_method1("_write_private", (&staged, PyBytes::new(py, b"")))?;
            let source = cli
                .call_method1("_config", (args,))?
                .getattr("db_path")?
                .call_method0("resolve")?;
            if !source.call_method0("is_file")?.is_truthy()? {
                return Err(PyValueError::new_err(format!(
                    "базы нет: {source}; сначала выполните init"
                )));
            }
            cli.call_method1("_copy_live_database", (source, &staged))?;
            let verified = managed(cli.call_method1("_open_backup", (&staged,))?, |conn| {
                crate::storage::verify::check_database_key(&conn, key.extract()?)
            });
            if let Err(e) = verified {
                if e.matches(py, crypto.getattr("CryptoError")?)? {
                    return Err(PyValueError::new_err(
                        "ключ копии изменился или повреждён: проверьте главный ключ и повторите backup",
                    ));
                }
                return Err(e);
            }
            if has_journal(&files)? {
                return Err(PyValueError::new_err(
                    "рядом с назначением появился журнал SQLite: выберите другой путь",
                ));
            }
            // Both adapters publish without replacing an existing target.
            cli.call_method1("_publish_backup", (staged, &target))?;
            Ok(())
        },
    )?;
    print(
        py,
        &format!("Копия: {target}. Главный ключ в копию не входит."),
        false,
    )?;
    Ok(0)
}

#[pyfunction]
fn verify_backup_command(cli: &Obj<'_>, args: &Obj<'_>) -> PyResult<i32> {
    let py = cli.py();
    let checks = PyDict::new(py);
    args.setattr("checks", &checks)?;
    let target = cli
        .call_method1("Path", (args.getattr("target")?,))?
        .call_method0("resolve")?;
    if !target.call_method0("is_file")?.is_truthy()? || has_journal(&sidecars(&target)?)? {
        return Err(PyValueError::new_err(
            "укажите отдельный файл, созданный командой backup",
        ));
    }
    let blob = cli
        .call_method1("Path", (args.getattr("key_file")?,))?
        .call_method0("read_bytes")?;
    let passphrase = cli.call_method1(
        "_secret",
        (args.getattr("passphrase_file")?, "Пароль файла ключа: "),
    )?;
    let key = cli
        .getattr("crypto")?
        .call_method1("import_key", (blob, passphrase))?;
    checks.set_item("key_file", true)?;
    let latest = cli.getattr("db")?.getattr("SCHEMA_VERSION")?.extract()?;
    let full = args.getattr("full")?.is_truthy()?;
    let (version, chats, rows) = managed(cli.call_method1("_open_backup", (target,))?, |conn| {
        crate::storage::verify::verify_backup(&conn, key.extract()?, latest, &checks, full)
    })?;
    let mut fields = rows.unwrap_or_default();
    let total: usize = fields.values().sum();
    if args.getattr("json")?.is_truthy()? {
        checks.set_item("content", full.then_some(true))?;
        let report = fields!(py, "version" => 1, "ok" => true, "schema" => version, "chats" => chats,
            "restore_rehearsal" => false, "checks" => checks, "fields" => fields, "total" => total);
        let line = py.import("json")?.call_method1("dumps", (report,))?;
        print(py, line.extract()?, false)?;
    } else {
        if full {
            fields.sort_keys();
            for (name, count) in fields {
                print(py, &format!("{name}: {count}"), false)?;
            }
            print(
                py,
                &format!("Проверено зашифрованных полей: {total}."),
                false,
            )?;
        }
        print(
            py,
            &format!("Копия проверена: версия схемы {version}, обёрток ключей чатов {chats}."),
            false,
        )?;
    }
    Ok(0)
}

#[pyfunction]
fn serve_command(
    cli: &Obj<'_>,
    cfg: &Obj<'_>,
    repo: &Obj<'_>,
    oidc: &Obj<'_>,
    engines: &Obj<'_>,
    create_app: &Obj<'_>,
    run: &Obj<'_>,
) -> PyResult<()> {
    let py = cli.py();
    let build = cli.getattr("version")?.call_method0("current")?;
    let fields = fields!(py, "code" => build.getattr("digest")?, "date" => build.getattr("date")?);
    repo.call_method("audit", ("service_started",), Some(&fields))?;
    print(
        py,
        &format!("Cleaner: служба запущена. {}", build.call_method0("line")?),
        true,
    )?;
    cli.call_method1("_guard_network", (repo,))?;
    let datetime = py.import("datetime")?;
    let offset = datetime.call_method(
        "timedelta",
        (),
        Some(&fields!(py, "hours" => cfg.getattr("utc_offset_hours")?)),
    )?;
    let cert = cfg.getattr("tls_cert")?;
    let key = cfg.getattr("tls_key")?;
    let host = cfg.getattr("host")?;
    let options = fields!(py, "max_text_chars" => cfg.getattr("max_text_chars")?, "max_file_mb" => cfg.getattr("max_file_mb")?);
    let models = engines.call((repo, cfg.getattr("models_dir")?), Some(&options))?;
    options.set_item("engines", models)?;
    options.set_item("tz", datetime.call_method1("timezone", (offset,))?)?;
    options.set_item("secure_cookies", cert.is_truthy()?)?;
    options.set_item("cert_file", &cert)?;
    options.set_item("studio_oidc", oidc)?;
    options.set_item(
        "client_networks",
        cli.getattr("os")?
            .getattr("environ")?
            .call_method1("get", ("CLIENTS",))?,
    )?;
    options.set_item("host_ip", &host)?;
    let app = create_app.call((repo, cli.call_method0("SystemClock")?), Some(&options))?;
    // The access log could disclose search terms. Disconnect long-running
    // streams in time for lifespan to persist partial answers before exit.
    let server = fields!(py, "host" => host, "port" => cfg.getattr("port")?,
        "ssl_certfile" => cert.is_truthy()?.then_some(cert), "ssl_keyfile" => key.is_truthy()?.then_some(key),
        "access_log" => false, "server_header" => false, "proxy_headers" => false, "timeout_graceful_shutdown" => 5);
    run.call((&app,), Some(&server))?;
    if app
        .getattr("state")?
        .getattr("unfinished_jobs")?
        .is_truthy()?
    {
        cli.call_method0("_exit_now")?;
    }
    Ok(())
}

#[pyfunction]
fn models_command(args: &Obj<'_>, directory: &Obj<'_>, models: &Obj<'_>) -> PyResult<i32> {
    let py = args.py();
    let only = args.getattr("only")?;
    let mut specs = vec![];
    for spec in models.getattr("SPECS")?.try_iter()? {
        let spec = spec?;
        if only.is_none() || only.eq(spec.getattr("directory")?)? {
            specs.push(spec);
        }
    }
    if args.getattr("action")?.eq("download")? {
        return managed(models.call_method1("download_cache", (directory,))?, |_| {
            for spec in specs {
                print(
                    py,
                    &format!(
                        "проверка или загрузка {} ({} @ {})…",
                        spec.getattr("directory")?,
                        spec.getattr("source")?,
                        spec.call_method0("revision")?
                    ),
                    false,
                )?;
                let installed = models.call_method1("install", (directory, spec))?;
                print(py, &format!("готово: {installed}"), false)?;
            }
            Ok(0)
        });
    }
    let mut failure = false;
    for spec in specs {
        let problems: Vec<String> = models
            .call_method1("verify", (directory, &spec))?
            .extract()?;
        failure |= !problems.is_empty();
        let status = if problems.is_empty() {
            "OK".to_owned()
        } else {
            problems.join("; ")
        };
        print(
            py,
            &format!("{}: {status}", spec.getattr("directory")?),
            false,
        )?;
    }
    Ok(i32::from(failure))
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(init_command, m)?)?;
    m.add_function(wrap_pyfunction!(master_command, m)?)?;
    m.add_function(wrap_pyfunction!(backup_command, m)?)?;
    m.add_function(wrap_pyfunction!(verify_backup_command, m)?)?;
    m.add_function(wrap_pyfunction!(serve_command, m)?)?;
    m.add_function(wrap_pyfunction!(models_command, m)?)?;
    Ok(())
}

//! Commands use the same repository and model adapters as the server.
use super::{
    Obj,
    files::{exclusive, publish},
};
use crate::{
    service::{fields, managed},
    storage::{key_line, master_key_from_env},
};
use pyo3::{
    exceptions::{PyFileExistsError, PyOSError, PyValueError},
    prelude::*,
    types::PyDict,
};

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

// Read the configuration on each invocation, after argument parsing. A
// specific command-line path wins over the environment even in scripts.
fn config<'py>(cli: &Obj<'py>, args: &Obj<'py>) -> PyResult<Obj<'py>> {
    let mut path = args.getattr("config")?;
    if !path.is_truthy()? {
        path = cli
            .getattr("os")?
            .getattr("environ")?
            .call_method1("get", (cli.getattr("CONFIG_ENV")?,))?;
    }
    if !path.is_truthy()? {
        return cli.call_method0("Config");
    }
    cli.getattr("config")?
        .call_method1("load", (cli.call_method1("Path", (path,))?,))
}

fn closing<'py, T>(conn: Obj<'py>, run: impl FnOnce(Obj<'py>) -> PyResult<T>) -> PyResult<T> {
    managed(
        conn.py()
            .import("contextlib")?
            .call_method1("closing", (conn,))?,
        run,
    )
}

// Probe the existing schema and unwrap the global key on a read-only
// connection. No writable handle is opened until both checks succeed.
fn with_repository<'py, T>(
    cli: &Obj<'py>,
    cfg: &Obj<'py>,
    master: Option<&Obj<'py>>,
    create: bool,
    run: impl FnOnce(Obj<'py>) -> PyResult<T>,
) -> PyResult<T> {
    let py = cli.py();
    let path = cfg.getattr("db_path")?;
    if !create && !path.call_method0("exists")?.is_truthy()? {
        return Err(PyValueError::new_err(format!(
            "базы нет: {path}; сначала выполните init"
        )));
    }
    let key = match master {
        Some(key) => key.clone(),
        None => master_key_from_env(py, None)?.into_any(),
    };
    let clock = cli.call_method0("SystemClock")?;
    let db = cli.getattr("db")?;
    let repository = cli.getattr("Repository")?;
    let global = if create {
        None
    } else {
        let options = fields!(py,"read_only"=>true);
        let existing = db.call_method("connect", (&path,), Some(&options))?;
        Some(closing(existing, |conn| {
            if db.call_method1("schema_version", (&conn,))?.eq(0)? {
                let message =
                    "база пуста или не инициализирована; проверьте путь или восстановите копию";
                return Err(PyErr::from_value(
                    db.call_method1("SchemaError", (message,))?,
                ));
            }
            repository
                .call((conn, &key, &clock), Some(&options))?
                .getattr("global_key")
        })?)
    };
    closing(db.call_method1("connect", (path,))?, |conn| {
        db.call_method("migrate", (&conn,), Some(&fields!(py,"global_key"=>global)))?;
        let repo = repository.call((conn, key, clock), Some(&fields!(py,"create_key"=>create)))?;
        run(repo)
    })
}

// Backup files are standalone and immutable. Live databases may have
// committed rows in WAL, so SQLite must inspect the journal normally.
fn read_database<'py, T>(
    path: &Obj<'py>,
    immutable: bool,
    run: impl FnOnce(Obj<'py>) -> PyResult<T>,
) -> PyResult<T> {
    let py = path.py();
    let uri = path.call_method0("resolve")?.call_method0("as_uri")?;
    let mode = if immutable {
        "?mode=ro&immutable=1"
    } else {
        "?mode=ro"
    };
    let conn = py.import("sqlite3")?.call_method(
        "connect",
        (format!("{uri}{mode}"),),
        Some(&fields!(py,"uri"=>true)),
    )?;
    closing(conn, run)
}

fn check_live_database(path: &Obj<'_>, master: &Obj<'_>) -> PyResult<usize> {
    read_database(path, false, |conn| {
        conn.call_method1("execute", ("BEGIN",))?;
        crate::storage::verify::check_database_key(&conn, master.extract()?)
    })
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
    let mut line = zeroize::Zeroizing::new(key_line(key.extract()?));
    line.push('\n');
    super::files::write_private(
        &cli.getattr("_windows_private")?,
        file,
        line.as_bytes(),
        true,
    )
}

fn init_command(cli: &Obj<'_>, args: &Obj<'_>) -> PyResult<i32> {
    let py = cli.py();
    let cfg = config(cli, args)?;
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
    super::files::write_private(&cli.getattr("_windows_private")?, &db, b"", false)?;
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
        with_repository(cli, &cfg, Some(&key), true, |repo| {
            let uid = repo.call_method1("create_local_user", (login, hash, "admin"))?;
            repo.call_method(
                "audit",
                ("user_created",),
                Some(&fields!(py, "target" => uid, "role" => "admin", "by" => "init")),
            )?;
            Ok(())
        })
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
    let cfg = config(cli, args)?;
    let busy = "служба работает: остановите её (systemctl stop cleaner.service) — она держит прежний ключ в памяти";
    let sqlite_error = py.import("sqlite3")?.getattr("Error")?;
    let crypto = cli.getattr("crypto")?;
    let (chats, truncated, audit_failed) = exclusive(&cfg, busy, || {
        let key = crypto.call_method0("new_key")?;
        let old = master_key_from_env(py, None)?;
        let mut written = false;
        let mut committed = false;
        let result = with_repository(cli, &cfg, Some(&old), false, |repo| {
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
            let check = check_live_database(&cfg.getattr("db_path")?, &old)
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
                    &format!("Проверьте, какой ключ открывает базу. Новый ключ сохранён в {env}."),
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

fn master_command(cli: &Obj<'_>, args: &Obj<'_>) -> PyResult<i32> {
    let py = cli.py();
    let crypto = cli.getattr("crypto")?;
    let action = args.getattr("action")?.extract::<String>()?;
    match action.as_str() {
        "rotate" => return rotate(cli, args),
        "check" => {
            let path = config(cli, args)?.getattr("db_path")?;
            let count = check_live_database(&path, master_key_from_env(py, None)?.as_any())?;
            print(
                py,
                &format!("Главный ключ проверен: обёрток ключей чатов {count}."),
                false,
            )?;
        }
        "checkpoint" => {
            let cfg = config(cli, args)?;
            exclusive(
                &cfg,
                "остановите службу перед обслуживанием WAL",
                || {
                    with_repository(cli, &cfg, None, false, |repo| {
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
                let blob = crypto
                    .call_method1("export_key", (master_key_from_env(py, None)?, passphrase))?;
                super::files::write_private(
                    &cli.getattr("_windows_private")?,
                    &file,
                    blob.extract()?,
                    true,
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
    let key = master_key_from_env(py, None)?;
    let options = fields!(py, "prefix" => ".cleaner-backup-", "dir" => target.getattr("parent")?);
    managed(
        cli.call_method("TemporaryDirectory", (), Some(&options))?,
        |directory| {
            let staged = cli.call_method1("Path", (directory, "backup.db"))?;
            super::files::write_private(&cli.getattr("_windows_private")?, &staged, b"", false)?;
            let source = config(cli, args)?
                .getattr("db_path")?
                .call_method0("resolve")?;
            if !source.call_method0("is_file")?.is_truthy()? {
                return Err(PyValueError::new_err(format!(
                    "базы нет: {source}; сначала выполните init"
                )));
            }
            read_database(&source, false, |conn| {
                cli.getattr("db")?.call_method1("backup", (conn, &staged))
            })?;
            let verified = read_database(&staged, true, |conn| {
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
            publish(&staged, &target)?;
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
    let (version, chats, rows) = read_database(&target, true, |conn| {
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

fn serve_command(
    cli: &Obj<'_>,
    args: &Obj<'_>,
    studio: &Obj<'_>,
    engines: &Obj<'_>,
    create_app: &Obj<'_>,
    run: &Obj<'_>,
) -> PyResult<i32> {
    let cfg = config(cli, args)?;
    cli.getattr("config")?
        .call_method1("check_transport", (&cfg,))?;
    let oidc = studio.call_method0("from_env")?;
    if !oidc.is_none() && !cfg.getattr("tls_cert")?.is_truthy()? {
        return Err(PyValueError::new_err(
            "для входа через Студию включите HTTPS в Cleaner",
        ));
    }
    let busy = "база занята: работает другая служба или смена главного ключа (key rotate)";
    exclusive(&cfg, busy, || {
        with_repository(cli, &cfg, None, false, |repo| {
            serve(cli, &cfg, &repo, &oidc, engines, create_app, run)
        })
    })?;
    Ok(0)
}

fn serve(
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

fn cli_user(cli: &Obj<'_>, args: &Obj<'_>) -> PyResult<i32> {
    let cfg = config(cli, args)?;
    with_repository(cli, &cfg, None, false, |repo| {
        super::user_command(&repo, args, &cli.getattr("auth")?, &cli.getattr("_secret")?)
    })?;
    Ok(0)
}

fn cli_apikey(cli: &Obj<'_>, args: &Obj<'_>, access: &Obj<'_>, output: &Obj<'_>) -> PyResult<i32> {
    let cfg = config(cli, args)?;
    with_repository(cli, &cfg, None, false, |repo| {
        for line in super::key_command(&repo, args, &cli.getattr("auth")?, access)? {
            output.call1((line,))?;
        }
        Ok(0)
    })
}

fn cli_eval(
    cli: &Obj<'_>,
    args: &Obj<'_>,
    engines: &Obj<'_>,
    output: &Obj<'_>,
    stderr: &Obj<'_>,
) -> PyResult<u8> {
    let cfg = config(cli, args)?;
    if args.getattr("require_targets")?.is_truthy()?
        && (args.getattr("jsonl")?.is_truthy()? || args.getattr("partition")?.ne("control")?)
    {
        return Err(PyValueError::new_err(
            "--require-targets требует --partition control",
        ));
    }
    with_repository(cli, &cfg, None, false, |repo| {
        cli.getattr("rust")?
            .call_method1(
                "eval_command",
                (
                    args,
                    repo,
                    cfg.getattr("models_dir")?,
                    engines,
                    output,
                    stderr,
                ),
            )?
            .extract()
    })
}

fn models_command(cli: &Obj<'_>, args: &Obj<'_>, models: &Obj<'_>) -> PyResult<i32> {
    let py = args.py();
    let directory = &config(cli, args)?.getattr("models_dir")?;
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
                let installed = crate::models::install_spec(py, directory.extract()?, &spec, None)?;
                print(py, &format!("готово: {}", installed.display()), false)?;
            }
            Ok(0)
        });
    }
    let mut failure = false;
    for spec in specs {
        let problems = crate::models::verify_spec(py, directory.extract()?, &spec)?;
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

fn command(cli: &Obj<'_>, args: &Obj<'_>, name: &str) -> PyResult<i32> {
    let py = cli.py();
    if matches!(name, "serve" | "eval") {
        // Model libraries read the offline flags at import time.
        cli.getattr("os")?
            .getattr("environ")?
            .call_method1("update", (cli.getattr("OFFLINE")?,))?;
    }
    match name {
        "init" => init_command(cli, args),
        "serve" => {
            // Document parsers may include cell values in warnings.
            let log = py.import("logging")?;
            for library in cli.getattr("QUIET_LIBRARIES")?.try_iter()? {
                log.call_method1("getLogger", (library?,))?
                    .call_method1("setLevel", (log.getattr("CRITICAL")?,))?;
            }
            serve_command(
                cli,
                args,
                &py.import("cleaner.egress.studio_oidc")?
                    .getattr("StudioOIDC")?,
                &py.import("cleaner.engines")?.getattr("Engines")?,
                &py.import("cleaner.web.app")?.getattr("create_app")?,
                &py.import("uvicorn")?.getattr("run")?,
            )
        }
        "user" => cli_user(cli, args),
        "apikey" => cli_apikey(
            cli,
            args,
            &cli.getattr("gateway_access")?,
            &py.import("builtins")?.getattr("print")?,
        ),
        "key" => master_command(cli, args),
        "backup" => backup_command(cli, args),
        "backup-verify" => verify_backup_command(cli, args),
        "models" => models_command(cli, args, py.import("cleaner.models")?.as_any()),
        "eval" => cli_eval(
            cli,
            args,
            &py.import("cleaner.engines")?.getattr("Engines")?,
            &py.import("builtins")?.getattr("print")?,
            &py.import("sys")?.getattr("stderr")?,
        )
        .map(i32::from),
        _ => Err(PyValueError::new_err("unknown command")),
    }
}

#[pyfunction]
fn cli_run(cli: &Obj<'_>, argv: &Obj<'_>) -> PyResult<i32> {
    let py = cli.py();
    let args = super::options::parse(cli, argv)?;
    let name = args.getattr("command")?;
    let name: &str = name.extract()?;
    if name == "verify" {
        // check-cleaner.sh uses the last line as the self-check result.
        let line = cli
            .getattr("version")?
            .call_method0("current")?
            .call_method0("line")?;
        print(py, line.extract()?, false)?;
        return py
            .import("cleaner.selfcheck")?
            .call_method1("run", (py.import("builtins")?.getattr("print")?,))?
            .extract();
    }
    match command(cli, &args, name) {
        Ok(code) => Ok(code),
        Err(e) if e.matches(py, cli.getattr("_COMMAND_ERRORS")?)? => {
            if name == "backup-verify" && args.getattr("json")?.is_truthy()? {
                // No paths or failing field values in machine-readable output.
                let report = fields!(py, "version" => 1, "ok" => false, "checks" => args.getattr("checks")?, "restore_rehearsal" => false);
                let line = py.import("json")?.call_method1("dumps", (report,))?;
                print(py, line.extract()?, false)?;
            } else {
                print(py, &format!("ошибка: {}", e.value(py)), true)?;
            }
            Ok(1)
        }
        Err(e) => Err(e),
    }
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(cli_run, m)?)
}

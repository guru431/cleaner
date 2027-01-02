//! Cleaner CLI grammar. argparse renders help and reports syntax errors
//! using the same program name and stream conventions as the Python entry.
use super::Obj;
use crate::service::fields;
use pyo3::{
    prelude::*,
    types::{PyDict, PyList},
};

pub(super) fn parse<'py>(cli: &Obj<'py>, argv: &Obj<'py>) -> PyResult<Obj<'py>> {
    let py = cli.py();
    let parser = py.import("argparse")?.call_method(
        "ArgumentParser", (),
        Some(&fields!(py, "prog" => "cleaner", "description" => "Очистка данных перед облачными LLM")),
    )?;
    macro_rules! arg {
        ($command:ident, $name:literal $(, $key:literal => $value:expr)* $(,)?) => {
            $command.call_method("add_argument", ($name,), Some(&fields!(py, $($key => $value),*)))?
        };
    }

    arg!(parser, "--config", "help" => format!("путь к cleaner.toml; по умолчанию ${}", cli.getattr("CONFIG_ENV")?));
    let commands = parser.call_method(
        "add_subparsers",
        (),
        Some(&fields!(py, "dest" => "command", "required" => true)),
    )?;
    let command = |name: &str, help: &str| {
        commands.call_method("add_parser", (name,), Some(&fields!(py, "help" => help)))
    };

    let init = command(
        "init",
        "создать базу, главный ключ и первого администратора",
    )?;
    arg!(init, "--admin", "required" => true, "help" => "логин администратора");
    arg!(init, "--env-file", "required" => true, "help" => "новый файл для главного ключа (файл окружения службы)");
    arg!(init, "--password-file", "help" => "пароль администратора — первой строкой файла");

    command("serve", "запустить службу")?;
    let user = command("user", "учётные записи")?;
    arg!(user, "action", "choices" => ("add", "disable", "passwd", "role"));
    user.call_method1("add_argument", ("login",))?;
    arg!(user, "--role", "choices" => ("admin", "user"), "help" => "add — по умолчанию user; role — обязательна");
    arg!(user, "--password-file", "help" => "пароль — первой строкой файла");

    let apikey = command("apikey", "ключи доступа программ к /api/v1")?;
    arg!(apikey, "action", "choices" => ("add", "list", "disable"));
    arg!(apikey, "target", "nargs" => "?", "default" => "", "help" => "add: логин владельца ключа; disable: id ключа из list");
    arg!(apikey, "--name", "help" => "add: для какой программы ключ");
    arg!(apikey, "--provider", "default" => "", "help" => "add: id подключения — ключ шлюза агентов к его модели");
    arg!(apikey, "--subscription", "choices" => ("claude", "chatgpt"), "help" => "add: ключ шлюза по подписке агента — только администратору");
    arg!(apikey, "--client", "action" => "store_true", "help" => "add: ключ Studio, адрес провайдера — в запросе; только администратору");
    arg!(apikey, "--model", "action" => "append", "default" => PyList::empty(py), "help" => "add: разрешённая модель подключения или подписки (можно несколько; нет — все)");

    let key = command("key", "выгрузка, загрузка и смена главного ключа")?;
    arg!(key, "action", "choices" => ("export", "import", "rotate", "check", "checkpoint"));
    arg!(key, "file", "nargs" => "?", "default" => "", "help" => "export, import: файл ключа, защищённый паролем");
    arg!(key, "--passphrase-file", "help" => "пароль файла ключа — первой строкой файла");
    arg!(key, "--env-file", "help" => "для import и rotate: новый файл окружения для ключа");

    let backup = command("backup", "копия базы без остановки службы")?;
    arg!(backup, "target", "help" => "новый файл копии");
    let verify = command(
        "backup-verify",
        "проверить отдельную копию базы и выгрузку её ключа",
    )?;
    arg!(verify, "target", "help" => "файл копии");
    arg!(verify, "--key-file", "required" => true, "help" => "файл, созданный командой key export");
    arg!(verify, "--passphrase-file", "help" => "пароль файла ключа — первой строкой файла");
    arg!(verify, "--json", "action" => "store_true", "help" => "счётчики проверки без путей и данных");
    arg!(verify, "--full", "action" => "store_true", "help" => "проверить расшифровку всех зашифрованных полей");

    command(
        "verify",
        "самопроверка очистки и восстановления на подложенных значениях",
    )?;
    let models = command(
        "models",
        "модели слоя 4 и разбора документов: загрузка (нужен интернет) и сверка",
    )?;
    arg!(models, "action", "choices" => ("download", "verify"));
    let directories = crate::models::specs()
        .into_iter()
        .map(|spec| spec.directory);
    arg!(models, "--only", "choices" => PyList::new(py, directories)?);

    let evaluate = command("eval", "измерение качества на эталонном наборе (FR-12.5)")?;
    let layers = crate::quality::LAYER_SETS;
    arg!(evaluate, "--layers", "nargs" => "+", "choices" => PyList::new(py, layers)?, "default" => PyList::new(py, &layers[..2])?);
    arg!(evaluate, "--jsonl", "help" => "вместо эталонного набора — файл JSONL (открытые наборы, QA-4)");
    arg!(evaluate, "--json", "action" => "store_true", "help" => "вывести счётчики и результаты проверок как JSON");
    arg!(evaluate, "--partition", "choices" => ("tuning", "control"), "default" => "", "help" => "собственный набор: настройка или независимый контроль; отдельный baseline");
    arg!(evaluate, "--require-targets", "action" => "store_true", "help" => "для --partition control: код 3 при недостигнутой цели QA-3");
    arg!(evaluate, "--save-baseline", "action" => "store_true", "help" => "сохранить замер как базовый для измеренных слоёв, если полнота не упала и набор тот же");
    arg!(evaluate, "--replace-baseline", "action" => "store_true", "help" => "сохранить как базовый и при другом наборе или упавшей полноте — явное решение (QA-3, QA-6)");
    parser.call_method1("parse_args", (argv,))
}

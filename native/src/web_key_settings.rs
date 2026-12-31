//! One-time client configuration. The subscription token always remains with
//! the agent. Only the Cleaner key is included in these snippets.
use super::*;
use serde::Serialize;

fn json<T: Serialize>(value: T) -> PyResult<String> {
    serde_json::to_string_pretty(&value)
        .map_err(|_| pyo3::exceptions::PyValueError::new_err("client configuration"))
}

#[derive(Serialize)]
struct OpenCode<'a> {
    #[serde(rename = "$schema")]
    schema: &'static str,
    provider: IndexMap<&'static str, Provider<'a>>,
    model: String,
}

#[derive(Serialize)]
struct Provider<'a> {
    npm: &'static str,
    name: &'static str,
    options: IndexMap<&'static str, &'a str>,
    models: IndexMap<&'a str, IndexMap<&'static str, &'a str>>,
}

fn opencode(url: &str, key: &str, model: &str) -> PyResult<String> {
    let provider = Provider {
        npm: "@ai-sdk/openai-compatible",
        name: "Cleaner",
        options: IndexMap::from([("baseURL", url), ("apiKey", key)]),
        models: IndexMap::from([(model, IndexMap::from([("name", model)]))]),
    };
    json(OpenCode {
        schema: "https://opencode.ai/config.json",
        provider: IndexMap::from([("cleaner", provider)]),
        model: format!("cleaner/{model}"),
    })
}

fn claude(base: &str, key: &str, model: &str, cert: &str, subscription: bool) -> PyResult<String> {
    let endpoint = format!("{base}agent/anthropic");
    let header = format!("X-Cleaner-Key: {key}");
    let mut env = IndexMap::from([("ANTHROPIC_BASE_URL", endpoint.as_str())]);
    if subscription {
        env.insert("ANTHROPIC_CUSTOM_HEADERS", &header);
    } else {
        env.insert("ANTHROPIC_AUTH_TOKEN", key);
        for name in [
            "ANTHROPIC_MODEL",
            "ANTHROPIC_DEFAULT_OPUS_MODEL",
            "ANTHROPIC_DEFAULT_SONNET_MODEL",
            "ANTHROPIC_DEFAULT_HAIKU_MODEL",
        ] {
            env.insert(name, model);
        }
    }
    env.insert("NODE_EXTRA_CA_CERTS", cert);
    if !subscription {
        env.insert("CLAUDE_CODE_ATTRIBUTION_HEADER", "0");
    }
    json(IndexMap::from([("env", env)]))
}

fn codex(
    url: &str,
    key: &str,
    model: &str,
    cert: &str,
    subscription: bool,
    powershell: &str,
) -> PyResult<String> {
    let mut lines = vec!["model_provider = \"cleaner\"".to_owned()];
    if !model.is_empty() {
        lines.push(format!("model = {}", json(model)?));
    }
    let login = if subscription {
        "requires_openai_auth = true"
    } else {
        "env_key = \"CLEANER_KEY\""
    };
    lines.extend([
        String::new(),
        "[model_providers.cleaner]".to_owned(),
        "name = \"Cleaner\"".to_owned(),
        format!("base_url = {}", json(url)?),
        "wire_api = \"responses\"".to_owned(),
        "env_http_headers = { \"X-Cleaner-Key\" = \"CLEANER_KEY\" }".to_owned(),
        login.to_owned(),
        String::new(),
        powershell.to_owned(),
        format!("$env:CLEANER_KEY = \"{key}\""),
        format!("$env:CODEX_CA_CERTIFICATE = \"{cert}\""),
    ]);
    Ok(lines.join("\n"))
}

type Setup = (Vec<(&'static str, String)>, String);

pub(super) fn snippets(
    stored: &Obj<'_>,
    key: &str,
    base: &str,
    tls: bool,
    providers: &HashMap<String, Obj<'_>>,
    translate: &Obj<'_>,
    cert: &str,
) -> PyResult<Setup> {
    let empty = || Ok((vec![], String::new()));
    if key.is_empty() || stored.is_none() {
        return empty();
    }
    let upstream = stored
        .getattr("upstream")?
        .extract::<Option<String>>()?
        .unwrap_or_default();
    let mut models = stored.getattr("models")?.extract::<Vec<String>>()?;
    let (protocol, subscription) = match upstream.as_str() {
        "claude-subscription" => ("anthropic".to_owned(), true),
        "chatgpt-subscription" => ("responses".to_owned(), true),
        _ => {
            let Some(provider) = providers.get(&upstream) else {
                return empty();
            };
            if models.is_empty() {
                models = provider.getattr("models")?.extract()?;
            }
            (provider.getattr("protocol")?.extract()?, false)
        }
    };
    let model = models.first().map_or("", String::as_str);
    let url = format!("{base}agent/openai/v1");
    let settings = match protocol.as_str() {
        "anthropic" => {
            let mode = if subscription {
                "claude_sub"
            } else {
                "claude_code"
            };
            vec![(mode, claude(base, key, model, cert, subscription)?)]
        }
        "responses" => {
            let comment = translate.call1(("# PowerShell, перед запуском codex:",))?;
            vec![(
                "codex",
                codex(&url, key, model, cert, subscription, comment.extract()?)?,
            )]
        }
        _ => {
            let greeting = translate.call1(("Привет",))?.extract::<String>()?;
            let sdk = format!(
                "from openai import OpenAI\n\nclient = OpenAI(base_url={}, api_key={})\nreply = client.chat.completions.create(model={}, messages=[{{\"role\": \"user\", \"content\": {}}}])",
                json(&url)?,
                json(key)?,
                json(model)?,
                json(greeting)?,
            );
            vec![("opencode", opencode(&url, key, model)?), ("sdk", sdk)]
        }
    };
    let family = if protocol == "anthropic" {
        "anthropic"
    } else {
        "openai"
    };
    let ca = if tls {
        format!("--cacert \"{cert}\" ")
    } else {
        String::new()
    };
    let check =
        format!("curl {ca}-H \"X-Cleaner-Key: {key}\" {base}agent/{family}/v1/cleaner/check");
    Ok((settings, check))
}

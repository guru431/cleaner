<p align="center">
  <img src="cleaner/web/static/favicon.svg" alt="Cleaner" width="88" height="88">
</p>

<h1 align="center">Cleaner</h1>

<p align="center">
  <strong>Reversible redaction for AI chats, documents and coding agents.</strong><br>
  Replace sensitive details before sending a prompt to a cloud model. Restore them in the reply on your own server.
</p>

<p align="center">
  <a href="README.md"><strong>English</strong></a> · <a href="README.ru.md">Русский</a><br>
  <a href="#features">Features</a> · <a href="#screenshots">Screenshots</a> ·
  <a href="#getting-started">Getting started</a> · <a href="#architecture">Architecture</a> ·
  <a href="#documentation">Documentation</a>
</p>

<p align="center">
  <img src="docs/badges/hosting.svg" alt="self-hosted · Windows · Linux">
  <img src="docs/badges/backend.svg" alt="backend · FastAPI">
  <img src="docs/badges/storage.svg" alt="storage · SQLite">
  <img src="docs/badges/agents.svg" alt="agents · Claude Code · Codex · OpenCode">
</p>

[![Cleaner showing a courier request and a draft reply, with the original contact details on the left and the model's labels on the right](docs/screenshots/conversation.png)](docs/screenshots/conversation.png)

A courier needs a name, an email address and a phone number. A model drafting the pickup note can work with `<PERSON_1>`, `<EMAIL_1>` and `<PHONE_1>`. In the example above, the model keeps the pickup time, and Cleaner puts Avery Morgan’s details back into the finished note.

Cleaner uses **pseudonymization**. Each chat has its own encrypted table of replacements, so the same contact keeps the same label across follow-up questions. You can [try this without a provider key](#try-it-without-a-model), connect a model in the web app, use [Studio](docs/studio-api.md) or route a coding agent through Cleaner.

> **Review the outgoing text.** Cleaner checks for known originals and blocked data types. It can miss unfamiliar names, and the remaining context can still identify someone. Remove details the model doesn't need.

## Features

### Review and correct replacements

- Compare the original with the sanitized text. Select a highlight to see its match in the other panel, which detector found it and which rule applies. Search both panels or filter by data type.
- Mask a missed phrase throughout the chat, correct a false match or split two people with the same name. The **Replacement table** links each value to its occurrences. In ordinary chats you can merge alternative spellings and choose what to restore.
- Open **Show cleaned text only** for screen sharing. This view leaves out the original text, chat titles and other conversations.
- Edit the source, the model’s reply or your restored draft. Cleaner uses your chosen version in later turns. If rules change, you can run the chat through them again.

### Documents, scans and configuration files

- Add up to **10 files** from multiple folders in one batch, **50 MiB total** by default. Cleaner extracts text from PDF, DOCX, XLSX, PPTX, CSV, HTML, EML, MSG and plain text. Download the cleaned text as `.txt`. The original document stays unchanged.
- Paste a screenshot or upload PNG, JPEG or a scanned PDF for OCR through a configured local gateway. Check which pages were read, skipped or flagged for review.
- Keep CSV as text or turn it into a Markdown table. Cleaner skips hidden Word text, hidden Excel rows, columns and sheets, and hidden PowerPoint slides. It also checks visible sheet names. EML processing includes Cc and Reply-To and omits Bcc.
- Turn on **Hide all .env values and comments** to mask even short strings and numbers. Use one `NAME=value` assignment per line. Unsupported syntax stops processing and reports the line number.

### Send a prompt and restore the reply

- **Manual transfer.** Copy a single cleaned message or assemble a whole conversation with role labels. Paste it into the model of your choice, then paste the reply back into the same Cleaner chat.
- **Connected provider.** Choose a connection and model in **Advanced mode**. Inspect the system instructions and messages, exclude anything unnecessary and confirm the request. Compare the streaming restored answer with the text the model returned.
- **Local model.** An explicit local request sends original text to your configured local gateway. Gateways outside loopback require HTTPS. Check the host and confirm sending originals before asking a model on another server. The same gateway can also provide OCR, an extra detection pass and a residual risk check.

### Studio, API and coding agents

- **Studio** supports manual redaction and restoration, plus cleaning for Chat and Translation. With Studio sign-in enabled, the same Studio account can open its Cleaner chats in either interface.
- The [text API](docs/studio-api.md) lets a client preview a request, adjust replacements for that context and submit the approved version with a short-lived encrypted receipt. A personal Cleaner key gives access to selected connections and models. In a separate mode, Studio supplies the provider address and key with each request.
- **Claude Code, Codex and OpenCode** can use the [agent gateway](docs/superpowers/specs/2026-10-28-cleaner-api-agents-design.md) through supported Anthropic Messages, OpenAI Chat Completions and Responses routes. Cleaner processes supported text fields automatically. Inspect the request log to compare what the agent and the provider saw.

### Administration and quality

- Choose which types to **mask and restore**, **mask without restoring**, **block** or **skip**. Add patterns and dictionaries for recurring names, internal terms and exceptions. Preview the impact of rule changes.
- Save reviewed examples to a reference dataset, measure detection by layer and check how often each model preserves labels.
- Manage users, personal API keys and audit events. On a shared installation, administrators can allow or revoke individual addresses and subnets within the server’s configured client networks.

## Screenshots

Click any image for the full-size view. The [complete gallery](docs/screenshots/README.md) includes a tablet view and instructions for reproducing the captures.

| Review a match | Find every occurrence |
| --- | --- |
| [![Why Cleaner masked an email address](docs/screenshots/review.png)](docs/screenshots/review.png) | [![Names and email addresses linked to rows in a print schedule](docs/screenshots/replacements.png)](docs/screenshots/replacements.png) |
| **Files and detection layers** | **Preview before sending** |
| [![A sanitized CSV schedule and the file upload panel](docs/screenshots/advanced.png)](docs/screenshots/advanced.png) | [![Selected messages and the exact prompt for a connected model](docs/screenshots/send.png)](docs/screenshots/send.png) |
| **Strict .env masking** | **Agent request log** |
| [![Configuration with values and comments replaced by labels](docs/screenshots/config.png)](docs/screenshots/config.png) | [![Agent and provider views of the same exchange](docs/screenshots/agent-ledger.png)](docs/screenshots/agent-ledger.png) |
| **Policies by data type** | **Network access** |
| [![Masking and restoration rules for each type](docs/screenshots/policies.png)](docs/screenshots/policies.png) | [![Allowed and excluded example networks](docs/screenshots/networks.png)](docs/screenshots/networks.png) |

<p align="center">
  <a href="docs/screenshots/review-mobile.png"><img src="docs/screenshots/review-mobile.png" alt="Inspect a replacement on a phone" width="260"></a>
  &nbsp;
  <a href="docs/screenshots/conversation-mobile.png"><img src="docs/screenshots/conversation-mobile.png" alt="Compare the restored and model replies on a phone" width="260"></a>
</p>

The interface supports **English and Russian**. Switch languages at sign-in or in the header. Screenshots show the English interface in dark mode with fictional data.

## Getting started

Run the commands for your platform from the repository root. The web app and manual transfer work without a cloud account.

| Component | Requirement |
| --- | --- |
| Python | CPython 3.14 on Windows or 3.12 on Linux x86-64. Each platform has its own pinned dependencies. |
| Storage | Local disk for SQLite in `data/` and about 2 GB for downloaded models in `models/`. |
| Optional services | A cloud connection for direct sending. A local gateway with `CLEANER_GATEWAY_KEY` for OCR, local model requests and additional checks. |

### Local installation

Cleaner uses the [Rust core](docs/rust.md) by default. From a source checkout, build the core with Rust stable and a system linker before launching the Python service.

Run `init` once. It asks for the administrator password and writes the master key to a new file in your home directory. Keep this file outside the repository and separate from the database. The model download needs internet access.

<details open>
<summary>Windows · PowerShell</summary>

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --require-hashes -r requirements.txt -r requirements-dev.txt
.\.venv\Scripts\python.exe native/build.py
.\.venv\Scripts\python.exe -m cleaner init --admin dev --env-file "$HOME\cleaner-dev.env"
.\.venv\Scripts\python.exe -m cleaner models download
```

Load the generated key into the current process each time you start Cleaner.

```powershell
$env:CLEANER_MASTER_KEY = ([IO.File]::ReadAllText("$HOME\cleaner-dev.env").Trim() -split '=', 2)[1]
.\.venv\Scripts\python.exe -m cleaner serve
```

When GLiNER first loads on Python 3.14, PyTorch may issue a `FutureWarning` about `torch.jit.script`. The pinned versions were tested on CPython 3.14.7.

</details>

<details>
<summary>Linux · Bash</summary>

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements-linux.txt -r requirements-dev-linux.txt
.venv/bin/python native/build.py
.venv/bin/python -m cleaner init --admin dev --env-file "$HOME/cleaner-dev.env"
.venv/bin/python -m cleaner models download
```

Load the generated key into the current shell each time you start Cleaner.

```bash
set -a
. "$HOME/cleaner-dev.env"
set +a
.venv/bin/python -m cleaner serve
```

</details>

### Try it without a model

1. Open `http://127.0.0.1:5464`, sign in as `dev` and choose **New chat**.
2. Enter `Send the schedule to avery@lumen.example.` and select **Sanitize**. The address should become `<EMAIL_1>`. Choose **Review replacements** to see why.
3. Back in the same chat, paste `The schedule is ready for <EMAIL_1>.` into **Reply with replacements** and select **Restore**. The draft should now read `The schedule is ready for avery@lumen.example.`

To send directly, add an enabled provider and model under **Settings → Cloud connections**. For a shared Linux installation, follow the [deployment guide](docs/deployment.md) for systemd, TLS, allowed networks and recovery. Use `backup` for database copies and store the encrypted `key export` separately.

### Development

```powershell
.\.venv\Scripts\python.exe -m pytest
.\.venv\Scripts\python.exe -m pytest -n 0 -m "not manual"
```

The first command runs the [fast suite](tests/) with a 60-second budget. The second includes integration tests. On Linux use `.venv/bin/python`. See [component checks and benchmarks](docs/development.md#проверки) for the commands to run after specific changes.

The [capture script](scripts/capture_screenshots.py) uses Playwright and Chromium to [rebuild the gallery](docs/screenshots/README.md#reproduce) without connecting to a running Cleaner instance.

## Architecture

```mermaid
flowchart LR
    Client["Browser, Studio or agent"] -->|Original text| Mask["Detect and replace"]
    Mask -->|Checked text| Model["Cloud model"]
    Model -->|Reply with labels| Restore["Restore values"]
    Restore -->|Local reply| Client
    Mask --> Map[("Encrypted mapping in SQLite")]
    Map --> Restore
```

Cleaner runs a [FastAPI application](cleaner/) with a local SQLite database. When you use a cloud model, it receives the prepared text. Cleaner looks up labels in the chat’s mapping and restores values according to the active policies.

| Detection layer | Examples |
| --- | --- |
| 1. Structured rules | Email addresses, phone numbers and document identifiers |
| 2. Secrets | Credentials, tokens and keys recognized by format or context |
| 3. Infrastructure and dictionaries | Hostnames, network addresses and user-defined terms |
| 4. Local entity recognition | Names and organizations detected by CPU models running offline |
| 5. Optional local LLM | Additional sensitive passages identified through the local gateway |

Hostnames and private addresses can use structured substitutes so the model can follow relationships between machines. Some network structure remains visible. Review the [processing boundaries](docs/architecture.md) before sharing technical material.

## Documentation

The technical guides are in Russian.

| Guide | What it covers |
| --- | --- |
| [Русское описание](README.ru.md) | Complete project overview in Russian |
| [Screenshot gallery](docs/screenshots/README.md) | Desktop, tablet and phone captures, with reproduction steps in both languages |
| [Deployment](docs/deployment.md) | Linux service, TLS, network access, Studio sign-in, backups and key rotation |
| [Architecture](docs/architecture.md) | Components, data storage and limits of protection |
| [Studio API](docs/studio-api.md) | Preview, confirmation, streaming, manual transfer and provider modes |
| [Agent gateway](docs/superpowers/specs/2026-10-28-cleaner-api-agents-design.md) | Protocols, supported fields, key modes and limitations |
| [Quality control](docs/quality-control.md) | Reference datasets, evaluation and baselines |
| [Requirements](TZ.md) | Functional requirements and acceptance criteria |
| [Publication](docs/publication.md) | Public repository contents and private deployment settings |

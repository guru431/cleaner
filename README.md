<p align="center">
  <img src="cleaner/web/static/favicon.svg" alt="" width="80" height="80">
</p>

<h1 align="center">Cleaner</h1>

<p align="center">
  <strong>Keep sensitive details local when working with cloud AI.</strong><br>
  Self-hosted pseudonymization for text, documents and AI agent traffic, with encrypted mappings and response restoration.
</p>

<p align="center">
  <strong>English</strong> · <a href="README.ru.md">Русский</a><br>
  <a href="#features">Features</a> · <a href="#screenshots">Screenshots</a> ·
  <a href="#getting-started">Getting started</a> · <a href="#documentation">Documentation</a>
</p>

[![Review screen with an original support ticket, highlighted replacements and an explanation of the selected match](docs/screenshots/review.png)](docs/screenshots/README.md)

Cleaner replaces sensitive details with labels such as `<EMAIL_1>` and `<PERSON_1>`, or with stand-in values that preserve the structure of hostnames and network addresses. The model can work with these references, and Cleaner uses the encrypted mapping to restore them in its reply. The same replacements persist within a conversation.

Use Cleaner from its web app, through the [Studio integration](docs/studio-api.md), or as a gateway for coding agents. The web interface supports English and Russian. Select **English** or **Русский** on the sign-in page or in the header. The browser remembers the choice.

## Features

### Review text and documents

- Paste text or upload files in Advanced mode. Cleaner extracts text from formats such as PDF, DOCX, XLSX, PPTX, HTML and email. Scanned PDFs and PNG/JPEG images can use OCR through a configured local gateway. The review screen reports partial extraction when it occurs.
- For pasted configuration with one `NAME=value` assignment per line, select **Hide all .env values and comments**. This masks values with arbitrary names, including short strings and numbers. Lines with unsupported syntax stop the cleanup and report their line number.
- Inspect original and cleaned text side by side. Search both panels, filter highlights by entity type, and select a replacement to see why it was made. Mask missed values, adjust a match, or reprocess the text after a rule change.
- Customize detection with entity policies, patterns and dictionaries. Use **Always mask** and **Never mask** entries for recurring names and terms, and set policies to hold text containing specified entity types.

### Send a request and restore the reply

- **Manual transfer.** Copy the cleaned text or the assembled dialogue into your model's own interface. Paste the model's reply back into the same chat to restore the mapped values. This workflow needs no configured cloud connection.
- **Connected provider.** Select a configured cloud connection and model, then preview the outgoing context. You can exclude items from the request. Cleaner checks the outgoing text for known originals and blocked types. The reply streams back with local restoration, and the chat keeps the model's original reply available for comparison.
- **Local model.** An explicit local-model request can work with the original text through your configured local gateway. The optional detection and risk-check features also use that gateway.

### Integrate applications and agents

- **Studio text API.** A personal Cleaner key gives Studio access to allowed connections and models. Studio can preview cleaned messages, apply context-specific edits, and send a confirmed request using a short-lived, single-use encrypted receipt. Cleaner streams the restored reply to Studio. Provider credentials for this mode stay in Cleaner.
- **Studio workspace.** With Studio sign-in configured, users can open Cleaner's manual transfer workspace from Studio using their Studio account. Cleaner keeps each user's chats and mappings separate.
- **Agent gateway.** Claude Code, Codex and OpenCode can use the supported Anthropic Messages, OpenAI Chat Completions or OpenAI Responses routes. Cleaner masks supported text fields in requests and restores mapped values in replies. The request ledger shows the agent-side text and the provider-side text together. Agent mode and provider compatibility are described in the [gateway specification](docs/superpowers/specs/2026-10-28-cleaner-api-agents-design.md).

## Screenshots

All captures show the English interface in dark mode with fictional data. Open an image at full size or visit the [complete gallery](docs/screenshots/README.md) for the replacement table, the tablet view and capture details.

| Conversation and restored reply | Advanced mode and file upload |
| --- | --- |
| [![Original and sanitized request with the model reply before and after restoration](docs/screenshots/conversation.png)](docs/screenshots/conversation.png) | [![Advanced mode with detection controls, cloud model and file upload options](docs/screenshots/advanced.png)](docs/screenshots/advanced.png) |
| **Agent request ledger** | **Entity policies** |
| [![Agent and provider views of a request and reply](docs/screenshots/agent-ledger.png)](docs/screenshots/agent-ledger.png) | [![Per-type policies for masking, restoring, blocking and skipping](docs/screenshots/policies.png)](docs/screenshots/policies.png) |

## Getting started

Use CPython 3.12 on Linux x86_64. Windows testing used CPython 3.14.7. GLiNER loads Transformers code that calls torch.jit.script, which raises a PyTorch compatibility warning on Python 3.14. Model loading and inference were verified with the pinned packages. The dependency lock files include hashes and are separate for Windows and Linux. The local named-entity and document models take about 2 GB of disk space.

For development, keep the master key in your home directory outside `data/`. Check older installations for a key file before copying the whole directory. Use `backup` and keep the encrypted key export separate from the backup. In service deployments only root reads the key file.

<details open>
<summary>Windows · PowerShell</summary>

```powershell
python -m venv .venv
.venv/Scripts/python.exe -m pip install --require-hashes -r requirements.txt -r requirements-dev.txt
.venv/Scripts/python.exe -m cleaner init --admin dev --env-file "$HOME/cleaner-dev.env"
.venv/Scripts/python.exe -m cleaner models download
```

Initialization prompts for the administrator password and writes the master key into a restricted environment file. Load that generated variable into the current PowerShell process before starting Cleaner.

```powershell
$name, $value = (Get-Content -LiteralPath "$HOME/cleaner-dev.env" -TotalCount 1) -split '=', 2
[Environment]::SetEnvironmentVariable($name, $value, 'Process')
.venv/Scripts/python.exe -m cleaner serve
```

</details>

<details>
<summary>Linux · Bash</summary>

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements-linux.txt -r requirements-dev-linux.txt
.venv/bin/python -m cleaner init --admin dev --env-file "$HOME/cleaner-dev.env"
.venv/bin/python -m cleaner models download
set -a
. "$HOME/cleaner-dev.env"
set +a
.venv/bin/python -m cleaner serve
```

</details>

Open `http://127.0.0.1:5464` and sign in. Create a chat, paste a short example and choose **Review replacements** to inspect the replacements. You can try the manual workflow immediately. To send through Cleaner, add an enabled provider and model under **Settings → Cloud connections**. For the local LLM pass or OCR, configure the local gateway and provide `CLEANER_GATEWAY_KEY` through the service environment.

Use **Files** to add documents from multiple folders. Cleaner skips hidden Word runs, hidden Excel rows, columns and sheets, and hidden PowerPoint slides. Visible sheet names are sanitized along with their tables. CSV files can be rendered as Markdown tables or kept as text. EML processing includes Cc and Reply-To and omits Bcc. Review the omissions for each included file before sharing the request.

If a pattern change blocks an earlier message, review it and run sanitization again. When editing a model reply, you can keep your manual revision or accept the new restoration. The selected version is used in subsequent turns.

The development server binds to loopback by default, with local files under `data/` and models under `models/`. For a shared Linux installation with systemd, TLS, an explicit client-network list and egress rules, follow the [deployment guide](docs/deployment.md).

## How it works

| Layer | What it detects |
| --- | --- |
| 1. Structured rules | Email addresses, phone numbers and other values with recognizable formats |
| 2. Secrets | Credentials, tokens and keys recognized by format or context |
| 3. Infrastructure and dictionaries | Network identifiers, hostnames and configured words or phrases |
| 4. Local named-entity recognition | Names and other entities detected by CPU models running offline |
| 5. Local LLM | Additional sensitive spans identified through a configured local gateway |

Cleaner merges detections and applies the active policies, assigns replacements in the chat, and keeps the original-to-replacement mapping encrypted in local SQLite. It checks outgoing content for known originals and policy blocks. During restoration, recognizable replacements in a reply are matched using the same chat context.

Pseudonymization depends on what the detectors and policies recognize. Review the actual outgoing text before sending, especially for domain-specific names, indirect identifiers and partially extracted documents.

## Development

```powershell
.venv/Scripts/python.exe -m pytest
.venv/Scripts/python.exe -m pytest -n 0 -m "not manual"
```

The first command runs the fast suite, with a 60-second budget. The second includes integration tests. Use `.venv/bin/python` on Linux. [CLAUDE.md](CLAUDE.md) lists targeted verification commands for the pipeline, Studio API and agent gateway.

| Directory | Contents |
| --- | --- |
| [`cleaner/`](cleaner/) | Detection, restoration, document ingestion, encrypted storage, web app and API |
| [`deploy/`](deploy/) | Linux installer, systemd units, network controls and server checks |
| [`scripts/`](scripts/) | Component checks and public evaluation dataset tooling |
| [`tests/`](tests/) | Automated checks and synthetic fixtures |

## Documentation

| Guide | Contents |
| --- | --- |
| [Requirements](TZ.md) | Functional requirements, security boundaries and acceptance criteria |
| [Architecture](docs/architecture.md) | Components, storage and security boundaries |
| [Agent gateway](docs/superpowers/specs/2026-10-28-cleaner-api-agents-design.md) | Protocol support, key modes, request boundaries and limitations |
| [Studio API](docs/studio-api.md) | Preview and send, encrypted receipts, streaming and manual transfer |
| [Deployment](docs/deployment.md) | Linux installation, TLS, network rules, Studio sign-in and key rotation |
| [Quality control](docs/quality-control.md) | Reference data, evaluation runs and baselines |
| [Publication](docs/publication.md) | Public repository contents and release checks |

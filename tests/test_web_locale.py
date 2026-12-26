"""English UI preferences follow each browser through sign-in and full and partial page renders."""
import re
from html import unescape
from string import Formatter
from urllib.parse import urljoin

from jinja2 import nodes

from cleaner.web.deps import templates
from cleaner.web.i18n import _ENGLISH, english, error_text


def test_templates_have_translations_and_matching_format_fields():
    formatter = Formatter()

    def fields(message):
        return {name for _, name, _, _ in formatter.parse(message) if name is not None}

    for filename in templates.env.list_templates():
        source, _, _ = templates.env.loader.get_source(templates.env, filename)
        for call in templates.env.parse(source).find_all(nodes.Call):
            if not isinstance(call.node, nodes.Name) or call.node.name != "_" or not call.args:
                continue
            message = call.args[0]
            if isinstance(message, nodes.Const):
                assert message.value in _ENGLISH, (filename, call.lineno, message.value)
                assert fields(message.value) == fields(_ENGLISH[message.value]), (filename, message.value)


def test_home_keeps_language_and_nested_errors_are_translated(ivan):
    target = ivan.get("/", lang="en").headers["location"]
    assert_language(ivan.get(target), "en")
    assert_language(ivan.get("/chats"), "en")
    assert error_text(english, "Слой 5: локальная модель ответила 502") == "Layer 5: The local model returned HTTP 502"

def switch(response, target):
    link = re.search(r'<a class="language-switch" href="([^"]+)" lang="' + target + '"', response.text)
    assert link
    return urljoin(str(response.request.url), unescape(link.group(1)))


def assert_language(response, language):
    assert response.status_code == 200
    assert response.headers["content-language"] == language
    assert f'<html lang="{language}">' in response.text


def test_language_choice_survives_login_logout_and_preserves_filters(browser):
    user = browser()
    user.user("ivan")
    login = user.get("/login")
    assert_language(login, "ru")
    assert "Войти" in login.text

    english = user.get(switch(login, "en"))
    assert_language(english, "en")
    assert "Sign in" in english.text and "data-messages=" in english.text
    assert user.login("ivan").status_code == 303
    chats = user.post("/chats/search?kind=agent", q="пример & test")
    assert_language(chats, "en")
    assert ">Chats</a>" in chats.text and ">My sessions</a>" in chats.text

    error = user.get("/settings")
    assert error.status_code == 403
    assert "This section is available to administrators only" in error.text
    assert_language(browser().get("/login"), "ru")
    assert_language(user.get("/chats", lang="de"), "en")

    russian_url = switch(chats, "ru")
    assert "kind=agent" in russian_url and "q=" not in russian_url
    russian = user.get(russian_url)
    assert_language(russian, "ru")
    assert_language(user.get(switch(russian, "en")), "en")
    assert user.post("/logout").status_code == 303
    assert_language(user.get("/login"), "en")


def test_english_review_displays_original_text_and_keeps_api_language(ivan, repo):
    assert_language(ivan.get("/chats", lang="en"), "en")
    chat = ivan.chat("Мой заголовок")
    assert ivan.post(f"/chats/{chat}/input", text="Контакт a@x.example").status_code == 303
    [item] = repo.items(chat)
    review = ivan.get(f"/chats/{chat}/items/{item.id}")
    assert_language(review, "en")
    assert "Мой заголовок" in review.text and "Контакт" in review.text and "a@x.example" in review.text
    assert "Original" in review.text and "Скопировать" not in review.text

    api_error = ivan.get("/api/v1/chats", lang="en")
    assert api_error.status_code == 401
    assert api_error.json()["error"]["message"] == "Нужен действующий ключ доступа"
    assert "content-language" not in api_error.headers


def test_english_admin_page_and_polled_fragment(boss):
    assert_language(boss.get("/settings", lang="en"), "en")
    page = boss.get("/settings/providers")
    assert_language(page, "en")
    assert "Cloud connections" in page.text
    fragment = boss.get("/settings/service")
    assert fragment.status_code == 200 and fragment.headers["content-language"] == "en"
    assert "<html" not in fragment.text
    assert "Agent gateway" in fragment.text


def test_generated_titles_follow_the_web_language(ivan, repo, clock):
    assert_language(ivan.get("/chats", lang="en"), "en")
    chat = ivan.chat("")
    assert "Chat from " in ivan.get(f"/chats/{chat}").text
    assert repo.chat(chat).title.startswith("Чат от ")

    user = repo.user_by_login("ivan")
    title = f"Агент: my-key, {clock.now():%d.%m.%Y}"
    agent = repo.create_chat(user.id, title, kind="agent")
    assert "Agent: my-key," in ivan.get(f"/chats/{agent}").text
    assert repo.chat(agent).title == title


def test_locales_cover_browser_messages_and_preserve_parameters():
    from pathlib import Path
    from cleaner.web.i18n import CLIENT_MESSAGES

    static = Path(__file__).resolve().parents[1] / "cleaner" / "web" / "static"
    source = "\n".join(script.read_text(encoding="utf-8") for script in static.glob("*.js"))
    literal = set(re.findall(r'uiText\("([^"]+)"', source))
    for first, second in re.findall(r'(?:uiText\(|const message = )[^;?]*?\?\s*"([^"]+)"\s*:\s*"([^"]+)"', source):
        literal.update((first, second))
    assert literal == set(CLIENT_MESSAGES)
    for key, translation in _ENGLISH.items():
        assert sorted(re.findall(r"\{[\w.]+\}", key)) == sorted(re.findall(r"\{[\w.]+\}", translation)), key
        assert sorted(re.findall(r"%\w", key)) == sorted(re.findall(r"%\w", translation)), key


def test_server_error_literals_are_translated():
    import ast
    from pathlib import Path
    from cleaner.web.routes_settings import SECTIONS

    for group, links in SECTIONS:
        assert group in _ENGLISH
        for _, name, hint in links:
            assert name in _ENGLISH and hint in _ENGLISH
    root = Path(__file__).resolve().parents[1] / "cleaner"
    missing = []
    for path in root.rglob("*.py"):
        indices = dict(DetectorError=0, ExtractError=0, SendRefused=0, TextTooLong=0, LocalLLMError=1, EditRefused=0)
        if path.name not in {"routes_agent.py", "routes_api.py", "routes_manual.py"}:
            indices["HTTPException"] = 1
        source = path.read_text(encoding="utf-8")
        if not any(name in source for name in indices):
            continue
        tree = ast.parse(source)
        for call in ast.walk(tree):
            if not isinstance(call, ast.Call) or not isinstance(call.func, ast.Name):
                continue
            index = indices.get(call.func.id)
            if index is None or len(call.args) <= index:
                continue
            node = call.args[index]
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and re.search("[А-Яа-я]", node.value):
                if re.search("[А-Яа-я]", error_text(english, node.value)):
                    missing.append((path.name, node.lineno, node.value))
    assert not missing, "\n".join(map(str, missing))


def test_dynamic_errors_and_dates_follow_the_language():
    from datetime import timezone
    from cleaner.web.deps import _local

    for message in (
        "Документ слишком большой: его текст заведомо длиннее 700 знаков. Разделите его на части",
        "Файл больше 20 МБ", "пароль короче 12 знаков", "Слой 5: локальная модель ответила 502",
        "Текст 3 ещё обрабатывается: дождитесь очистки", "Подключение «Example» выключено администратором",
        "Строка 17 не подходит для строгой очистки .env", "шаблон «Example» выполняется слишком долго",
    ):
        assert not re.search("[А-Яа-я]", error_text(english, message)), message
    assert _local("2025-01-02T03:04:00Z", timezone.utc, "en") == "2025-01-02 03:04"

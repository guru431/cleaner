"""Ключ вида client для Studio (план 2026-11-22, задача 1): выпуск только администратором, на /api/v1 — только
создание и удаление контекстов; чаты client не видны прочим ключам владельца."""
import re

import pytest
from argon2 import PasswordHasher

from cleaner import __main__ as cli
from cleaner.agent_service import CLIENT, gateway_access
from cleaner.storage import crypto, db
from cleaner.storage.repo import Repository
from cleaner.web import auth

KEY = re.compile(r"ck_[A-Za-z0-9_-]{43}")


class ClientApi:
    """Программа с ключом client: свой клиент без cookie, ключ — заголовком X-Cleaner-Key."""

    def __init__(self, client, key: str, repo: Repository):
        self.client, self.key, self.repo = client, key, repo

    def request(self, method: str, path: str, json=None):
        return self.client.request(method, path, json=json, headers={"X-Cleaner-Key": self.key})

    def post(self, path: str, json=None):
        return self.request("POST", path, json)

    def delete(self, path: str):
        return self.request("DELETE", path)


@pytest.fixture
def api_client(browser, repo):
    """Ключ client администратора boss; пользователь создаётся, если его нет."""
    user = repo.user_by_login("boss")
    user_id = user.id if user else repo.create_user("boss", auth.hash_password("пароль-для-тестов"), "admin")
    key = auth.new_api_key()
    repo.add_api_key(user_id, "Studio", auth.token_hash(key), key[-4:], CLIENT)
    return ClientApi(browser().client, key, repo)


def test_only_admin_issues_client_key(repo):
    assert gateway_access(repo, "client", (), admin=True) == ("client", ())
    assert gateway_access(repo, "client", ("",), admin=True) == ("client", ())
    with pytest.raises(ValueError):
        gateway_access(repo, "client", (), admin=False)
    with pytest.raises(ValueError):
        gateway_access(repo, "client", ("gpt-5.5",), admin=True)        # модели — у провайдера из запроса


def test_client_key_creates_written_client_chat(api_client):
    response = api_client.post("/api/v1/chats", json={"title": "Studio"})
    assert response.status_code == 201
    chat_id = response.json()["id"]
    chat = api_client.repo.chat(chat_id)
    state, _ = api_client.repo.load_state(chat_id)
    assert chat.kind == "client" and state.written


def test_client_key_reaches_only_create_and_delete(api_client):
    chat_id = api_client.post("/api/v1/chats", json={"title": "Studio"}).json()["id"]
    closed = [
        ("GET", "/api/v1/chats"), ("GET", "/api/v1/models"),
        ("POST", f"/api/v1/chats/{chat_id}/texts"), ("POST", f"/api/v1/chats/{chat_id}/restore"),
        ("POST", f"/api/v1/chats/{chat_id}/rules"), ("POST", f"/api/v1/chats/{chat_id}/requests"),
        ("POST", f"/api/v1/chats/{chat_id}/requests/send"), ("POST", f"/api/v1/chats/{chat_id}/local-requests"),
        ("POST", f"/api/v1/chats/{chat_id}/local-requests/send"), ("POST", f"/api/v1/chats/{chat_id}/files"),
        ("GET", f"/api/v1/chats/{chat_id}/entities"), ("GET", f"/api/v1/chats/{chat_id}/items/x"),
        ("GET", f"/api/v1/chats/{chat_id}/answers/x/events"), ("POST", f"/api/v1/chats/{chat_id}/answers/x/stop"),
    ]
    for method, path in closed:
        assert api_client.request(method, path, json={}).status_code == 403, (method, path)
    assert api_client.repo.items(chat_id) == []
    assert api_client.delete(f"/api/v1/chats/{chat_id}").status_code == 204
    assert api_client.repo.chat(chat_id) is None


def test_client_key_does_not_delete_other_chats(api_client, api):
    """Ключ client удаляет только контексты client: обычный чат того же владельца — как чужой, 404."""
    other = api("boss", "admin")
    chat_id = other.post("/api/v1/chats", json={"title": "Отчёт"}).json()["id"]
    assert api_client.delete(f"/api/v1/chats/{chat_id}").status_code == 404
    assert api_client.repo.chat(chat_id) is not None


def test_other_keys_do_not_see_client_chats(api, api_client):
    other = api("boss", "admin")                        # тот же владелец, ключ без доступа к модели
    chat_id = api_client.post("/api/v1/chats", json={"title": "Studio"}).json()["id"]
    plain = other.post("/api/v1/chats", json={"title": "Отчёт"}).json()["id"]
    assert [c["id"] for c in other.get("/api/v1/chats").json()] == [plain]
    assert other.get(f"/api/v1/chats/{chat_id}/entities").status_code == 404
    assert other.post(f"/api/v1/chats/{chat_id}/texts", json={"text": "Иванов"}).status_code == 404
    assert other.delete(f"/api/v1/chats/{chat_id}").status_code == 404
    assert api_client.repo.chat(chat_id) is not None


def test_client_key_is_taken_only_from_x_cleaner_key(api_client):
    """Ревью M5: Authorization и x-api-key принадлежат провайдеру — ключ client в них не принимается и на /api/v1, и на
    маршрутах шлюза без провайдера."""
    client, key = api_client.client, api_client.key
    for headers in ({"Authorization": f"Bearer {key}"}, {"x-api-key": key}):
        assert client.post("/api/v1/chats", json={"title": "Studio"}, headers=headers).status_code == 401
        response = client.get("/agent/openai/v1/cleaner/chats/x/requests/y", headers=headers)
        assert response.status_code == 401 and response.json()["error"]["code"] == "client_login"
    assert api_client.post("/api/v1/chats", json={"title": "Studio"}).status_code == 201


def test_client_key_needs_the_admin_role_on_every_request(api_client):
    """Ревью M6: как у подписки (SEC-20) — учётка, лишённая роли администратора, ключ Studio теряет."""
    repo = api_client.repo
    boss = repo.user_by_login("boss")
    repo.create_user("other", "hash", "admin")                  # последнего администратора роли не лишить
    assert repo.set_role(boss.id, "user")
    assert api_client.post("/api/v1/chats", json={"title": "Studio"}).status_code == 403
    response = api_client.client.get("/agent/openai/v1/cleaner/check", headers={"X-Cleaner-Key": api_client.key})
    assert response.status_code == 403 and response.json()["error"]["code"] == "client_role"
    assert repo.audit_events("agent_refused")[0].details["reason"] == "client_role"


def test_keys_page_offers_client_mode_only_to_admin(ivan, boss, repo):
    label = "Studio: адрес провайдера в запросе"
    assert 'value="client"' in boss.get("/keys").text and label in boss.get("/keys").text
    assert 'value="client"' not in ivan.get("/keys").text and label not in ivan.get("/keys").text
    for fields in ({"key_mode": "client", "provider": "client"}, {"provider": "client"}):
        assert ivan.post("/keys", name="Studio", **fields).status_code == 400
    for mode, provider in (("client", ""), ("api", "client"), ("connection", "client"), ("subscription", "client")):
        assert boss.post("/keys", name="Studio", key_mode=mode, provider=provider).status_code == 400
    assert repo.api_keys() == []
    response = boss.post("/keys", name="Studio", key_mode="client", provider="client", restore_foreign="1", ner="1")
    assert response.status_code == 303
    shown = boss.get(response.headers["location"]).text
    key = KEY.search(shown).group(0)
    assert "/api/v1/chats" not in shown.split('id="issued-key"', 1)[1].split("</section>", 1)[0]   # GET /chats закрыт
    [stored] = repo.api_keys()
    assert (stored.upstream, stored.models, stored.hold_secrets) == ("client", (), True)
    assert stored.layers == {"ner": True, "llm": False}
    page = boss.get("/keys").text
    assert key not in page and label in page and "подключение удалено" not in page
    assert "Начать заново" not in page


@pytest.fixture
def home(tmp_path, monkeypatch):
    """Каталог установки, как у tests/test_cli.py: cleaner.toml, файл с паролем, быстрый Argon2."""
    monkeypatch.setattr(auth, "_hasher", PasswordHasher(time_cost=1, memory_cost=1024, parallelism=1))
    monkeypatch.setattr(cli, "_guard_network", lambda repo: None)
    monkeypatch.delenv(crypto.MASTER_KEY_ENV, raising=False)
    config = tmp_path / "cleaner.toml"
    config.write_text(f'[paths]\ndata_dir = "{(tmp_path / "data").as_posix()}"\n', encoding="utf-8")
    monkeypatch.setenv("CLEANER_CONFIG", str(config))
    (tmp_path / "secret.txt").write_text("длинный-пароль-1\n", encoding="utf-8")
    assert cli.main(["init", "--admin", "boss", "--env-file", str(tmp_path / "cleaner.env"),
                     "--password-file", str(tmp_path / "secret.txt")]) == 0
    _, value = (tmp_path / "cleaner.env").read_text(encoding="ascii").strip().split("=", 1)
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, value)
    return tmp_path, value


def test_cli_apikey_add_client(home, capsys, clock):
    path, master = home
    repo = Repository(db.connect(path / "data" / "cleaner.db"), crypto.master_key_from_env({crypto.MASTER_KEY_ENV: master}), clock)
    repo.create_user("ivan", auth.hash_password("пароль-для-тестов"), "user")
    repo.conn.close()
    capsys.readouterr()
    for extra in (["--subscription", "claude"], ["--provider", "нет"], ["--model", "gpt-5.5"]):
        assert cli.main(["apikey", "add", "boss", "--name", "Studio", "--client", *extra]) == 1, extra
    assert cli.main(["apikey", "add", "ivan", "--name", "Studio", "--client"]) == 1
    assert cli.main(["apikey", "add", "boss", "--name", "Studio", "--client"]) == 0
    assert KEY.fullmatch(capsys.readouterr().out.strip())
    assert cli.main(["apikey", "list"]) == 0
    assert capsys.readouterr().out.rstrip("\n").split("\t")[-1] == "client"
    repo = Repository(db.connect(path / "data" / "cleaner.db"), crypto.master_key_from_env({crypto.MASTER_KEY_ENV: master}), clock)
    [stored] = repo.api_keys()
    assert (stored.upstream, stored.models) == ("client", ())
    repo.conn.close()

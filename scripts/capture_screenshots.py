"""Rebuild the README gallery using the in-process test app and fictional data."""
from __future__ import annotations

import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import sys
from urllib.parse import urlsplit

from fastapi.testclient import TestClient
from playwright.sync_api import Error as PlaywrightError, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from cleaner.core.types import EntityType
from cleaner.storage import db
from cleaner.storage.repo import Provider, Repository
from cleaner.web import auth
from cleaner.web.app import create_app
from cleaner.web.jobs import Jobs
from cleaner.web.network_access import SETTING
from tests.conftest import Browser, FakeClock, FakeEngines, Immediate
from tests.stub_provider import StubProvider


PICKUP = """Write a pickup note for the courier.
Friday at 10 AM · Lumen Press
Contact: Avery Morgan
Email: avery@lumen.example
Phone: +1 (202) 555-0148"""
ANSWER = """Pickup at <ORG_1> on Friday at 10 AM.
Contact <PERSON_1> at <EMAIL_1>
or call <PHONE_1>."""


def seed(user: Browser, provider: StubProvider, clock: FakeClock):
    repo = user.repo
    owner = user.user("demo", "admin")
    user.login("demo")
    user.get("/chats", lang="en")
    for name in ("Avery Morgan", "Jules Chen", "Robin Ellis", "Sam Reed"):
        repo.add_dictionary("always", name, EntityType.PERSON)
    repo.add_dictionary("always", "Lumen Press", EntityType.ORG)

    connection = repo.add_provider(Provider("", "Demo provider", "openai", provider.url + "/v1",
                                            "bearer", "demo", ("assistant",)))
    key = auth.new_api_key()
    key_id = repo.add_api_key(owner, "Release notes", auth.token_hash(key), key[-4:],
                              upstream=f"provider:{connection}")
    provider.pieces = ["Ask <EMAIL_1> to review it."]
    response = user.client.post("/agent/openai/v1/chat/completions", headers={"X-Cleaner-Key": key}, json={
        "model": "assistant", "stream": True,
        "messages": [{"role": "user", "content": "Who reviews the build? Contact: builds@lumen.example"}],
    })
    assert response.status_code == 200 and "builds@lumen.example" in response.text
    assert "<EMAIL_1>" in provider.bodies() and "builds@lumen.example" not in provider.bodies()
    agent = "/chats/" + repo.api_key(key_id).chat_id

    clock.advance(minutes=12)
    config = "/chats/" + user.chat("Print preset (.env)")
    user.post(config + "/input", strict_config="yes", text=(
        "# Print queue for the Friday preview\n"
        "EDITION=weekend\nCOPIES=24\nPAPER=A3\nCOLOR_MODE=proof\n"
        "\n# Delivery instructions\nDESK=west\nFLOOR=2\nNOTIFY=print@lumen.example"))

    clock.advance(minutes=15)
    team = "/chats/" + user.chat("Print schedule")
    user.upload(team + "/upload", "schedule.csv", (
        "Time,Task,Owner,Email\n"
        "09:00,Proofs,Avery Morgan,avery@lumen.example\n"
        "10:00,Pickup,Jules Chen,jules@lumen.example\n"
        "12:00,Binding,Robin Ellis,robin@lumen.example\n"
        "15:00,Dispatch,Sam Reed,sam@lumen.example\n").encode())
    user.post(team + "/input", text="Draft a short reminder for each person. Keep the times and email addresses.")
    user.post(team + "/provider", choice=connection + "|assistant")

    clock.advance(minutes=18)
    chat = "/chats/" + user.chat("Courier pickup")
    review = user.post(chat + "/input", text=PICKUP).headers["location"]
    return chat, review, team, config, agent


def capture(output: Path, user: Browser, provider: StubProvider, clock: FakeClock):
    chat, review, team, config, agent = seed(user, provider, clock)
    manifest = []
    errors = []

    def serve(route):
        request = route.request
        url = urlsplit(request.url)
        if url.netloc != "localhost" or request.method != "GET":
            errors.append(f"Unexpected request: {request.method} {url.netloc}")
            return route.abort()
        response = user.client.get(url.path + ("?" + url.query if url.query else ""), follow_redirects=True)
        if response.status_code != 200:
            errors.append(f"{url.path}: {response.status_code}")
        route.fulfill(status=response.status_code, content_type=response.headers["content-type"], body=response.content)

    def visit(path):
        page.goto("http://localhost" + path)
        assert not errors, errors
        assert page.locator("html").get_attribute("lang") == "en"

    def save(name):
        page.mouse.move(0, 0)
        page.evaluate("document.fonts.ready")
        assert not errors, errors
        assert page.evaluate("getComputedStyle(document.documentElement).colorScheme === 'dark'")
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1"), name
        page.screenshot(path=output / f"{name}.png", animations="disabled")
        manifest.append(dict(file=f"{name}.png", viewport=page.viewport_size, language="en",
                             theme="dark", mobile=mobile, deviceScaleFactor=2))

    output.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as pw:
        try:
            browser = pw.chromium.launch(headless=True, executable_path=os.getenv("CLEANER_TEST_CHROMIUM") or None)
        except PlaywrightError as exc:
            raise SystemExit("Не удалось запустить Chromium. Выполните python -m playwright install chromium "
                             "или задайте CLEANER_TEST_CHROMIUM с путём к браузеру.\n" + str(exc)) from None
        for width, height in ((1440, 1000), (768, 1024), (390, 844)):
            mobile = width < 1000
            page = browser.new_page(viewport=dict(width=width, height=height), device_scale_factor=2,
                                    is_mobile=mobile, has_touch=mobile, color_scheme="dark", service_workers="block")
            page.set_default_timeout(5000)
            page.on("pageerror", lambda exc: errors.append(str(exc)))
            page.route("**/*", serve)
            if not mobile:
                page.add_init_script("localStorage.setItem('cleaner-view', 'text-large ui-large')")
            visit(review)
            if width == 390:
                page.locator("[data-review-pane=sanitized]").click()
            page.locator("#sanitized mark").filter(has_text="<EMAIL_1>").click()
            assert "<EMAIL_1>" in page.locator("#why").inner_text()
            if mobile:
                save("review-mobile" if width == 390 else "review-tablet")
                if width == 390:
                    visit(chat)
                    save("conversation-mobile")
                page.close()
                continue
            save("review")
            digest = page.locator(".mark-reviewed [name=digest]").input_value()
            user.post(review + "/reviewed", digest=digest)
            user.post(chat + "/answer", answer=ANSWER)
            visit(chat)
            original = page.locator("pre[id^=original-]").inner_text()
            cleaned = page.locator("pre[id^=clean-]").inner_text()
            restored = page.locator("pre[id^=local-]").inner_text()
            for value, label in (("Lumen Press", "ORG"), ("Avery Morgan", "PERSON"),
                                 ("avery@lumen.example", "EMAIL"), ("+1 (202) 555-0148", "PHONE")):
                assert value in original and value in restored
                assert value not in cleaned and f"<{label}_1>" in cleaned
            feed = page.locator(".conversation-feed")
            overflow = feed.evaluate("el => el.scrollHeight - el.clientHeight")
            if overflow > 1:
                page.set_viewport_size(dict(width=width, height=height + overflow + 10))
            save("conversation")

            page.set_viewport_size(dict(width=width, height=height))
            visit(team + "/advanced#files")
            page.locator("[data-tab=file]").click()
            save("advanced")
            visit(team + "/send")
            assert page.locator("[data-deliver]").is_visible()
            assert "@lumen.example" not in page.locator("main").inner_text()
            save("send")
            visit(team + "/entities")
            rows = page.locator("#entities-table tbody tr")
            assert rows.count() == 8
            for value in ("avery@lumen.example", "Avery Morgan"):
                rows.filter(has_text=value).locator("td.num summary").click()
            save("replacements")
            visit(config)
            page.locator("[name=strict_config]").check()
            save("config")
            visit(agent)
            for summary in page.locator("td details > summary").all():
                summary.click()
            save("agent-ledger")
            visit("/settings/policies")
            save("policies")
            visit("/settings/networks")
            save("networks")
            page.close()
        browser.close()
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "docs" / "screenshots")
    args = parser.parse_args()
    # The demo must never bind the service's update socket, even inside its environment.
    os.environ.pop("CLEANER_DRAIN_SOCKET", None)
    clock = FakeClock()
    with closing(db.connect(":memory:")) as conn, StubProvider() as provider:
        db.migrate(conn)
        repo = Repository(conn, os.urandom(32), clock)
        repo.set_setting(SETTING, "192.0.2.0/24 198.51.100.0/26 203.0.113.42/32")
        app = create_app(repo, clock, secure_cookies=False, engines=FakeEngines(), jobs=Jobs(Immediate()),
                         files=Jobs(Immediate()), client_networks="192.0.2.0/24 198.51.100.0/25 203.0.113.42/32")
        with TestClient(app, client=("192.0.2.8", 5001), follow_redirects=False) as client:
            capture(args.output, Browser(client, repo), provider, clock)


if __name__ == "__main__":
    main()

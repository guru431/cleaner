"""Synthetic Chromium checks. The browser only sees responses from the in-process test app."""
import os
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from cleaner.storage.repo import Provider

pytestmark = pytest.mark.integration


def test_incomplete_diff_and_file_selection_do_not_break_the_page():
    playwright = pytest.importorskip("playwright.sync_api")
    with playwright.sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True, executable_path=os.getenv("CLEANER_TEST_CHROMIUM"))
        page = browser.new_page()
        errors = []
        page.on("pageerror", lambda error: errors.append(error))
        page.set_content("""<main>
            <section><details data-change-examples><button data-next-change hidden></button><pre></pre></details>
              <pre>before</pre></section>
            <input data-try-label="test" data-value="ready" value="test"><span data-try-result></span>
            <form data-auto-submit><input type="file"><input type="checkbox">
              <select name="choice"><option>first</option><option>second</option></select></form>
            </main>""")
        page.add_script_tag(path=str(Path(__file__).parents[1] / "cleaner/web/static/app.js"))
        assert not errors and page.locator("[data-try-result]").text_content() == "ready"
        page.evaluate("""() => {
            window.submissions = 0;
            document.querySelector("form").requestSubmit = () => window.submissions++;
            document.querySelector("input[type=file]").dispatchEvent(new Event("change", { bubbles: true }));
        }""")
        page.check("input[type=checkbox]")
        assert page.evaluate("submissions") == 0
        page.select_option("select", "second")
        assert page.evaluate("submissions") == 1
        browser.close()


@pytest.mark.timeout(180)
def test_chat_layout_and_delivery(boss, app, repo, tmp_path, monkeypatch):
    playwright = pytest.importorskip("playwright.sync_api")
    chat = boss.chat("Synthetic private title")
    base = f"/chats/{chat}"
    boss.post(base + "/input", text="mail a@example.org")
    boss.post(base + "/input", text="Second question 🌱")
    review = base + "/items/" + repo.items(chat)[0].id
    key = repo.add_provider(Provider("", "Test", "openai", "https://model.example/v1", "bearer", "fake", ("m1",), 512))
    sent = []

    def send(context, *args, **kwargs):
        kwargs["before_send"]()
        sent.append(context)
        yield "OK"

    monkeypatch.setattr(app.state.service, "cloud_send", send)
    origin = "http://localhost"

    def serve(route):
        req = route.request
        url = urlsplit(req.url)
        assert url.netloc == "localhost"
        headers = {k: v for k, v in req.headers.items() if k in ("content-type", "x-cleaner-back")}
        reply = boss.client.request(req.method, url.path + ("?" + url.query if url.query else ""),
                                    headers=headers, content=req.post_data_buffer, follow_redirects=True)
        route.fulfill(status=reply.status_code, body=reply.content,
                      headers={k: v for k, v in reply.headers.items() if k not in ("content-length", "content-encoding", "set-cookie")})

    with playwright.sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True, executable_path=os.getenv("CLEANER_TEST_CHROMIUM"))
        page = browser.new_page()
        page.route("**/*", serve)
        page.set_default_timeout(3000)
        page.set_default_navigation_timeout(10_000)
        errors = []
        page.on("pageerror", lambda exc: errors.append(str(exc)))
        page.add_init_script("""Object.defineProperty(navigator,'clipboard',{value:{writeText:async text=>window.copied=text}});""")

        def visit(path):
            result = page.goto(origin + path)
            assert result.ok, (result.status, path)
            assert not errors, errors

        def reachable(selector):
            button = page.locator(selector).first
            button.scroll_into_view_if_needed()
            assert button.evaluate("""node => {
              const r=node.getBoundingClientRect();
              return r.left>=-1 && r.right<=innerWidth+1 && r.width>0 && r.height>0 &&
                     node.contains(document.elementFromPoint(r.x+r.width/2,r.y+r.height/2));
            }"""), (selector, page.viewport_size, button.bounding_box())

        try:
            for language in ("ru", "en"):
                for theme, large in (("dark", True), ("light", False)):
                    page.emulate_media(color_scheme=theme)
                    visit(base + "?lang=" + language)
                    page.evaluate("marks => localStorage.setItem('cleaner-view', marks)", "ui-large rows-loose" if large else "")
                    for width in (320, 390, 640, 768, 1280):
                        page.set_viewport_size({"width": width, "height": 844 if width < 1280 else 720})
                        visit(base)
                        reachable('[data-copy^="original-"]')
                        reachable('[data-copy^="clean-"]')
                        assert page.locator(".conversation-feed").evaluate("n => n.scrollWidth <= n.clientWidth + 1")
                        if width <= 640:
                            page.locator(".nav-toggle").click()
                            page.keyboard.press("Tab")
                            page.keyboard.press("Escape")
                            assert page.locator(".nav-toggle").get_attribute("aria-expanded") == "false"
                        visit(base + "/advanced")
                        reachable(".composer [data-tab='answer']")
                        reachable(".composer .tab-fold")
                        reachable(".composer .on .primary")
                        visit("/settings/policies")
                        reachable(".sticky-bottom button")
                        reachable(".sticky-bottom .primary")
                        visit(review)
                        page.evaluate("document.documentElement.classList.add('view-reading')")
                        if width <= 640:
                            page.locator("[data-review-pane=sanitized]").click()
                            assert not page.locator("#original").is_visible()
                            assert page.locator("#sanitized").is_visible()
            dialogue = f"/chats/{boss.chat('Synthetic message actions')}"
            boss.post(dialogue + "/input", text="Contact a@example.org")
            boss.post(dialogue + "/answer", answer="Reply <EMAIL_1>")
            visit(dialogue)
            for side, expected in (("original", "Contact a@example.org"), ("clean", "Contact <EMAIL_1>"),
                                   ("local", "Reply a@example.org"), ("raw", "Reply <EMAIL_1>")):
                cell = page.locator(f'.conversation-cell:has(pre[id^="{side}-"])')
                copy = cell.locator(f'pre + .message-actions [data-copy^="{side}-"]')
                copy.click()
                assert page.evaluate("window.copied") == expected
            cleaned = page.locator('.conversation-cell:has(pre[id^="clean-"]) .message-actions a')
            cleaned.click()
            playwright.expect(page.locator("#sanitized")).to_be_visible()
            visit(dialogue)
            editor = page.locator("[data-message-editor]")
            field = editor.locator("textarea")
            page.locator('[data-message-edit^="original-"]').click()
            assert field.input_value() == "Contact a@example.org"
            field.fill("New contact b@example.org")
            field.press("Control+Enter")
            playwright.expect(editor).to_be_hidden()
            playwright.expect(page.locator('pre[id^="clean-"]')).to_have_text("New contact <EMAIL_2>")
            page.locator('[data-message-edit^="raw-"]').click()
            assert field.input_value() == "Reply <EMAIL_1>"
            field.fill("Corrected reply <EMAIL_2>")
            editor.locator(".primary").click()
            playwright.expect(editor).to_be_hidden()
            playwright.expect(page.locator('pre[id^="local-"]')).to_have_text("Corrected reply b@example.org")
            page.locator('[data-message-edit^="local-"]').click()
            field.fill("Discarded draft")
            page.keyboard.press("Escape")
            playwright.expect(editor).to_be_hidden()
            playwright.expect(page.locator('pre[id^="local-"]')).to_have_text("Corrected reply b@example.org")
            visit(base + "/demo")
            assert "a@example.org" not in page.content() and "Synthetic private title" not in page.content()
            page.locator("[data-copy]").first.click()
            assert page.evaluate("window.copied") == "mail <EMAIL_1>"
            visit(base + "/manual")
            page.locator("[name=in-1]").uncheck()
            assert page.locator("[data-deliver]").is_disabled()
            page.locator("[name=in-1]").check()
            page.locator("[data-deliver]").click()
            assert page.evaluate("window.copied") == page.locator("#manual-text").text_content()
            assert str(len(page.evaluate("window.copied"))) in page.locator(".pick .state").inner_text()
            visit(base + "/advanced")
            page.locator(".composer .on textarea").fill("draft")
            page.once("dialog", lambda dialog: dialog.dismiss())
            page.locator("[name=choice]").select_option(key + "|m1")
            assert page.locator("[name=choice]").input_value() == ""
            page.locator(".composer .on textarea").fill("")
            boss.post(base + "/provider", choice=key + "|m1")
            visit(base + "/send")
            page.locator("[name=in-1]").uncheck()
            assert page.locator("[data-deliver]").is_disabled()
            page.locator(".pick button").click()
            page.wait_for_load_state()
            assert page.locator("[data-deliver]").count(), (page.url, page.content()[:450])
            page.locator("[data-deliver]").click()
            assert len(sent) == 1 and [m.text for m in sent[0].messages] == ["Second question 🌱"]
            upload = boss.chat("Synthetic strict uploads")
            visit(f"/chats/{upload}/advanced")
            page.locator('[data-tab="file"]').click()
            form = page.locator(".upload-compose")
            form.locator('[name="strict_config"]').check()
            form.locator('input[type="file"]').set_input_files([
                {"name": ".env.production", "mimeType": "application/octet-stream", "buffer": b"MODE=demo"},
                {"name": ".env.local", "mimeType": "", "buffer": b"FLAG=on"},
            ])
            assert form.locator('[name="strict-0"]').is_checked()
            assert form.locator('[name="strict-1"]').is_checked()
            form.locator('button.primary').click()
            page.wait_for_load_state()
            assert all(item.strict_config and "<SECRET_" in item.sanitized for item in repo.items(upload))
            assert len(repo.items(upload)) == 2
            visit(f"/chats/{upload}/advanced")
            page.locator('[data-tab="text"]').click()
            draft = page.locator('.composer [data-tab-panel="text"] textarea')
            draft.fill("Compare figures")
            page.locator('[data-tab="file"]').click()
            batch = page.locator("[data-upload-batch]")
            page.evaluate("""() => {
                window.maxRead = 0;
                const slice = File.prototype.slice;
                File.prototype.slice = function(...args) {
                    const part = slice.apply(this, args);
                    window.maxRead = Math.max(window.maxRead, part.size);
                    return part;
                };
            }""")
            batch.set_input_files({"name": "sample.txt", "mimeType": "text/plain",
                                   "buffer": b"x" * 100_000 + "заявка".encode("cp1251")})
            page.locator('[name="encoding-0"]').select_option("cp1251")
            playwright.expect(page.locator("[data-upload-preview] pre")).to_contain_text("заявка")
            assert page.evaluate("maxRead") <= 64 * 1024
            batch.set_input_files([
                {"name": "old.doc", "mimeType": "", "buffer": b"invalid"},
                {"name": "empty.csv", "mimeType": "", "buffer": b""},
                {"name": "table.csv", "mimeType": "", "buffer": b"item;price\nchair;25"},
            ])
            assert not batch.evaluate("n => n.checkValidity()")
            for _ in range(2):
                page.locator("[data-upload-preview] li button").first.click()
            assert batch.evaluate("n => n.checkValidity()")
            page.locator(".upload-compose .primary").click()
            playwright.expect(page.locator(".work.chat .feed .item")).to_have_count(3)
            page.locator('[data-tab="text"]').click()
            assert draft.input_value() == "Compare figures"
            page.route(f"{origin}/chats/{upload}/input", lambda route: route.fulfill(
                content_type="text/html", body='<main><form class="login-form" action="/login"></form></main>'))
            instruction = page.locator('.composer [data-tab-panel="instruction"] textarea')
            instruction.evaluate("field => field.value = 'Keep draft'")
            draft.press("Control+Enter")
            playwright.expect(page.locator('.composer .on [role="alert"]')).not_to_be_empty()
            assert draft.input_value() == "Compare figures"
            assert instruction.input_value() == "Keep draft"
            instruction.evaluate("field => field.value = ''")
            draft.fill("")
            page.set_viewport_size({"width": 390, "height": 844})
            visit(base + "/entities")
            assert page.locator("main").evaluate("n => n.scrollWidth <= n.clientWidth + 1")
            page.locator("#entities-table .inline summary").first.click()
            reachable("#entities-table details[open] [name=value]")
            visit(review)
            page.locator(".review-controls summary").first.click()
            page.locator("#review-find").fill("mail")
            page.locator("#review-find").press("Enter")
            assert page.evaluate("""() => {
                const [range] = CSS.highlights.get("review-find-current").values();
                const box = range.getBoundingClientRect();
                return box.top >= document.querySelector(".review-brief").getBoundingClientRect().bottom &&
                    box.bottom <= innerHeight;
            }""")
            visit(base)
            page.locator(".nav-toggle").click()
            page.locator("#chat-search [name=q]").fill("No such chat")
            page.locator("#chat-search [name=q]").press("Enter")
            playwright.expect(page.locator(".chat-list .empty")).to_be_visible()
            assert not errors
        except Exception:
            page.screenshot(path=str(tmp_path / "synthetic-failure.png"))
            raise
        finally:
            browser.close()


@pytest.mark.timeout(60)
def test_jobs_poll_preserves_a_draft_and_ignores_failed_responses(ivan):
    playwright = pytest.importorskip("playwright.sync_api")

    def serve(route):
        path = urlsplit(route.request.url).path
        response = ivan.get(path)
        route.fulfill(status=response.status_code, content_type=response.headers.get("content-type", "text/plain"),
                      body=response.content)

    with playwright.sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True, executable_path=os.getenv("CLEANER_TEST_CHROMIUM"))
        try:
            page = browser.new_page()
            page.set_default_timeout(3000)
            page.clock.install()
            page.route("http://localhost/**", serve)
            page.add_init_script("""window.jobPolls = [];
                const fetchOriginal = window.fetch.bind(window);
                window.fetch = (url, options) => url.startsWith('/jobs/status?')
                    ? new Promise(resolve => jobPolls.push(resolve)) : fetchOriginal(url, options);
                window.finishJobPoll = async status => {
                    jobPolls.shift()(new Response(JSON.stringify({
                        html: '<div data-job-batches>Updated jobs</div>', active: false, queued_jobs: 0
                    }), {status}));
                    await new Promise(resolve => setTimeout(resolve, 0));
                };""")
            assert page.goto("http://localhost/jobs").ok
            page.clock.run_for(4000)
            assert page.evaluate("jobPolls.length") == 0

            def active(route):
                body = ivan.get("/jobs").text.replace('id="job-list"', 'id="job-list" data-jobs-active="old"')
                route.fulfill(status=200, content_type="text/html", body=body)

            page.route("http://localhost/jobs", active)
            page.reload()
            page.clock.run_for(4000)
            assert page.evaluate("jobPolls.length") == 1
            page.locator("main").evaluate("node => node.insertAdjacentHTML('beforeend', '<form method=post><input></form>')")
            field = page.locator("main form input")
            field.fill("draft")
            field.blur()
            page.evaluate("finishJobPoll(200)")
            assert field.input_value() == "draft"
            field.fill("")
            field.blur()
            page.clock.run_for(4000)
            page.evaluate("finishJobPoll(503)")
            assert page.locator("h1").inner_text() == "Мои задания"
            page.clock.run_for(4000)
            page.evaluate("finishJobPoll(200)")
            assert page.locator("[data-job-batches]").inner_text() == "Updated jobs"
            page.clock.run_for(4000)
            assert page.evaluate("jobPolls.length") == 0
        finally:
            browser.close()

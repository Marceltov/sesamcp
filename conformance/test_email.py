"""Sign-in with a code sent by email: typed into the browser that asked for it."""

import re
import time
from concurrent.futures import ThreadPoolExecutor

import backend as fake
import httpx
import pytest
from mail import MailServer
from service import Page, check, running

KEY = {"name": "api_key", "label": "API key", "type": "password"}
ADA = "ada@example.com"


@pytest.fixture(scope="module")
def target(request):
    """The language under test."""
    return request.config.getoption("--target")


@pytest.fixture(scope="module")
def backend():
    """The fake app, closed after the test."""
    b = fake.Backend()
    yield b
    b.close()


@pytest.fixture
def mail(backend):
    """A mail server for the codes, and a fake app with no requests from earlier tests."""
    backend.requests.clear()
    m = MailServer()
    yield m
    m.close()


def config(url, port, *, form=False, link=False, **more):
    """A config whose way in is a code by email, for ada and anyone at example.org; with `form` an API key besides, with `link` the key asked for once."""
    login = {
        "email": {
            "allowed": [ADA, "@example.org"],
            "from": "Pets <login@pets.example>",
            "smtp": f"smtp://127.0.0.1:{port}?tls=off",
            **({"link": True} if link else {}),
            **more,
        }
    }
    c = {"service_name": "Pets", "upstream": f"{url}/mcp", "login": login, "upstream_headers": {"X-Email": "{email}"}}
    if form or link:
        login["verify"] = {"request": {"url": f"{url}/api/me", "headers": {"X-Api-Key": "{api_key}"}}}
        c.update(fields=[KEY], upstream_headers={"X-Api-Key": "{api_key}"} if link else {})
    return c


@pytest.fixture
def pets(target, backend, mail, tmp_path):
    """A service whose only way in is a code by email."""
    with running(target, config(backend.url, mail.port), backend, tmp_path) as s:
        yield s


@pytest.fixture
def linked(target, backend, mail, tmp_path):
    """A service that asks for the API key once, after the first code."""
    with running(target, config(backend.url, mail.port, link=True), backend, tmp_path) as s:
        yield s


def ask(s, address=ADA, client_id=None, forwarded=None, **values):
    """Open the sign-in page and ask for a code for the address: the browser, the answer, the client id and the PKCE verifier."""
    browser, page, client, verifier = s.open(client_id)
    if forwarded:
        browser.headers["x-forwarded-for"] = forwarded
    return browser, s.submit(browser, page, "email", email=address, **values), client, verifier


def shown(page):
    """What a page says, without what is different on every one."""
    return re.sub(r'name="id" value="[^"]*"', "", page.text)


# -- the way in ----------------------------------------------------------------------------------


def test_a_code_signs_in_and_the_app_gets_the_address(pets, mail, backend):
    browser, page, client, verifier = ask(pets, "  Ada@Example.COM ")
    assert page.status == 200 and 'name="code"' in page.text and 'autocomplete="one-time-code"' in page.text and ADA in page.text
    back = pets.submit(browser, page, "code", code=mail.code())
    r = pets.trade(client, verifier, httpx.URL(back).params["code"])
    assert r.status_code == 200
    httpx.post(
        f"{pets.base}/mcp",
        headers={"authorization": f"Bearer {r.json()['access_token']}", "accept": "application/json, text/event-stream", "x-email": "eve@example.com"},
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        timeout=20,
    )
    assert backend.to("/mcp") and {x["headers"].get("x-email") for x in backend.to("/mcp")} == {ADA}


@pytest.mark.parametrize("typed", ["{0}{1}", " {0}-{1} ", "{0} {1}"])
def test_however_the_code_is_typed(pets, mail, typed):
    browser, page, _, _ = ask(pets)
    assert isinstance(pets.submit(browser, page, "code", code=typed.format(*mail.code().split())), str)


def test_the_mail_holds_a_code_and_no_link(pets, mail):
    client = pets.new_client(client_name="Visit http://evil.example/x?a=1 now")
    ask(pets, client_id=client)
    code = mail.code()
    m = mail.mails[0]
    assert m["to"] == [ADA] and "login@pets.example" in m["sender"] and m["message"]["from"] == "Pets <login@pets.example>"
    assert m["message"]["to"] == ADA and "Pets" in m["message"]["subject"] and code in m["message"]["subject"]
    assert m["message"]["auto-submitted"] == "auto-generated" and m["message"].get_content_type() == "text/plain"
    assert "Pets" in m["text"] and "never" in m["text"].lower() and "Visit" in m["text"]
    assert not re.search(r"://|www\.|\w\.\w|/x|@", m["text"])


def test_an_address_of_an_allowed_domain(pets, mail):
    browser, page, _, _ = ask(pets, "anyone@example.org")
    assert mail.wait()[0]["to"] == ["anyone@example.org"]
    assert isinstance(pets.submit(browser, page, "code", code=mail.code()), str)


# -- who gets none ---------------------------------------------------------------------------------


@pytest.mark.parametrize("address", ["eve@example.com", "ada@example.org.evil.example", "ada@sub.example.org", "ada+x@example.com"])
def test_who_is_not_allowed_sees_the_same_page_and_gets_no_mail(pets, mail, address):
    _, right, _, _ = ask(pets)
    mail.wait()
    browser, page, _, _ = ask(pets, address)
    assert page.status == 200 and shown(page).replace(address, ADA) == shown(right)
    wrong = pets.submit(browser, page, "code", code=mail.code())
    assert isinstance(wrong, Page) and wrong.status == 401
    time.sleep(0.3)
    assert len(mail.mails) == 1


@pytest.mark.parametrize(
    "address",
    [
        "",
        "ada",
        "@example.org",
        "a b@example.org",
        "ada@example.com,eve@example.org",
        "ada@example.org\r\nBcc: eve@evil.example",
        "<ada@example.org>",
        "adä@example.org",
        "ada@example.\u043erg",  # a Cyrillic o
        "\u212aada@example.org",  # the Kelvin sign, not a K
        "a" * 250 + "@example.org",
    ],
)
def test_what_is_no_address_is_refused(pets, mail, address):
    _, page, _, _ = ask(pets, address)
    assert page.status == 400 and 'role="alert"' in page.text and 'name="code"' not in page.text
    time.sleep(0.2)
    assert not mail.commands


def test_the_answer_does_not_wait_for_the_mail(pets, mail):
    mail.slow = 3
    started = time.monotonic()
    _, page, _, _ = ask(pets)
    assert page.status == 200 and time.monotonic() - started < 2


def test_a_mail_that_fails_looks_the_same_and_is_logged_without_the_address(pets, mail):
    _, right, _, _ = ask(pets)
    code = mail.code()
    mail.refuse = True
    _, page, _, _ = ask(pets)
    assert shown(page) == shown(right)
    until = time.monotonic() + 10
    while "sign-in mail" not in (log := pets.log.read_text()) and time.monotonic() < until:
        time.sleep(0.1)
    assert "sign-in mail" in log and ADA not in log and code not in log and code.replace(" ", "") not in log


@pytest.mark.parametrize("who", ["", "user:secret-pw@"])
def test_no_mail_without_encryption_unless_the_config_says_so(target, backend, mail, tmp_path, who):
    with running(target, config(backend.url, mail.port, smtp=f"smtp://{who}127.0.0.1:{mail.port}"), backend, tmp_path) as s:
        _, page, _, _ = ask(s)
        assert page.status == 200
        until = time.monotonic() + 10
        while "sign-in mail" not in s.log.read_text() and time.monotonic() < until:
            time.sleep(0.1)
        assert "sign-in mail" in s.log.read_text() and "secret-pw" not in s.log.read_text()
    assert not [c for c in mail.commands if c.split(" ")[0] in ("AUTH", "MAIL", "DATA")]


# -- the code ------------------------------------------------------------------------------------


def test_the_code_works_only_in_the_browser_that_asked(pets, mail):
    browser, page, _, _ = ask(pets)
    other = httpx.Client(timeout=30)
    r = pets.submit(other, page, "code", code=mail.code())
    assert isinstance(r, Page) and r.status == 400 and "another browser" in r.text
    other, _, _, _ = ask(pets)  # a browser with a round of its own
    r = pets.submit(other, page, "code", code=mail.code(2))
    assert isinstance(r, Page) and r.status == 400
    first = re.search(r"\d{4} \d{4}", mail.mails[0]["text"])[0]
    assert isinstance(pets.submit(browser, page, "code", code=first), str)


def test_the_cookie_says_who_asked(pets, mail):
    browser, page, _, _ = pets.open()
    set_ = pets.post(browser, page, "email", email=ADA).headers["set-cookie"].lower()
    for part in ("httponly", "samesite=lax", "max-age=600", "path=/"):
        assert part in set_


def test_a_code_from_another_site_is_refused(pets, mail):
    browser, page, _, _ = ask(pets)
    action, hidden = page.form("code")
    r = browser.post(action, data={**hidden, "way": "code", "code": mail.code()}, headers={"origin": "https://evil.example"})
    assert r.status_code == 403


def test_a_code_works_once(pets, mail):
    browser, page, _, _ = ask(pets)
    assert isinstance(pets.submit(browser, page, "code", code=mail.code()), str)
    again = pets.submit(browser, page, "code", code=mail.code())
    assert isinstance(again, Page) and again.status in (200, 400)


def test_one_code_sent_many_times_at_once_signs_in_once(pets, mail):
    browser, page, _, _ = ask(pets)
    code = mail.code()
    with ThreadPoolExecutor(5) as pool:
        told = list(pool.map(lambda _: pets.post(browser, page, "code", code=code).is_redirect, range(5)))
    assert told.count(True) == 1


def test_five_wrong_codes_end_it(pets, mail):
    browser, page, _, _ = ask(pets)
    right = mail.code()
    wrong = "0000 0000" if right != "0000 0000" else "1111 1111"
    with ThreadPoolExecutor(8) as pool:
        told = [r.status for r in pool.map(lambda _: pets.submit(browser, page, "code", code=wrong), range(8))]
    assert sorted(told) == [400] * 3 + [401] * 5
    over = pets.submit(browser, page, "code", code=right)
    assert isinstance(over, Page) and over.status == 400


@pytest.mark.parametrize("code", ["", "1234", "123456789", "abcdefgh", "١٢٣٤٥٦٧٨"])
def test_what_is_no_code(pets, mail, code):
    browser, page, _, _ = ask(pets)
    r = pets.submit(browser, page, "code", code=code)
    assert isinstance(r, Page) and r.status == 401


def test_a_new_code_ends_the_old_one(pets, mail):
    browser, page, _, _ = ask(pets)
    old = mail.code()
    new = pets.submit(browser, page, "again")
    assert new.status == 200 and mail.code(2) and mail.mails[1]["to"] == [ADA]
    r = pets.submit(browser, page, "code", code=old)
    assert isinstance(r, Page) and r.status == 400
    assert isinstance(pets.submit(browser, new, "code", code=mail.code(2)), str)


def test_only_the_browser_that_asked_gets_a_new_code(pets, mail):
    _, page, _, _ = ask(pets)
    mail.wait()
    assert pets.submit(httpx.Client(timeout=30), page, "again").status == 400
    time.sleep(0.2)
    assert len(mail.mails) == 1


def test_two_sign_ins_at_once_keep_their_codes(pets, mail):
    a = ask(pets)
    first = mail.code()
    b = ask(pets, "bob@example.org")
    second = mail.code(2)
    wrong = pets.submit(a[0], a[1], "code", code=second)
    assert first == second or (isinstance(wrong, Page) and wrong.status == 401)
    assert isinstance(pets.submit(b[0], b[1], "code", code=second), str)
    assert isinstance(pets.submit(a[0], a[1], "code", code=first), str)


# -- limits --------------------------------------------------------------------------------------


def test_one_inbox_is_not_flooded(pets, mail):
    told = [ask(pets, forwarded=f"203.0.113.{n}")[1].status for n in range(22)]
    assert told == [200] * 20 + [429] * 2 and len(mail.wait(20)) == 20
    assert ask(pets, "eve@example.com", forwarded="203.0.113.99")[1].status == 200


def test_an_inbox_that_is_not_allowed_has_the_same_limit(pets, mail):
    told = [ask(pets, "eve@example.com", forwarded=f"203.0.113.{n}")[1].status for n in range(22)]
    assert told == [200] * 20 + [429] * 2


def test_one_sender_asks_for_ten_mails(pets, mail):
    told = [ask(pets, f"p{n}@example.org", forwarded="203.0.113.5")[1].status for n in range(12)]
    assert told == [200] * 10 + [429] * 2 and len(mail.wait(10)) == 10
    assert ask(pets, forwarded="203.0.113.6")[1].status == 200


def test_a_new_code_counts_too(pets, mail):
    browser, page, _, _ = ask(pets, forwarded="203.0.113.5")
    told = []
    for _ in range(11):
        page = pets.submit(browser, page, "again")
        told.append(page.status)
        if page.status != 200:
            break
    assert told == [200] * 9 + [429]


def test_wrong_codes_count_as_guesses(pets, mail):
    told = []
    for n in range(5):
        browser, page, _, _ = ask(pets, f"p{n}@example.org", forwarded="203.0.113.5")
        with ThreadPoolExecutor(5) as pool:
            told += pool.map(lambda _, b=browser, p=page: pets.post(b, p, "code", code="nonsense").status_code, range(5))
    assert told.count(401) == 20 and told.count(429) == 5


# -- beside a form, and linked ---------------------------------------------------------------------


def test_beside_a_form_both_ways_work(target, backend, mail, tmp_path):
    with running(target, config(backend.url, mail.port, form=True), backend, tmp_path) as s:
        browser, page, _, _ = s.open()
        assert page.text.index('value="email"') < page.text.index('name="api_key"') and "<details" in page.text
        assert isinstance(s.submit(browser, page, "form", api_key="key-ada"), str)
        browser, page, _, _ = ask(s)
        assert isinstance(s.submit(browser, page, "code", code=mail.code()), str)


def sent_key(s, backend, client, verifier, back):
    """Trade the code and list the tools: the API keys the app was sent."""
    backend.requests.clear()
    token = s.trade(client, verifier, httpx.URL(back).params["code"]).json()["access_token"]
    httpx.post(
        f"{s.base}/mcp",
        headers={"authorization": f"Bearer {token}", "accept": "application/json, text/event-stream"},
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        timeout=20,
    )
    return {x["headers"].get("x-api-key") for x in backend.to("/mcp")}


def test_a_key_is_linked_once(linked, mail, backend):
    browser, page, client, verifier = ask(linked)
    page = linked.submit(browser, page, "code", code=mail.code())
    assert isinstance(page, Page) and page.status == 200 and 'name="api_key"' in page.text and ADA in page.text
    assert linked.submit(browser, page, api_key="nope").status == 401
    assert sent_key(linked, backend, client, verifier, linked.submit(browser, page, api_key="key-ada")) == {"key-ada"}
    browser, page, client, verifier = ask(linked)
    assert sent_key(linked, backend, client, verifier, linked.submit(browser, page, "code", code=mail.code(2))) == {"key-ada"}
    browser, page, _, _ = ask(linked, "bob@example.org")
    assert isinstance(linked.submit(browser, page, "code", code=mail.code(3)), Page)
    browser, page, _, _ = ask(linked, relink="1")
    assert isinstance(linked.submit(browser, page, "code", code=mail.code(4)), Page)


def test_a_link_belongs_to_the_browser_that_signed_in(linked, mail):
    browser, page, _, _ = ask(linked)
    page = linked.submit(browser, page, "code", code=mail.code())
    r = linked.submit(httpx.Client(timeout=30), page, api_key="key-ada")
    assert isinstance(r, Page) and r.status == 400


def test_a_code_sent_twice_asks_for_one_link(linked, mail):
    browser, page, _, _ = ask(linked)
    code = mail.code()
    with ThreadPoolExecutor(5) as pool:
        told = list(pool.map(lambda _: 'name="api_key"' in linked.submit(browser, page, "code", code=code).text, range(5)))
    assert told.count(True) == 1


def test_a_new_code_keeps_the_wish_to_relink(linked, mail):
    browser, page, _, _ = ask(linked)
    page = linked.submit(browser, page, "code", code=mail.code())
    linked.submit(browser, page, api_key="key-ada")
    browser, page, _, _ = ask(linked, relink="1")
    page = linked.submit(browser, page, "again")
    assert isinstance(linked.submit(browser, page, "code", code=mail.code(3)), Page)


# -- the config ----------------------------------------------------------------------------------


def test_the_config_is_checked(target, tmp_path):
    ok = config("http://app", 25)
    r = check(target, ok, tmp_path)
    assert r.returncode == 0 and "email" in r.stdout
    for allowed in ("ada@example.com, @example.org", "ada@example.com", ["Ada@Example.com"]):
        assert check(target, config("http://app", 25, allowed=allowed), tmp_path).returncode == 0


@pytest.mark.parametrize(
    "changed, says",
    [
        ({"allowed": []}, "allowed"),
        ({"allowed": ""}, "allowed"),
        ({"allowed": ["ada"]}, "allowed"),
        ({"allowed": ["@"]}, "allowed"),
        ({"allowed": ["*"]}, "allowed"),
        ({"allowed": ["@*.example"]}, "allowed"),
        ({"from": "Pets"}, "from"),
        ({"from": "Pets <a@b.example>\nBcc: x@y.example"}, "from"),
        ({"smtp": "mail.example"}, "smtp"),
        ({"smtp": "https://mail.example"}, "smtp"),
        ({"smtp": "smtp://u:hunter2@mail.example?tls=off"}, "smtp"),
        ({"smtp": "smtp://"}, "smtp"),
        ({"smtp": "smtp://mail.example?tls=maybe"}, "smtp"),
        ({"smtp": "smtp://u:hunter2@mail.example:port"}, "smtp"),
        ({"smtp": "smtp://u@mail.example"}, "smtp"),
        ({"link": True, "_": 1}, "link"),
    ],
)
def test_a_wrong_config_is_refused(target, tmp_path, changed, says):
    c = config("http://app", 25)
    c["login"]["email"].update({k: v for k, v in changed.items() if k != "_"})
    r = check(target, c, tmp_path)
    assert r.returncode != 0 and says in r.stdout + r.stderr and "hunter2" not in r.stdout + r.stderr


def test_what_does_not_go_with_email(target, tmp_path):
    oidc = {"issuer": "https://idp/", "client_id": "a", "allowed_groups": ["x"]}
    c = config("http://app", 25)
    c["login"]["oidc"] = oidc
    assert check(target, c, tmp_path).returncode != 0
    for more in ({"fields": [KEY]}, {"static_tokens": "email"}):
        assert check(target, {**config("http://app", 25), **more}, tmp_path).returncode != 0
    c = config("http://app", 25, form=True)  # a typed address is not a checked one
    c["fields"] = [KEY, {"name": "email", "label": "Email"}]
    r = check(target, c, tmp_path)
    assert r.returncode != 0 and "email" in r.stdout + r.stderr
    c = config("http://app", 25, link=True)
    c["upstream_headers"] = {"X-Email": "{email}"}
    assert check(target, c, tmp_path).returncode != 0


def test_the_allowed_list_from_the_environment(target, tmp_path):
    c = config("http://app", 25, allowed="${ALLOWED}")
    assert check(target, c, tmp_path, ALLOWED="ada@example.com,@example.org").returncode == 0
    assert check(target, c, tmp_path, ALLOWED="").returncode != 0

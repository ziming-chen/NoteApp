"""Class 11: a valid cookie is not proof of intent.

Flaw #11: `/grades` accepted a session cookie as the only credential, so a page on
another origin could make the browser send the request. The fix adds one secret per
session, printed by NotesApp's own forms and checked on every state-changing POST.
"""

from pathlib import Path

TOKEN = "session-secret-token"


def login(client, role="teacher", with_token=True):
    with client.session_transaction() as session:
        session.update(
            user_id=1 if role == "admin" else 2,
            username="test",
            role=role,
        )
        if with_token:
            session["csrf"] = TOKEN


def grade_form(token=None, note_id="1"):
    data = {"note_id": note_id, "grade": "16.2", "comment": "changed"}
    if token is not None:
        data["csrf_token"] = token
    return data


def test_teacher_form_prints_the_session_token(web_app):
    client = web_app.app.test_client()
    login(client)
    page = client.get("/teacher").text
    assert f'name="csrf_token" value="{TOKEN}"' in page


def test_every_admin_form_prints_the_session_token(web_app):
    client = web_app.app.test_client()
    login(client, role="admin")
    page = client.get("/admin").text
    forms = page.count('<form method="post"')
    # one delete form per user row, plus "add user" and "ping"
    assert forms >= 2
    assert page.count('name="csrf_token"') == forms
    assert page.count(f'value="{TOKEN}"') == forms


def test_forged_grade_post_without_a_token_is_refused(web_app, database):
    with database() as conn, conn.cursor() as cur:
        cur.execute("SELECT grade FROM notes WHERE id = 1")
        before = cur.fetchone()["grade"]
    client = web_app.app.test_client()
    login(client)
    assert client.post("/grades", data=grade_form()).status_code == 400
    with database() as conn, conn.cursor() as cur:
        cur.execute("SELECT grade FROM notes WHERE id = 1")
        assert cur.fetchone()["grade"] == before


def test_wrong_token_is_refused(web_app):
    client = web_app.app.test_client()
    login(client)
    assert client.post("/grades", data=grade_form("wrong-token")).status_code == 400


def test_correct_token_saves_the_grade(web_app):
    client = web_app.app.test_client()
    login(client)
    assert client.post("/grades", data=grade_form(TOKEN)).status_code == 302


def test_session_without_a_token_cannot_pass_with_an_empty_field(web_app):
    """Fail closed: "" would equal "" if the check forgot `not expected`."""
    client = web_app.app.test_client()
    login(client, with_token=False)
    assert client.post("/grades", data=grade_form("")).status_code == 400


def test_admin_endpoints_need_the_token_too(web_app):
    client = web_app.app.test_client()
    login(client, role="admin")
    assert client.post("/admin/ping", data={"host": "127.0.0.1"}).status_code == 400
    assert client.post("/admin/ping", data={"host": "127.0.0.1", "csrf_token": TOKEN}).status_code == 200
    assert client.post("/admin/users", data={"action": "create"}).status_code == 400


def test_login_is_exempt_and_anonymous_posts_still_redirect(web_app):
    client = web_app.app.test_client()
    assert (
        client.post(
            "/login", data={"username": "student.test", "password": "demo"}
        ).status_code
        == 302
    )
    anonymous = web_app.app.test_client()
    assert anonymous.post("/grades", data=grade_form()).status_code == 302


def test_every_post_form_but_login_carries_a_token(web_app):
    """Guard the fix: a new form without the hidden field fails this test."""
    for directory in web_app.app.jinja_loader.searchpath:
        for path in Path(directory).glob("*.html"):
            for chunk in path.read_text(encoding="utf-8").split("<form")[1:]:
                form, _, _ = chunk.partition("</form>")
                if 'method="post"' not in form or "url_for('login')" in form:
                    continue
                assert 'name="csrf_token"' in form, f"{path.name} has a POST form without a token"

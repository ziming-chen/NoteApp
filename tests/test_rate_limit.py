"""Class 13: the login counter refuses the sixth wrong try, and forgets after a minute."""

CLIENT_IP = "127.0.0.1"


def wrong(client, username):
    return client.post("/login", data={"username": username, "password": "not-it"}).status_code


def right(client, username, password):
    return client.post("/login", data={"username": username, "password": password}).status_code


def age_the_notebook(app_module, seconds=61):
    """Pretend every recorded wrong try happened `seconds` ago."""
    for key, times in list(app_module._tries.items()):
        app_module._tries[key] = [t - seconds for t in times]


def test_five_wrong_tries_then_429(web_app):
    client = web_app.app.test_client()
    assert [wrong(client, "student.test") for _ in range(5)] == [200] * 5
    assert wrong(client, "student.test") == 429


def test_right_password_refused_while_blocked(web_app):
    client = web_app.app.test_client()
    for _ in range(5):
        wrong(client, "student.test")
    # The counter does not know who is typing: this is the price of the lock.
    assert right(client, "student.test", "demo") == 429


def test_success_does_not_count(web_app):
    client = web_app.app.test_client()
    for _ in range(4):
        wrong(client, "student.test")
    assert right(client, "student.test", "demo") == 302
    assert wrong(client, "student.test") == 200
    assert wrong(client, "student.test") == 429


def test_another_account_is_untouched(web_app):
    client = web_app.app.test_client()
    for _ in range(5):
        wrong(client, "student.test")
    assert wrong(client, "teacher.test") == 200


def test_per_address_limit_stops_walking_down_the_list(web_app):
    client = web_app.app.test_client()
    # One wrong try per account: no account reaches five, the address reaches twenty.
    assert [wrong(client, f"nobody{i}") for i in range(20)] == [200] * 20
    assert wrong(client, "student.test") == 429
    assert len(web_app._tries["ip:" + CLIENT_IP]) == 20


def test_window_forgets_old_tries(web_app):
    client = web_app.app.test_client()
    for _ in range(5):
        wrong(client, "student.test")
    assert wrong(client, "student.test") == 429
    age_the_notebook(web_app)
    assert right(client, "student.test", "demo") == 302


def test_blocked_try_is_not_counted_again(web_app):
    client = web_app.app.test_client()
    for _ in range(5):
        wrong(client, "student.test")
    before = len(web_app._tries["user:student.test"])
    assert wrong(client, "student.test") == 429
    assert len(web_app._tries["user:student.test"]) == before

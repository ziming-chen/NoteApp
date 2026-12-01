# Class 11 — CSRF: requests the user never meant to send

**App:** local NotesApp clone, HTTP on `127.0.0.1:8080`; attacker page on `localhost:9000`
**Author:** Chen Ziming (CHU 2023905333) — individual execution
**Date:** 2026-11-19
**Fix commit:** `6945c97` (report and evidence are in `docs/session11` on `main`)

Class 10 put Eve's code **inside** the victim's page. This class needs **no code in
NotesApp at all**: Eve only needs the victim's browser to send one request. The server
checks *who* the cookie belongs to and never *whether the person meant it* — flaw #11.
The fix makes every real form carry a secret that only NotesApp can print.

## Finding (hand-in)

[`audit.txt`](audit.txt) — summary: a page on `localhost:9000` changed eve's grade from
**9.1 to 19.5** while a teacher was merely logged in; after the per-session token was
added, the same page gets **400 Bad Request** and the grade does not move; the real
teacher and admin forms still save/add/ping.

## What we expected, and why

The lab asks for a guess before each step. Before the first request I expected
**302 — accepted**: `grades()` only checks `login_required("teacher")`, so a valid
teacher cookie is the whole credential, and the browser attaches that cookie to a
POST that another site triggered. After the fix I expected **400**, because the
request would no longer carry anything that proves it came from NotesApp's own form.

## Part 1 — the server trusts the cookie alone

Note 10 is **eve's** Mathematics grade (seed 9.1). A teacher logs in, then a
"change grade" POST is sent with nothing but that cookie — even claiming to come from
another site:

```bash
curl -s -c teacher.jar -d "username=prof.turing&password=teach123" \
     http://127.0.0.1:8080/login -o /dev/null -w "teacher login: HTTP %{http_code}\n"
curl -s -b teacher.jar -H "Origin: http://evil.example" \
     --data-urlencode "note_id=10" --data-urlencode "grade=20" \
     --data-urlencode "comment=Perfect work." \
     http://127.0.0.1:8080/grades -o /dev/null -w "forged request: HTTP %{http_code}\n"
```

Result: teacher login **302**, forged request **302**, and eve's dashboard then shows
`<td>20.0</td>` and `<td>Perfect work.</td>`
([transcript](evidence/before/part1_curl_transcript.txt)). The `Origin` header made no
difference — the server never looks at it.

## Part 2 — a real page the teacher only has to open

Curl had the cookie because I handed it over. A real attacker never sees it. The
attacker page [`prize.html`](evidence/before/prize.html) is a hidden form that submits
itself; it is served as a **second website** on `http://localhost:9000`.

Playwright drives this end to end ([`verify_csrf.js`](verify_csrf.js), headless
Chrome 157.0.8103.79): sign in as `prof.turing`, then open Eve's page and click
nothing on NotesApp.

| Observation | Result |
| --- | --- |
| signed-in identity in the victim browser | `prof.turing TEACHER` |
| request the browser sent to `/grades` | **302** |
| grade before / after | 20.0 → **19.5** |
| comment after | **"Changed by Eve's page."** |
| final URL | `http://localhost:8080/teacher` |

![teacher grade table after the forged request](evidence/before/csrf-attack-grades.png)

`localhost:9000` and `localhost:8080` are different **origins** but the same **site**
(ports are not part of a site), so `SameSite=Lax` does not stop this POST. That is why
the lab uses a second port, and why `SameSite` is only defence in depth here.

## Part 3 — the fix: a secret stamp on every real form

`web/app.py`, after the config block:

```python
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"      # defence in depth, not the fix

def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]

app.jinja_env.globals["csrf_token"] = csrf_token

@app.before_request
def check_csrf():
    if request.method != "POST" or request.endpoint in ("login", "verify_export"):
        return None
    if "user_id" not in session:      # not signed in: the route redirects to /login
        return None
    expected = session.get("csrf")
    sent = request.form.get("csrf_token", "")
    if not expected or not hmac.compare_digest(sent, expected):
        abort(400, "CSRF token missing or wrong")
```

Every real form now starts with the stamp — `teacher.html` (1 form) and `admin.html`
(3 forms: delete, create, ping):

```html
<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
```

Two details in that check matter more than the rest:

- **`not expected or` is mandatory.** Without it, a session that has no token yet
  compares `""` with `""`, they are *equal*, and a forged request passes. Fail closed.
- **`hmac.compare_digest`** keeps the comparison constant-time instead of leaking a
  matching prefix through timing.

Why Eve cannot simply copy the stamp: it lives in NotesApp's HTML, and another origin
may **send** requests to NotesApp but may never **read** its responses (same-origin
policy). Her page can fire blind requests; it cannot fetch the token first.

Replaying the Part 1 request after the rebuild:

| Request | Before | After |
| --- | --- | --- |
| POST `/grades`, cookie only, `Origin: http://evil.example` | 302 (saved) | **400** |
| same, with a wrong `csrf_token` | 302 (saved) | **400** |

([transcript](evidence/after/part3_forged_refused_transcript.txt))

## Part 4 — the real forms still work

A real teacher loads the page (which prints the token at
`name="csrf_token" value="aE5PI9M3…"`), then submits it: **302**, and eve's grade goes
back to **9.1 "Very strong final exam."**
([transcript](evidence/after/part4_real_form_transcript.txt)).

Admin side, with the token taken from `/admin`: **37** token fields rendered (35 delete
forms for 35 users + "add user" + "ping"); ping without a token **400**, with the token
**200**; a temporary user `csrf_demo` was created (**302**, id 36) and deleted again
(**302**) so the user count returned to **35**.

Browser re-tests after the fix:

- Eve's page: the browser posts, receives **400 Bad Request — "CSRF token missing or
  wrong"**, and note 10 stays 9.1 ([csrf-blocked.json](evidence/after/csrf-blocked.json),
  [screenshot](evidence/after/csrf-blocked-landing.png)).
- The real teacher form: one token field on the page, submit → **302**, grade saved
  ([csrf-realform.json](evidence/after/csrf-realform.json)).

The two grade-table screenshots (`csrf-blocked-grades.png`, `csrf-realform-grades.png`)
are byte-identical on purpose: in both runs the stored row is unchanged (note 10 =
9.1, "Very strong final exam."), so Chrome renders the same table, the same way. What
differs between the two runs is the landing page — the 400 page for the forged request,
the teacher page for the real form.

## Deviations from the lab baseline (read before grading)

1. **`/verify-export` is exempt from the global check.** That page has enforced its own
   per-session token since the Class 4 upload feature (`session["export_verify_csrf"]`,
   compared in `verify_export()`), so a second check would be redundant. It still
   refuses a tokenless upload with 400; this is the upload form, not a bypass.
2. **Anonymous POSTs skip the check.** The lab's version would return 400 for a POST
   from a browser that is not logged in. This build lets the route redirect to `/login`
   (302) as before, because an unauthenticated request carries no privilege to forge.
   Authenticated POSTs are always checked.
3. **The lab lists four forms; this app has five.** `admin.html` renders one delete form
   *per user row* (35 in the seed data), so counting "three admin forms" only holds for
   the static part of the page. The new test suite asserts *every* POST form carries the
   field rather than a fixed count.

## Tests

`pytest` → **115 passed** (9 new), coverage `web/app.py` **87 %**, security modules
100 %, total **90 %** ([pytest.txt](evidence/after/pytest.txt)).

- `tests/test_csrf.py` (new): the teacher and admin pages print the session token; a
  forged POST without a token and one with a wrong token are both 400; a session with
  no token cannot pass with an empty field; admin endpoints need the token too; login
  is exempt and anonymous POSTs still redirect; a guard test fails if **any** POST form
  in any template stops carrying a token.
- `tests/test_comment_storage.py`, `tests/test_stored_xss.py`,
  `tests/test_command_injection.py`: the POSTs now send the token, the way a browser
  does. They are not bypassed — the check runs in these tests.

## Scope and honesty

- **Measured:** the forged request accepted before the fix (302, grade 19.5, browser
  driven), refused after it (400, grade unchanged); real teacher/admin forms still work;
  115 tests pass.
- **Not measured / not addressed:** `SameSite` behaviour of other browsers; a
  per-request (rotating) token instead of one per session; token rotation on login;
  **login CSRF** (the login form is exempt, so an attacker can still log a victim into
  an attacker-controlled account); and JSON-body endpoints, of which this app has none
  (`request.form` only parses form bodies).
- **XSS defeats this fix.** If the stored-XSS flaw of Class 10 were still open, Eve's
  script would run *inside* `localhost:8080`, read the hidden field, and send the POST
  with a valid token. The two lessons are deliberately adjacent: escaping and tokens
  protect different things.
- “The cookie proves *who*, not *what they meant*” is the whole lesson; the token is the
  only part a cross-site attacker cannot obtain.

## Reproduce

```bash
docker compose -f docker-compose.yml -f compose.windows.yml up -d --build
# app http://localhost:8080 ; alice/alicepw, eve/evepw, prof.turing/teach123, admin/admin123

node verify_csrf.js attack  ./evidence/before   # expect 302 and grade 19.5 (before fix)
node verify_csrf.js blocked ./evidence/after    # expect 400 and grade unchanged (after fix)
node verify_csrf.js realform ./evidence/after   # expect 302 and grade saved
python -m pytest -q
```

`verify_csrf.js` serves the attacker page itself on port 9000 and uses the system
Chrome/Edge via `executablePath`, so no Playwright browser download is needed.

The fixed code is in [`fix-csrf.patch`](fix-csrf.patch); the fix commit is `6945c97`.

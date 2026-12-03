# Class 13 — Count the tries (brute force and rate limiting)

**Student:** 陈子明 Chen Ziming · CHU student ID 2023905333
**Lab:** [Count the tries](https://kristenpire.github.io/epita-security-labs/class13/count-the-tries/) — NotesApp flaw **#5** (no rate limiting)
**Repository:** <https://github.com/ziming-chen/NoteApp> · Head before the lab: `3b13853` (Class 12)
**Run on:** 3 December 2026, Windows 11, Docker Desktop, engine 29.8.2, Python 3.12

Nine doors are closed. The last one is still a password, and Eve does not break it — she tries
keys. NotesApp answered every try at full speed. This is what she got, and what the fix changes.

| | Attack | Measured |
| --- | --- | --- |
| 1 | 200 common passwords on `admin` | `admin / admin123` found at try **147**, in **11.4 s** |
| 2 | one password, `teach123`, on all 35 accounts | **4 accounts** open (`prof.hopper`, `prof.knuth`, `prof.lovelace`, `prof.turing`) in **0.8 s** |
| fix | counter per account (5 / 60 s) + per address (20 / 60 s) | attack 1: `{200: 5, 429: 195}`, not found · attack 2: `{200: 20, 429: 15}`, `FOUND: 0` |

Transcripts: [`evidence/before/attack_before.txt`](evidence/before/attack_before.txt),
[`evidence/after/part2_account_counter.txt`](evidence/after/part2_account_counter.txt),
[`evidence/after/part3_ip_counter.txt`](evidence/after/part3_ip_counter.txt).

---

## Part 1 — Two ways to guess

The lab's three files are used as delivered (`passwords.txt`, `guess.py`, `spray.py`, in the
submission package). `guess.py` sends one `POST /login` per password and reads only the status:

| Answer | Meaning |
| --- | --- |
| `302` | logged in |
| `200` | wrong password, login page again |
| `429` | refused without checking — the answer this lab builds |

**1b. Many keys, one door.** 200 passwords against `admin`:

```text
try   1  123456          -> 200
...
try 146  admin12         -> 200
try 147  admin123        -> 302

147 tries in 11.4 seconds. Answers: {200: 146, 302: 1}
FOUND: admin / admin123
```

**1c. The notebook nobody reads.** The app logged every try and did nothing with it:

```text
$ docker compose exec web tail -n 3 /var/log/notesapp/app.log
2026-12-03 08:43:48 login failure username='admin'
2026-12-03 08:43:48 login failure username='admin'
2026-12-03 08:43:48 login success user=admin role=admin
$ docker compose exec web grep -c "login failure" /var/log/notesapp/app.log
323          (177 before the attack: +146 wrong tries)
```

**1d. One key, many doors.** Usernames are not secret, so the first step is the class list:

```text
$ docker compose exec -T db psql -U notesapp -d notesapp -Atc "SELECT username FROM users ORDER BY username" > users.txt
users.txt: 35 accounts, first five: admin, alice, bob, carol, dave
teacher positions in that list: 22, 23, 24, 25

$ python spray.py teach123 users.txt
35 accounts, one try each, in 0.8 seconds. Answers: {200: 31, 302: 4}
FOUND: 4 accounts open with 'teach123': ['prof.hopper', 'prof.knuth', 'prof.lovelace', 'prof.turing']
```

Four teacher accounts, one second, and each of them collected **one** wrong try — below any
threshold that would have looked suspicious.

## Part 2 — A counter per account

Three small pieces in `web/app.py`, above the login route and inside it:

```python
MAX_TRIES = 5        # wrong tries allowed for one account
MAX_TRIES_IP = 20    # and for one address (a whole class can share one address)
WINDOW = 60          # in this many seconds
_tries = {}          # key -> the times of the recent wrong tries


def recent_tries(key):
    """The wrong tries for this key in the last WINDOW seconds."""
    now = time.time()
    _tries[key] = [t for t in _tries.get(key, []) if now - t < WINDOW]
    return _tries[key]
```

The check sits **before** the database query and before `check_password`, so a blocked try costs
no Argon2 time:

```python
        user_key = "user:" + username
        ip_key = "ip:" + (request.remote_addr or "")
        if (len(recent_tries(user_key)) >= MAX_TRIES
                or len(recent_tries(ip_key)) >= MAX_TRIES_IP):
            log(f"login blocked username={username!r}")
            error = "Too many attempts. Wait one minute."
            return render_template("login.html", error=error), 429
```

and each failure is counted where the app already logged it:

```python
        recent_tries(user_key).append(time.time())
        recent_tries(ip_key).append(time.time())
        log(f"login failure username={username!r}")
```

Attack 1 again, same list, same machine:

```text
200 tries in 1.3 seconds. Answers: {200: 5, 429: 195}
Not found.
```

Try 147 — the right password — was in the list, and the server never looked at it.

## Part 3 — A counter per address

The account counter cannot see Eve when she walks down the list: one try per account never reaches
five. So a second counter follows the **address** the tries come from, with a higher limit:

```python
MAX_TRIES_IP = 20    # a school can sit behind one address: 30 students, two typos, is normal
```

```text
$ python spray.py teach123 users.txt
try   1  admin           -> 200
...
try  20  olivia          -> 200
try  21  peggy           -> 429
try  22  prof.hopper     -> 429
...
try  35  zack            -> 429

35 accounts, one try each, in 0.6 seconds. Answers: {200: 20, 429: 15}
FOUND: 0 accounts open with 'teach123': []
```

The four teachers sit at positions 22–25, past the twentieth door. The checkpoints match the lab:
`200 × 20`, then `429`, `FOUND: 0`.

## Part 4 — Prove it, and see the price

```text
$ docker compose restart web          # the counters live in memory: a restart empties them
$ curl -d "username=alice&password=alicepw" http://127.0.0.1:8080/login   -> 302   the door still opens

$ python guess.py alice passwords.txt
200 tries in 1.2 seconds. Answers: {200: 5, 429: 195}
Not found.

$ curl -d "username=alice&password=alicepw" http://127.0.0.1:8080/login   -> 429   Eve locked alice out
$ curl -d "username=bob&password=bobpw"     http://127.0.0.1:8080/login   -> 302   bob is untouched
```

The counter does not know who is typing. Five wrong tries a minute is enough to keep a real user
out, which is why the wait is one minute and not forever:

```text
$ (wait 62 s)
$ curl -d "username=alice&password=alicepw" http://127.0.0.1:8080/login   -> 302   the lock opened itself
```

The log now tells a different story — **25** `login failure` and **211** `login blocked` lines in
this container's life:

```text
2026-12-03 08:45:22 login blocked username='alice'
```

**The price, in one sentence:** Eve can still stop alice from logging in for a minute at a time, as
long as Eve can send five wrong tries a minute from her own address — the fix makes guessing slow
and visible, it does not make a weak password strong.

## Tests

`pytest` → **122 passed**, the four security modules at 100 % statements and branches
([pytest.txt](evidence/after/pytest.txt)). Seven new checks in
[`tests/test_rate_limit.py`](../../tests/test_rate_limit.py): five wrong tries then 429; the right
password refused while blocked; a success does not count; another account is untouched; twenty
different accounts from one address still hit the address limit; the window forgets old tries; a
blocked try is not counted again. `tests/conftest.py` empties `_tries` before each test so one
test's wrong tries cannot block the next.

## Deviations from the lab baseline (read before grading)

1. **`NOTESAPP_HOST`.** Docker publishes on `127.0.0.1` only; on this machine `localhost` resolves
   to `::1` first and every Python connection waited about 2 s (a first run of attack 1 took
   313.6 s for the same 147 tries). `guess.py` got one line —
   `HOST = os.environ.get("NOTESAPP_HOST", "localhost")` — and the runs above used
   `NOTESAPP_HOST=127.0.0.1`. No other change to the lab scripts.
2. **`/login` is already exempt from the Class 11 CSRF check**, so the scripts work without a
   token; the timing failures in the lab's own troubleshooting section do not apply here.
3. **`admin` and `alice` store Argon2id hashes** (Classes 5 and 7). Wrong tries against them cost
   ~77 ms each, which is why attack 1 took 11.4 s while 35 plaintext-compared accounts took 0.8 s.
   Argon2 slows one guess; it did not stop 147 of them.
4. **The counters live in the process memory.** A restart forgets them (used in Part 4a), several
   worker processes would each keep their own, and nothing is persisted. For one Flask process
   this is the lab's design; it is not a production rate limiter.
5. **`request.remote_addr` is the direct client.** Behind the Class 5 nginx overlay every request
   would carry nginx's address, so the per-address counter would see one bucket for the whole
   world. A real deployment must take the address from a trusted proxy header, and must not trust
   `X-Forwarded-For` blindly.
6. **Not done, stated plainly:** no exponential backoff, no captcha or second factor here, no
   per-account notification, no unlock command for a locked-out student (the lab's timeout is the
   only release), and no test of `Flask-Limiter`.

## Reproduce

```bash
docker compose -f docker-compose.yml -f compose.windows.yml up -d --build
export NOTESAPP_HOST=127.0.0.1            # PowerShell: $env:NOTESAPP_HOST = '127.0.0.1'
python guess.py admin passwords.txt       # before the fix: found at 147
python spray.py teach123 users.txt        # before the fix: 4 accounts
docker compose restart web                # after the fix: empty the counters
python guess.py alice passwords.txt       # after: 200 x 5, 429 x 195
```

The accounts: `alice/alicepw`, `bob/bobpw`, `admin/admin123`, `prof.turing/teach123`.
The code change is in [`fix.patch`](fix.patch); the evidence in [`evidence/`](evidence/).

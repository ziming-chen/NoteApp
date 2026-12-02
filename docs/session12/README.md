# Class 12 — Change the locks, take back the keys (secrets, permissions, Docker)

**Student:** 陈子明 Chen Ziming · CHU student ID 2023905333
**Lab:** [Change the locks, take back the keys](https://kristenpire.github.io/epita-security-labs/class12/secrets-permissions-docker/) — NotesApp flaws **#12** (secret in Git), **#6** (loose Linux permissions), **#13** (insecure container)
**Repository:** <https://github.com/ziming-chen/NoteApp> · Head before the lab: `d685cc6` (Class 11)
**Run on:** 2 December 2026, Windows 11, Docker Desktop, engine 29.8.2, Compose 5.5.1

Three findings, then one fix. Every number below comes from this machine; the transcripts are in
[`evidence/`](evidence/).

| | Finding | Measured before |
| --- | --- | --- |
| 1 | A password deleted in September is still in Git | `git show 9f1e9fe:web/config.py` → `notesapp_pg_pw_2024`, `s3cr3t`, `dev-session-key` |
| 2 | The same password is still in today's tree | 5 lines in 4 files of live code (4 in 3 excluding the test fixture) |
| 3 | The app is root, with open files and two tunnels to the host | `uid=0(root)`; `-rw-rw-rw-` config file with the DB password; `-rwxrwxrwx` password dump; `/var/run/docker.sock`; `/host` = whole project |

**The fix:** three new secrets in `.env` (never committed), `docker compose` reads only their names,
no secret has a default in the code, the database password was changed with `ALTER USER`, the
container runs as `notesapp` with one writable log directory, and the socket and `/host` mounts are
gone. The old password is now **refused** by the database, and the app still works for alice, the
teacher and the admin.

---

## Part 1 — What Git remembers

```text
$ git log --oneline -- web/config.py
aac1eb6 Move config to environment variables
9f1e9fe Add hard-coded config for database and JWT

$ ls web/config.py                 -> no such file (the file is gone from the working tree)
$ git show 9f1e9fe:web/config.py
POSTGRES_PASSWORD = "notesapp_pg_pw_2024"
JWT_SECRET = "s3cr3t"
SECRET_KEY = "dev-session-key"
```

Deleting the file added a page that says "deleted"; the September page is still bound in. Git can
only **add** pages, so a secret that was committed once is public for every clone — and this
repository is already pushed to GitHub.

The commit that "moved the config out of the code" moved the values, not the lock:

```text
$ git grep -n notesapp_pg_pw_2024          (before the fix)
docker-compose.yml:7       POSTGRES_PASSWORD: notesapp_pg_pw_2024
docker-compose.yml:25      POSTGRES_PASSWORD: notesapp_pg_pw_2024
web/Dockerfile:17          printf 'DB_PASSWORD=notesapp_pg_pw_2024\n' > /app/config.env
web/app.py:41              DB_PASSWORD = os.environ.get("POSTGRES_PASSWORD", "notesapp_pg_pw_2024")
tests/conftest.py:22       "password": "notesapp_pg_pw_2024"
```

That is **5 lines in 4 live files** (the lab's "4 in 3" counts only `docker-compose.yml` ×2,
`web/Dockerfile`, `web/app.py`; this fork has an extra test fixture). Seven more lines in archived
reports and build logs, which are historical records and are kept on purpose.

A scanner is not proof. `gitleaks` over all 27 commits reports **16 findings**, and **none of them
is a live secret**:

| Rule | Count | What it actually matched |
| --- | --- | --- |
| `jwt` | 9 | tokens captured as evidence in Classes 6, 7, 10 and 11 — all dead (expired, or signed with keys rotated since) |
| `generic-api-key` | 7 | three `token_sha256` hashes from Class 7 evidence and one Class 11 CSRF token — hashes and a session token, not keys |

It never flags `s3cr3t` or `notesapp_pg_pw_2024`: they look like words. A clean scan would not have
proved anything either.

One detail that differs from the lab: `JWT_SECRET` was already `${JWT_SECRET:?...}` — Class 7 moved
it out and rotated it. So the "your own secret" checkpoint finds only the variable name in
`docker-compose.yml`, and the strong value lived in `.env`, which Git never saw. It was rotated
again in Part 2.

## Part 2 — Change the locks

`.env` next to `docker-compose.yml`, three values of `secrets.token_urlsafe(32)` (43 characters
each), written as ASCII without a BOM:

```text
POSTGRES_PASSWORD=*****    JWT_SECRET=*****    SECRET_KEY=*****
```

`git check-ignore -v .env` → `.gitignore:13:.env`, and `git status` never lists it. The names, with
no values, are committed in [`.env.example`](../../.env.example) so the next developer knows what to
fill in.

`docker-compose.yml` keeps only the names. All three use the `:?` form, which is stricter than the
lab's `${NAME}`: with an empty or missing value Compose refuses to start instead of substituting an
empty string.

```yaml
      POSTGRES_PASSWORD: "${POSTGRES_PASSWORD:?Set POSTGRES_PASSWORD in .env}"   # under db and under web
      JWT_SECRET: "${JWT_SECRET:?Set JWT_SECRET in your environment or local .env}"
      SECRET_KEY: "${SECRET_KEY:?Set SECRET_KEY in .env}"
```

`web/app.py` has no default any more — a missing value is a `KeyError` at startup:

```python
DB_PASSWORD = os.environ["POSTGRES_PASSWORD"]
JWT_SECRET = os.environ["JWT_SECRET"]
SECRET_KEY = os.environ["SECRET_KEY"]
```

`tests/conftest.py` now reads the password from the environment too; it used to keep its own copy of
the old one.

**Changing the value in `.env` does not change the lock.** The database still had the September
password, because PostgreSQL only uses `POSTGRES_PASSWORD` when it creates the cluster. So the lock
was changed where it lives:

```text
$ docker compose exec db psql -U notesapp -d notesapp -c "ALTER USER notesapp PASSWORD '<new value>';"
ALTER ROLE
```

Then `docker compose up -d --build`, and the September key opens nothing:

```text
$ docker compose exec web python -c "import psycopg2; psycopg2.connect(host='db', dbname='notesapp',
      user='notesapp', password='notesapp_pg_pw_2024'); print('OLD PASSWORD STILL WORKS')"
psycopg2.OperationalError: ... FATAL:  password authentication failed for user "notesapp"
```

The new value works (`NEW PASSWORD WORKS`), and the data survived: **35 users, 60 notes**, note 10
still `9.1`, still `aesgcm:v1:` ciphertext. The page is still in the notebook; the key on it opens
nothing.

## Part 3 — Take back the keys

**Who the app is** (before): `uid=0(root) gid=0(root) groups=0(root)`.

**What it could touch** (before):

| Path | Mode | Content |
| --- | --- | --- |
| `/app/config.env` | `-rw-rw-rw- 1 root root 32` | `DB_PASSWORD=notesapp_pg_pw_2024` |
| `/app/backups/users_backup.sql` | `-rwxrwxrwx 1 root root 81` | `admin:admin123:admin`, `prof.turing:teach123:teacher` |
| `/var/run/docker.sock` | `srw-rw---- 1 root root` | the host Docker engine's door |
| `/host` | the whole project tree | `docker-compose.yml`, `docs/`, `tests/`, … |
| `/var/log/notesapp/app.log` | `-rwxrwxrwx 1 root root` | the app's own log, writable by everyone |

Ten characters read in groups: file type, then owner / group / everyone. `rw-rw-rw-` means every
user in the container can read **and change** the file; `777` adds execute for everybody.

**The fix.** `web/Dockerfile` no longer creates a config file or a password dump at all — a file
that does not exist cannot leak — and the last instruction before the entry point is `USER notesapp`:

```dockerfile
RUN useradd --system --no-create-home notesapp \
    && mkdir -p /var/log/notesapp \
    && touch /var/log/notesapp/app.log \
    && chown -R notesapp:notesapp /var/log/notesapp \
    && chmod 0750 /var/log/notesapp \
    && chmod 0640 /var/log/notesapp/app.log

USER notesapp
```

`docker-compose.yml` lost its whole `volumes:` block under `web`: no `/var/run/docker.sock`, no
`.:/host`. Nothing in the app needed either one — it reaches the database over Compose's own
network and does not talk to Docker.

## Part 4 — Prove it

Same commands as Part 3, after `docker compose up -d --build`:

```text
$ docker compose exec web id
uid=999(notesapp) gid=999(notesapp) groups=999(notesapp)

$ docker compose exec web ls -l /app/config.env /app/backups /var/run/docker.sock /host
ls: cannot access '/app/config.env': No such file or directory
ls: cannot access '/app/backups': No such file or directory
ls: cannot access '/var/run/docker.sock': No such file or directory
ls: cannot access '/host': No such file or directory

$ docker compose exec web touch /app/newfile
touch: cannot touch '/app/newfile': Permission denied
```

The one key it still has is its log:

```text
$ ls -ld /var/log/notesapp          -> drwxr-x--- 1 notesapp notesapp
$ ls -l  /var/log/notesapp/app.log  -> -rw-r----- 1 notesapp notesapp
$ tail -5 /var/log/notesapp/app.log -> 2026-12-02 15:28:51 comment migration migrated=0 verified=60
```

That log line is the app doing its work as `notesapp`. `docker image inspect noteapp-web
--format '{{.Config.User}}'` → `notesapp`; `docker inspect noteapp-web-1` shows only the two
read-only secret files as mounts, and `127.0.0.1:8080` as the only published port.

**Still works** — same three flows as before the fix, as users, over HTTP with their own cookies
(`evidence/before/app_flows_before.txt`, `evidence/after/app_flows_after.txt`):

| Flow | Before | After |
| --- | --- | --- |
| alice logs in, `/dashboard` shows her grades | 302 → 200 | 302 → 200 |
| prof.turing loads `/teacher`, takes the CSRF token, saves note 10 | 302 | 302 |
| admin pings `127.0.0.1` with the token | 200, real ping output | 200, real ping output |
| eve's note 10 afterwards | 9.1, comment intact | 9.1, comment intact |

The app never needed root, the open files, the socket or the project tree.

No secret is left in the files Git follows. The only hit in live code is a **deliberate** negative
test:

```text
$ git grep -n -e notesapp_pg_pw_2024 -e s3cr3t -e dev-session-key -- . ":(exclude)docs"
tests/test_jwt.py:27:    old_token = signed_token(web_app, {"alg": "HS256"}, CLAIMS, "s3cr3t")
```

Class 7's test suite signs a token with the old key to prove the server refuses it. Keeping the dead
key in a test is the point: it is unusable. Everything else is in `docs/` (history) — 15 files.

## Tests

`pytest` → **115 passed**, the four security modules at **100 %** statements and branches
([pytest.txt](evidence/after/pytest.txt)). The suite runs inside the image (`docker compose run`),
from the repository mounted at `/src`, with a disposable database per integration test. The old
suite did not need changes: only `conftest.py` had to stop carrying a copy of the password.

## Free choices and honest boundaries

- **The database port is still published** (`127.0.0.1:15432`, from `compose.windows.yml`). The lab
  calls this optional; the README's test workflow needs a database reachable from the host, so I kept
  it. It is the last door on this machine: the fix is to run the suite inside Compose
  (`TEST_DB_HOST=db`) and delete both `ports:` blocks.
- **`:?` instead of plain `${…}`** for all three variables: stricter, not weaker.
- **`JWT_SECRET` rotated too.** Everyone was logged out after Part 2; user passwords are untouched
  (Argon2id hashes in the database).
- **The DB container was recreated** because its `environment:` changed; the `pgdata` volume kept
  every row (35/60 checked after the change).
- **Verified over HTTP sessions, not a browser window.** The three flows were driven with `curl`
  cookies and form posts against the same pages a person uses; no screenshot of the app is included.
- **`.secrets/*.key`** (Classes 3 and 4) are mounted as Docker secrets. They are already outside Git
  and were not part of this lab.
- **The `s3cr3t` and `notesapp_pg_pw_2024` strings stay in `docs/`** (Classes 3–11 reports, build
  logs). Rewriting archived evidence would falsify it; both values are dead, which is why keeping
  them is safe.
- **Not done, stated plainly:** no secret manager (Vault, SOPS, Docker Swarm secrets) — `.env` is
  least privilege for a laptop, not for production; no image scanning (`docker scout`); no
  read-only root filesystem, no dropped capabilities, no resource limits, no non-root database
  user; `docker compose down` was not run.

## Reproduce

```bash
python -c "import secrets; print(secrets.token_urlsafe(32))"   # three times -> .env
docker compose -f docker-compose.yml -f compose.windows.yml up -d --build
docker compose exec web id
docker compose exec web ls -l /app/config.env /app/backups /var/run/docker.sock /host
docker compose exec web touch /app/newfile
docker compose exec -T db psql -U notesapp -d notesapp -c "ALTER USER notesapp PASSWORD '<new value>';"
```

Accounts: `alice/alicepw`, `eve/evepw`, `prof.turing/teach123`, `admin/admin123`.
The code change is in [`fix.patch`](fix.patch); the evidence in [`evidence/`](evidence/).

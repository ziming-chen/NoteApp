# 第十二课学习说明 — 换锁，拿回钥匙（密钥、权限、Docker）

**课程实验：** [Change the locks, take back the keys](https://kristenpire.github.io/epita-security-labs/class12/secrets-permissions-docker/)
**对应缺陷：** NotesApp #12（密钥进了 Git）、#6（Linux 权限过松）、#13（容器不安全）
**实测日期：** 2026-12-02 · 本机 Docker Desktop / Engine 29.8.2 / Compose 5.5.1
**英文交付版：** [README.md](README.md) · **原始证据：** [evidence/](evidence/)

---

## 一、这一课只讲两个想法

前十一课都在“关门”，让 Eve 进不来。这一课换问题：**万一有一个 bug 进来了，她能得到多少？**

**想法 1：秘密拿不回来，只能换锁。**
Git 是一本只能**加页**的笔记本。删掉文件，等于加一页写着“已删除”；九月那页还在本子里，而且每个 clone 都有一份完整笔记本。所以一个秘密只要提交过一次，就等于公开。唯一真正的修复是让那个秘密**失效**——换锁。

**想法 2：每个程序只拿它需要的钥匙（least privilege，最小权限）。**
总有一天会被攻破。被攻破时，Eve 拿到的权力就是那个程序的权力。程序是 `root`、能读所有文件、还能和 Docker 引擎说话，她就拿到一切；程序只是一个普通用户、只有一个小文件夹，她只得到一个小房间。

---

## 二、Part 1：Git 记得什么

### 实测命令与结果

```text
$ git log --oneline -- web/config.py
aac1eb6 Move config to environment variables
9f1e9fe Add hard-coded config for database and JWT

$ git show 9f1e9fe:web/config.py
POSTGRES_PASSWORD = "notesapp_pg_pw_2024"
JWT_SECRET = "s3cr3t"
SECRET_KEY = "dev-session-key"
```

`web/config.py` 在工作区早已不存在，但 `git show <提交>:<路径>` 能直接把历史里那一版读出来。

### 为什么

Git 保存内容的方式是**内容寻址**：每个文件内容算一个哈希（blob），提交只是指向某个目录树（tree）再指向这些 blob。删文件产生的新提交里没有这个 blob 的引用，但 blob 本身还在对象库里，只要还有一个提交能走到它，它就活着。`git show` 就是从那个旧提交走进去。

推论：
- 只要仓库被 push 过，所有历史就都在别人的硬盘上；改本地历史没有意义。
- `git log` 只显示提交信息，**不显示内容**，所以“看起来删掉了”不等于删掉了。
- 真正安全的做法只有：**把这个值当已泄露，换掉它**。

### 第二个发现：值只是被搬了家

```text
$ git grep -n notesapp_pg_pw_2024       （修复前）
docker-compose.yml:7 / :25   两条
web/Dockerfile:17            printf 'DB_PASSWORD=...' > /app/config.env
web/app.py:41                os.environ.get("POSTGRES_PASSWORD", "notesapp_pg_pw_2024")
tests/conftest.py:22         "password": "notesapp_pg_pw_2024"
```

课件写“4 行 3 个文件”，那是只数 `docker-compose.yml`（2 行）、`web/Dockerfile`、`web/app.py`。本仓库多一个测试夹具，所以是 **5 行 4 个文件**。另外 7 行历史报告和构建日志里的记录是存档，故意保留。

**默认值是隐蔽的坑：** `os.environ.get("POSTGRES_PASSWORD", "...")` 的意思是“环境变量没有就用这个字符串”。它让程序在配置缺失时“照常工作”，于是那个旧密码永远留在代码里。这正是 Part 2 要去掉的东西。

### 扫描器为什么不能当证明

`gitleaks` 扫了 27 个提交，报 **16 处**，但**没有一处是还在用的秘密**：9 处是第 6、7、10、11 课留作证据的 JWT（早已过期或用旧密钥签的），7 处是第 7 课证据里的 `token_sha256` 哈希和第 11 课的一个 CSRF token。

它**没有**报 `s3cr3t` 和 `notesapp_pg_pw_2024`——它们长得像普通单词。结论：扫描干净不等于安全，扫描报错也需要人读一遍。

### 和课件不同的一点

`JWT_SECRET` 在第七课就已经改成 `${JWT_SECRET:?...}` 并换过值，所以“你的强密钥在不在 `docker-compose.yml` 里”这个检查点在本仓库只能看到变量名；强值是放在 `.env` 里的，Git 从没看见。Part 2 还是把它再换了一次。

---

## 三、Part 2：把“名字”和“值”分开

目标状态：

```text
Git 里的 docker-compose.yml   ->  只有名字 ${POSTGRES_PASSWORD}
本机 .env（Git 忽略）          ->  真正的值
docker compose 启动时          ->  把两者合起来，作为环境变量交给容器
```

### `.env` 与变量插值

- `.env` 放在 `docker-compose.yml` **同一个目录**，名字必须正好是 `.env`。
- `${NAME}` 是 Compose 的插值语法：启动时把 `.env`（或 shell 环境）里的值填进去。
- 本仓库用的是 `${NAME:?提示语}`：值为空或不存在时 **Compose 直接报错退出**，而不是塞一个空字符串。比课件版本更严格，方向一样。
- 三个值用 `secrets.token_urlsafe(32)` 生成：32 个随机字节 → 43 个字符的 URL 安全字符串。

```text
$ git check-ignore -v .env
.gitignore:13:.env	.env
```

`.env.example` 只写名字、不写值，**要提交**，让下一个开发者知道该填什么。

### 为什么改了 `.env` 还要 `ALTER USER`

这是本课最容易漏的一步。PostgreSQL 的 `POSTGRES_PASSWORD` 环境变量**只在初始化数据目录（initdb）时使用一次**。数据卷 `pgdata` 已经存在，所以改 `.env` 只会改“应用拿什么密码去连”，数据库里存的密码还是旧的。真正换锁是改数据库里的角色：

```text
$ docker compose exec db psql -U notesapp -d notesapp -c "ALTER USER notesapp PASSWORD '<新值>';"
ALTER ROLE
```

然后重建并验证旧钥匙已经开不了门：

```text
$ docker compose exec web python -c "import psycopg2; psycopg2.connect(host='db', dbname='notesapp',
      user='notesapp', password='notesapp_pg_pw_2024'); print('OLD PASSWORD STILL WORKS')"
FATAL:  password authentication failed for user "notesapp"
```

新密码能连（`NEW PASSWORD WORKS`），数据没丢：**35 个用户、60 条成绩**，note 10 仍是 `9.1`、评语仍是 `aesgcm:v1:` 密文。

> 课件那句话值得记住：**“那一页还在笔记本里，只是上面的钥匙什么都开不了。”**

### 顺带修的两处

- `web/app.py`：三个秘密都改成 `os.environ[...]`，没有默认值。缺配置就在启动时报 `KeyError`，而不是悄悄用旧值。
- `tests/conftest.py`：测试原本自己也存了一份旧密码，改成读环境变量。否则 Part 2 之后测试全挂。

---

## 四、Part 3：Linux 权限与“容器里的我是谁”

### `ls -l` 的十个字符

以 `-rw-rw-rw-` 为例：

| 位置 | 含义 |
| --- | --- |
| 第 1 位 | 文件类型：`-` 普通文件、`d` 目录、`s` socket、`l` 链接 |
| 第 2–4 位 | **属主**（owner）的读/写/执行 `rwx` |
| 第 5–7 位 | **属组**（group）的权限 |
| 第 8–10 位 | **其他人**（everyone else）的权限 |

所以 `-rw-rw-rw-` = 所有人可读可写；`-rwxrwxrwx`（777）= 所有人还能执行；`-rw-r-----`（640）= 只有属主能改、属组能读；`drwxr-x---`（750）= 属主可进可改，属组可进可读，其他人进不去。

修复前实测：

| 路径 | 权限 | 内容 |
| --- | --- | --- |
| `/app/config.env` | `-rw-rw-rw-` root root 32 字节 | `DB_PASSWORD=notesapp_pg_pw_2024` |
| `/app/backups/users_backup.sql` | `-rwxrwxrwx` root root 81 字节 | `admin:admin123:admin`、`prof.turing:teach123:teacher` |
| `/var/run/docker.sock` | `srw-rw----` root root | 宿主机 Docker 引擎的门 |
| `/host` | 整个项目目录 | `docker-compose.yml`、`docs/`、`tests/`…… |
| `/var/log/notesapp/app.log` | `-rwxrwxrwx` root root | 应用自己的日志，所有人都能改 |

### 为什么 `docker.sock` 比密码更可怕

能对 Docker 引擎发命令的程序，可以**启动任意镜像、把宿主机任意目录挂进容器**。也就是说：拿到 socket ≈ 拿到这台机器。所以课件说“证明它在就够了，不要真用它”。本课只 `ls` 看它存在，没有调用。

`/host` 是 bind mount：把宿主机当前目录挂进容器。它让容器直接看见（并能改）你的源码，包括 `.git`。

### 修法：一个用户、一个可写目录

```dockerfile
RUN useradd --system --no-create-home notesapp \
    && mkdir -p /var/log/notesapp \
    && touch /var/log/notesapp/app.log \
    && chown -R notesapp:notesapp /var/log/notesapp \
    && chmod 0750 /var/log/notesapp \
    && chmod 0640 /var/log/notesapp/app.log

USER notesapp
```

- `useradd --system`：系统用户（没有家目录、不能交互登录），`--no-create-home` 连家目录都不建。
- `chown` 把唯一需要的写权限（日志目录）交给它；`chmod` 收紧到 750 / 640。
- **`config.env` 和密码备份根本不创建了**——不存在的文件不会泄露。
- `USER notesapp` 之后的指令和最终的 `CMD` 都以这个用户运行；它写在镜像元数据里（`docker image inspect ... {{.Config.User}}` → `notesapp`）。

Compose 里删掉 `web` 的整个 `volumes:`：

```yaml
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock     # 删
      - .:/host                                        # 删
```

这个应用两者都不需要：数据库走 Compose 自己的网络（服务名 `db`），也不跟 Docker 说话。

---

## 五、Part 4：怎么证明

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

四句 `No such file` + 一句 `Permission denied` = 一把小钥匙。它唯一还能写的是自己的日志：

```text
drwxr-x--- 1 notesapp notesapp  /var/log/notesapp
-rw-r----- 1 notesapp notesapp  /var/log/notesapp/app.log
```

日志里还在写 `comment migration migrated=0 verified=60`，说明应用是**以 notesapp 身份正常工作**的，不是靠 root 才跑起来。

三条真实流程（用 cookie + 表单提交，和浏览器走同一条路）修复前后完全一致：alice 登录看到成绩、prof.turing 带 token 保存 note 10、admin 带 token ping 通 `127.0.0.1`。eve 的 note 10 始终是 `9.1`。

---

## 六、英文术语表

| 英文 | 中文 | 一句话 |
| --- | --- | --- |
| least privilege | 最小权限 | 只给程序它真正需要的权限 |
| secret | 密钥/秘密值 | 密码、签名密钥、会话密钥这类不能公开的值 |
| Git history / object store | Git 历史/对象库 | 只能追加；删文件不会删 blob |
| environment variable | 环境变量 | 运行时注入的配置，不写进代码 |
| interpolation | 插值 | `${NAME}` 在启动时被替换成值 |
| bind mount | 绑定挂载 | 把宿主机目录直接挂进容器 |
| named volume | 命名卷 | Docker 管理的持久化存储（这里是 `pgdata`） |
| USER directive | USER 指令 | 指定镜像里后续命令以哪个用户运行 |
| uid / gid | 用户/组编号 | `uid=0` 就是 root |
| permissions / mode | 权限位 | `rwx` 三位一组，共三组 |
| socket | 套接字 | 进程间通信端点；`docker.sock` 是引擎的入口 |
| fail closed | 出错即拒绝 | 缺条件时默认拒绝，而不是放行 |
| entrypoint / CMD | 入口命令 | 容器启动时执行什么 |
| hashing vs encryption | 哈希 vs 加密 | 哈希不可逆；加密可解密 |

---

## 七、代码入口

| 位置 | 看什么 |
| --- | --- |
| [`docker-compose.yml`](../../docker-compose.yml) | 三个 `${...:?}`；`web` 下已无 `volumes:` |
| [`web/Dockerfile`](../../web/Dockerfile) | `useradd` + `chmod 0750/0640` + `USER notesapp` |
| [`web/app.py:36-48`](../../web/app.py) | 配置段：`os.environ[...]`，无默认值 |
| [`tests/conftest.py:18-26`](../../tests/conftest.py) | 测试数据库连接，密码来自环境 |
| [`.env.example`](../../.env.example) | 三个名字，没有值 |
| [`fix.patch`](fix.patch) | 本次全部代码改动（4 个文件 + 新文件） |

---

## 八、怎么在本机复现

```powershell
# 1. 生成三个新值，写进 NoteApp\.env（不要提交）
python -c "import secrets; print(secrets.token_urlsafe(32))"    # 跑三次

# 2. 启动
cd NoteApp
docker compose -f docker-compose.yml -f compose.windows.yml up -d --build

# 3. 看身份与文件
docker compose exec web id
docker compose exec web ls -l /app/config.env /app/backups /var/run/docker.sock /host
docker compose exec web touch /app/newfile

# 4. 换数据库的锁（把 .env 里的 POSTGRES_PASSWORD 填进去）
docker compose exec db psql -U notesapp -d notesapp -c "ALTER USER notesapp PASSWORD '<新值>';"

# 5. 旧钥匙应该被拒绝
docker compose exec web python -c "import psycopg2; psycopg2.connect(host='db', dbname='notesapp', user='notesapp', password='notesapp_pg_pw_2024'); print('OLD PASSWORD STILL WORKS')"
```

账号：`alice/alicepw`、`eve/evepw`、`prof.turing/teach123`、`admin/admin123`。
跑测试：`docker compose run --rm -v "<仓库路径>:/src" -w /src web python -m pytest -q`（镜像里没有 pytest，需先 `pip install pytest`，见 [pytest.txt](evidence/after/pytest.txt) 的命令）。

---

## 九、自测问题

1. 删除 `web/config.py` 之后，为什么 `git show 9f1e9fe:web/config.py` 还能读到内容？
2. 为什么“清理 Git 历史”不能解决问题？
3. 扫描器没报 `s3cr3t`，可能是它没发现，也可能是别的原因——分别是什么？
4. `.env` 改了，数据库密码为什么没变？哪条命令才真的改了它？
5. `-rw-rw-rw-` 和 `-rw-r-----` 分别允许谁做什么？`0750` 用字母怎么写？
6. 为什么 `os.environ.get("X", "默认值")` 在这类配置上是危险写法？
7. 容器以 root 运行，和挂载 `docker.sock`，哪一个后果更严重？为什么？
8. `USER notesapp` 写在 Dockerfile 末尾而不是开头，会有什么不同？
9. 课件为什么强调“只证明 socket 存在，不要用它”？
10. 如果 `.env` 已经被 push 过，正确的下一步是什么？

<details>
<summary>参考要点</summary>

1. 删除只是新提交里不再引用那个 blob；旧提交仍能走到它，blob 还在对象库。
2. 别人已经 clone 过完整历史；你改本地历史，别人的副本还在。只能换值。
3. 单词形态弱（正则/熵不触发）；或者它确实不在扫描范围（本仓库的强 `JWT_SECRET` 在 `.env`，从未提交）。
4. Postgres 的 `POSTGRES_PASSWORD` 只在 initdb 时用一次，卷已存在；只有 `ALTER USER ... PASSWORD` 改的是数据库里真正的凭据。
5. `rw-rw-rw-`：所有人可读可写；`rw-r-----`：属主读写、属组只读、其他人无权限；`0750` = `rwxr-x---`。
6. 缺配置时它会静默使用代码里的值，于是一个已经泄露的密码继续有效，而且没人会注意到。
7. `docker.sock` 更严重：等于宿主机 Docker 的控制权，可挂载任意目录、启动任意容器；root 只在容器内部。
8. 写在哪一行之后，就以哪个用户运行。放在所有 `RUN`/`COPY` 之后、`CMD` 之前，既保留了安装依赖需要的 root，又让运行时是普通用户。
9. 它不是“读一下”的文件，而是一个控制接口；对被攻破的容器来说，等于把宿主机交出去。实验只做观察。
10. 当作已泄露：立刻换值、改数据库锁、必要时吊销相关令牌；不要试图从历史里抹掉。
</details>

---

## 十、这一课最该记住的一句

> 你永远关不完所有的门。所以现在就要决定：门被推开时，Eve 看到的是一个 root 账户、几个装满密码的文件和一条通往 Docker 的路，还是一个小用户和它自己的一个日志文件。

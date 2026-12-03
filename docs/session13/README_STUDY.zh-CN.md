# 第十三课学习说明 — 数一数他试了几次（暴力破解与限流）

**课程实验：** [Count the tries](https://kristenpire.github.io/epita-security-labs/class13/count-the-tries/)
**对应缺陷：** NotesApp #5（登录没有任何速率限制）
**实测日期：** 2026-12-03 · 本机 Docker Desktop / Engine 29.8.2 / Python 3.12
**英文交付版：** [README.md](README.md) · **原始证据：** [evidence/](evidence/)

---

## 一、这一课在讲什么

前面九课都在关各种各样的门。最后一扇门还是**密码**，而今天的 Eve 不去撬门——她**一把一把地试钥匙**。NotesApp 每次都老老实实回答，而且快得像没有人在试。

两个想法：

**1. 数错的次数，然后说“等一下”。**
错一次密码对攻击者来说不花任何成本，所以她会发几千次。修法很小：服务器**记下**错的次数，几次之后**一分钟内不再检查**，直接回答 `429 Too Many Requests`。

**2. “慢”不等于“挡住”。**
计数器不会让 `teach123` 变成强密码。它只是让猜测变**慢**、变**显眼**。慢下来才有时间：让人看见异常，让强密码撑住。

---

## 二、Part 1：两种猜法

### 先分清两个词

| 英文 | 中文 | 做法 | 特点 |
| --- | --- | --- | --- |
| brute force | 暴力破解 | **一把钥匙一把钥匙开同一扇门**：对 `admin` 试 200 个常见密码 | 每个账号错很多次，容易被“每账号计数”发现 |
| password spraying | 密码喷洒 | **同一把钥匙开很多扇门**：用 `teach123` 试 35 个账号 | 每个账号最多错 1 次，**每账号计数看不见** |

这就是为什么本课要**两个**计数器。只做一个，另一种攻击仍然通。

### 脚本只看一个数字

`guess.py` 对每个密码发一次 `POST /login`，然后只读 HTTP 状态码：

| 服务器回答 | 含义 |
| --- | --- |
| `302` | 登录成功（跳到首页） |
| `200` | 密码错（重新显示登录页） |
| `429` | 太多次了，服务器**根本没检查**密码 |

### 实测（修复前）

```text
try 147  admin123        -> 302
147 tries in 11.4 seconds. Answers: {200: 146, 302: 1}
FOUND: admin / admin123
```

`admin123` 在词表第 **147** 位，11.4 秒到手。日志里 146 行 `login failure username='admin'` 全部写在同一秒附近——应用**看见了全部**，**记下了全部**，**什么也没做**。

喷洒：

```text
35 accounts, one try each, in 0.8 seconds. Answers: {200: 31, 302: 4}
FOUND: 4 accounts open with 'teach123': ['prof.hopper', 'prof.knuth', 'prof.lovelace', 'prof.turing']
```

一个密码，四个教师账号，不到 1 秒。注意每个账号只被错了一次——**没有任何账号看起来“异常”**，这正是喷洒难防的原因。

> 密码从哪来？第十二课 `/app/backups/users_backup.sql` 里那行 `prof.turing:teach123:teacher`。所以第十二课的教训在这里直接变成了攻击力。

---

## 三、Part 2：给每个账号一个计数器

### 代码

放在 `/login` 路由**上面**：

```python
MAX_TRIES = 5        # 一个账号最多错 5 次
MAX_TRIES_IP = 20    # 一个地址最多错 20 次（一个班可以共用地址）
WINDOW = 60          # ……在这 60 秒内
_tries = {}          # key -> 最近错误尝试的时间点列表


def recent_tries(key):
    """这个 key 在最近 WINDOW 秒内的错误尝试。"""
    now = time.time()
    _tries[key] = [t for t in _tries.get(key, []) if now - t < WINDOW]
    return _tries[key]
```

`_tries` 是一个**内存里的小本子**：`{"user:admin": [时间戳, 时间戳, ...]}`。`recent_tries()` 每次调用都顺手把超过 60 秒的时间点删掉——这叫**滑动窗口（sliding window）**，不需要定时清理线程。

检查放在**读密码之前**：

```python
        user_key = "user:" + username
        ip_key = "ip:" + (request.remote_addr or "")
        if (len(recent_tries(user_key)) >= MAX_TRIES
                or len(recent_tries(ip_key)) >= MAX_TRIES_IP):
            log(f"login blocked username={username!r}")
            error = "Too many attempts. Wait one minute."
            return render_template("login.html", error=error), 429
```

顺序很重要：先数、先拒绝，**再**查数据库、**再**算 Argon2。否则攻击者仍然能让服务器每次花 40 毫秒算哈希——那本身就是一种资源耗尽攻击。

失败时计数（就在原来写日志的那行上面）：

```python
        recent_tries(user_key).append(time.time())
        recent_tries(ip_key).append(time.time())
        log(f"login failure username={username!r}")
```

### 检查点

```text
200 tries in 1.3 seconds. Answers: {200: 5, 429: 195}
Not found.
```

第 147 位就是正确密码，但服务器**根本没看**。而且注意：200 次尝试只花 1.3 秒，因为后 195 次在进入查库/哈希之前就被拒了。

---

## 四、Part 3：再加一个“按地址”的计数器

每账号计数对喷洒无效：每个账号只错一次，永远到不了 5。所以加第二个计数器，按**来源地址**（IP）计数，阈值更高：

```python
MAX_TRIES_IP = 20
```

### 为什么是 20 而不是 5

一所学校可能整个出口**只有一个公网地址**。三十个学生在同一间教室，其中两个人打错密码——这很正常。所以“按地址”的上限必须比“按账号”的上限宽松得多。

### 检查点

```text
try  20  olivia          -> 200
try  21  peggy           -> 429
try  22  prof.hopper     -> 429
...
35 accounts, one try each, in 0.6 seconds. Answers: {200: 20, 429: 15}
FOUND: 0 accounts open with 'teach123': []
```

四个教师账号排在第 22–25 位，在第 20 扇门之后就被拦下了。

---

## 五、Part 4：证明它能用，也看见它的代价

### 计数器在内存里，重启就清空

```text
$ docker compose restart web
$ curl -d "username=alice&password=alicepw" .../login   -> 302
```

真实用户照常登录。**一个会挡住正常用户的“修复”不算修复。**

### 代价：Eve 可以把 alice 锁在门外

```text
$ python guess.py alice passwords.txt
200 tries in 1.2 seconds. Answers: {200: 5, 429: 195}; Not found.

$ curl -d "username=alice&password=alicepw" .../login   -> 429   ← 正确密码也被拒
$ curl -d "username=bob&password=bobpw"     .../login   -> 302   ← 别的账号不受影响
```

计数器**不知道现在是谁在打字**。Eve 用 5 次错误就能让 alice 一分钟进不来。这正是为什么等待时间是**一分钟**而不是永久——一分钟后：

```text
$ curl -d "username=alice&password=alicepw" .../login   -> 302
```

锁自己开了。

### 日志变成证据

```text
2026-12-03 08:45:22 login blocked username='alice'
```

这一课之后，被攻击这件事在日志里**看得出来**了。之前的日志只有“失败”，没有“有人正在连续失败”。

---

## 六、和前面几课的关系

| 课 | 手段 | 挡住了什么 | 挡不住什么 |
| --- | --- | --- | --- |
| 第 5 课 | Argon2id | 让**一次**验证变贵（约 40 ms） | 147 次照样算得完（11 秒） |
| 第 6 课 | 强 JWT 密钥、算法固定 | 伪造令牌 | 猜密码 |
| 第 13 课 | 双计数器 + 429 | 让**大量**猜测变慢、变显眼 | 弱密码本身；也带来锁号（DoS）的副作用 |

**慢不是挡住**：Argon2 让单次验证慢，计数器让整体变慢。两者性质不同，要一起用。

---

## 七、英文术语表

| 英文 | 中文 | 一句话 |
| --- | --- | --- |
| brute force | 暴力破解 | 多个密码试同一个账号 |
| password spraying | 密码喷洒 | 一个密码试很多账号 |
| rate limiting | 速率限制 | 单位时间内限制尝试次数 |
| throttle | 限流/节流 | 超过阈值就拒绝或延迟 |
| 429 Too Many Requests | 请求过多 | 本课要建的那个状态码 |
| sliding window | 滑动窗口 | 只看最近 N 秒内的记录 |
| lockout | 锁定 | 错误太多导致账号暂时不能用 |
| exponential backoff | 指数退避 | 每次再犯，等待时间翻倍 |
| in-memory | 内存中 | 进程重启就丢；多进程各存一份 |
| `remote_addr` | 远端地址 | 服务器看到的请求来源 IP |
| DoS (denial of service) | 拒绝服务 | 让正常用户用不了服务 |
| Argon2 | 一种密码哈希 | 故意慢，抵抗离线暴力破解 |

---

## 八、代码入口

| 位置 | 看什么 |
| --- | --- |
| [`web/app.py`](../../web/app.py) 约第 223 行上方 | `MAX_TRIES`、`MAX_TRIES_IP`、`WINDOW`、`_tries`、`recent_tries()` |
| `login()` 内，`request.form.get` 之后 | 两个 key 与 429 判断 |
| `login()` 内，`log("login failure …")` 之前 | 两行 `append` |
| [`tests/test_rate_limit.py`](../../tests/test_rate_limit.py) | 7 项回归测试 |
| [`tests/conftest.py`](../../tests/conftest.py) | 每个测试前清空 `_tries` |
| [`fix.patch`](fix.patch) | 本次全部代码改动 |

---

## 九、怎么在本机复现

```powershell
cd D:\AAAdile\Work\Cybersecurity\NoteApp
docker compose -f docker-compose.yml -f compose.windows.yml up -d --build
$env:NOTESAPP_HOST = '127.0.0.1'      # 见下方说明
cd ..\Assignments\Session13\Lab

python guess.py admin passwords.txt   # 修复前：第 147 次命中 admin123
python spray.py teach123 users.txt    # 修复前：4 个教师账号
docker compose -f ... restart web     # 修复后：清空计数器（在 NoteApp 目录执行）
python guess.py alice passwords.txt   # 修复后：200×5，429×195
```

**关于 `NOTESAPP_HOST`：** Docker 只发布在 `127.0.0.1`，而本机 `localhost` 优先解析到 `::1`，每个 Python 连接要等约 2 秒。第一次用 `localhost` 跑 147 次用了 313.6 秒；改成 `127.0.0.1` 后是 11.4 秒。给 `guess.py` 加了一行读取环境变量，除此之外脚本保持原样。

账号：`alice/alicepw`、`bob/bobpw`、`admin/admin123`、`prof.turing/teach123`。

---

## 十、自测问题

1. 暴力破解和密码喷洒的区别是什么？为什么一个“每账号计数”挡不住第二种？
2. `302`、`200`、`429` 分别代表什么？为什么 `429` 比 `200` 更安全？
3. 为什么计数检查必须放在**查数据库和算 Argon2 之前**？
4. `recent_tries()` 里的列表推导式在做什么？为什么不需要单独的清理任务？
5. 为什么“按地址”的上限（20）要比“按账号”的上限（5）高？
6. 计数器为什么在 `restart web` 之后就没了？这在真实部署里会有什么问题？
7. Part 4 里 alice 用**正确密码**却被回答 `429`，这说明计数器有什么缺陷？为什么等待时间要设成一分钟？
8. 如果应用跑在 nginx 后面，`request.remote_addr` 会变成什么？会发生什么后果？
9. Argon2 让每次验证慢 40 毫秒，为什么仍然挡不住第 147 次猜测？
10. 这一课的修复让攻击“变慢”，还需要什么才能让它“停下”？

<details>
<summary>参考要点</summary>

1. 暴力破解是多个密码试一个账号（每账号错很多次）；喷洒是一个密码试很多账号（每账号只错一次）。按账号计数只看单个账号的失败次数，喷洒永远到不了阈值。
2. 302 登录成功；200 密码错；429 直接拒绝、**没有检查密码**。429 让每次尝试不产生验证成本，攻击者拿不到“这个密码对不对”的信息。
3. 否则被拦住的请求仍然会触发一次数据库查询和一次 Argon2 验证，攻击者可以用大量请求消耗服务器资源。
4. 每次访问时过滤掉超过 `WINDOW` 秒的时间戳——滑动窗口；过期记录自然被丢弃，不需要后台清理。
5. 一个出口地址后面可能有几十个正常用户，误伤成本高；单个账号的正常失败次数则很少。
6. 计数器存在进程内存里。真实部署里多进程/多实例会各存一份（限制被放大 N 倍），重启即失效，也无法跨实例同步——生产环境要用 Redis 之类的共享存储。
7. 计数器不知道“现在是谁在打字”，只按账号和地址计数，所以正确密码也被拒——攻击者可以故意锁住别人（锁定型 DoS）。等待时间短，就限制了这种伤害。
8. 会变成 nginx 容器的地址，所有用户共用一个“地址桶”，一个人乱试会把所有人锁住。要从可信代理头里取真实地址（并且不能无条件相信 `X-Forwarded-For`）。
9. Argon2 只让**一次**验证贵（约 40 ms）。147 × 77 ms ≈ 11 秒，对攻击者完全可接受；它抵抗的是离线拿哈希后的暴力破解，不是在线猜密码。
10. 还需要：更强的密码策略/多因素（第 6 课）、异常告警、必要时封号与人工介入；限流只是争取时间。
</details>

---

## 十一、这一课最该记住的一句

> 一个错误的密码必须**花掉时间**。所以服务器要数，然后说“等一下”。但慢不等于挡住——强密码和第二因素，才是最后那道门。

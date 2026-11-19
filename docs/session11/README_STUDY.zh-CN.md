# 第十一课学习说明 — CSRF（你从未打算发出的请求）

> 这份是给子明看的学习版。英文正式报告见 [README.md](README.md)，交给老师的四行结论见 [audit.txt](audit.txt)，机器可读记录见 [verification.json](verification.json)。
> 本次一个人做，实验日期 2026-11-19。

## 一句话抓住本质

**Cookie 证明“你是谁”，不证明“这条请求是你想发的”。**

登录之后，浏览器会把 cookie **自动**附到发往这个站点的每个请求上——包括由**另一个网站**触发的请求。服务器只检查“cookie 有效”，于是攻击者不需要偷 cookie、也不需要写代码，只要让**受害者的浏览器**替她发一条请求。

> 课件比喻：cookie 是音乐节手环，吧台看到手环就上酒。Eve 拿不到你的手环，但她可以把一张填好的点单塞给你，你走到吧台，吧台看到的是**你的手环**。修复是：真正的点单必须盖一个只有吧台自己会印的**暗章**——这就是 CSRF token。

## 这一课在整门课的位置

| 课 | 保护的东西 | 一句话 |
|---|---|---|
| 第五课 | 传输中 | 路上别被看、被改（HTTPS） |
| 第五课 | 静态存储 | 库里别被还原（Argon2） |
| 第六、七课 | 认证（who） | 令牌可伪造、密钥可猜 |
| 第八课 | 授权（which object） | 有权限 ≠ 有这条记录的权限 |
| 第九课 | 数据 → 命令（in） | 拼接让数据变命令 |
| 第十课 | 数据 → 代码（out） | 关掉转义让数据变代码 |
| **第十一课** | **意图（intent）** | **合法身份的请求被伪造** |

一句主线：**数据保持是数据；请求必须证明意图。** 认证解决“你是谁”，CSRF 解决“这真是你要的请求吗”。

## 英文术语

| 术语 | 意思 |
|---|---|
| CSRF（cross-site request forgery） | 跨站请求伪造：借受害者的浏览器与凭证发请求 |
| ambient authority | 环境权限：权限来自自动附带的 cookie，而非请求自身的证明 |
| confused deputy | 混淆代理：服务器被借刀，用受害者权限执行攻击者意图 |
| same-origin policy（SOP） | 同源策略：禁止跨源**读响应**，不禁止跨源**发请求** |
| origin / site | 源 = 协议+主机+**端口**；站 = 协议+可注册域（**不含端口**） |
| SameSite=Lax | 浏览器默认的 cookie 策略；挡跨**站** POST，不挡同站不同端口 |
| synchronizer token | 同步令牌：会话级秘密，页面打印、服务端比对 |
| fail closed | 默认拒绝：缺少 token 就拒绝，而不是放行 |
| `hmac.compare_digest` | 常数时间比较，避免逐字节泄露 |

## Part 1：服务端只认 cookie

note 10 是 **eve** 的 Mathematics 成绩（种子 9.1）。老师登录后，用**只有 cookie** 的请求改分，还故意声称来自别的站点：

```bash
curl -s -b teacher.jar -H "Origin: http://evil.example" \
     --data-urlencode "note_id=10" --data-urlencode "grade=20" \
     --data-urlencode "comment=Perfect work." http://127.0.0.1:8080/grades
```

实测 **302**（= 已保存），eve 的成绩变成 **20.0 / Perfect work.**

这一步证明的是“服务端只信 cookie”，但**还不是完整 CSRF**：cookie 是我自己递给 curl 的。真实攻击者没有 cookie。

## Part 2：受害者只打开一个页面

```html
<form id="f" action="http://localhost:8080/grades" method="POST">
  <input type="hidden" name="note_id" value="10">
  <input type="hidden" name="grade"   value="19.5">
  <input type="hidden" name="comment" value="Changed by Eve's page.">
</form>
<script>document.getElementById("f").submit();</script>
```

没有按钮，打开就提交。用 `localhost:9000` 作为**第二个网站**提供这个页面，老师在同一个浏览器里已经登录 NotesApp——他只需要打开这个链接。

实测（真实 Chrome）：老师身份 `prof.turing TEACHER`，浏览器发出的 `POST /grades` 得到 **302**，note 10 变成 **19.5 / Changed by Eve's page.**，页面跳回 `/teacher`。Eve 全程没有碰 NotesApp。

### 为什么 SameSite=Lax 没挡住

| | origin（源） | site（站） |
|---|---|---|
| 组成 | 协议 + 主机 + **端口** | 协议 + 可注册域（**不含端口**） |
| `localhost:9000` vs `localhost:8080` | 不同源 | **同一个站** |

`SameSite=Lax` 只拦“真正跨站”的 POST；同站不同端口的请求照样带 cookie。所以本课的攻击在 Lax 下依然成立。**修复里的 `SameSite=Lax` 只是纵深防御，不是答案。**

## Part 3：修复（三件套）

1. **每会话一个秘密**：`session["csrf"] = secrets.token_urlsafe(32)`，通过 `app.jinja_env.globals["csrf_token"]` 暴露给模板。
2. **每个真实表单打印它**：`<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">`。
3. **每个非登录 POST 校验它**：`@app.before_request` 里比对，不通过就 `abort(400)`。

两个最容易被忽略的点：

- **必须写 `not expected or`**。少了它，一个“还没有 token”的会话会拿 `""` 和 `""` 比较，**相等** → 伪造请求通过。要 fail closed（默认拒绝）。
- 用 `hmac.compare_digest` 做常数时间比较，避免时间侧信道泄露 token 前缀。

### 为什么攻击者不能先把 token 读出来

token 在 NotesApp 的 HTML 里。Eve 的页面可以让浏览器**发送**请求到 `localhost:8080`，但**不能读取**它的响应——这是同源策略（SOP）。她能“盲发”，不能“先看再发”，所以永远拿不到暗章。

### 但是：XSS 会击穿 CSRF 防护

如果第十课的存储型 XSS 还开着，Eve 的脚本就运行在 `localhost:8080` **同源**里，可以直接 `fetch('/teacher')` 读出 token，再带着 token 发请求。**这就是第十课与第十一课连着上的原因**：转义和令牌保护的是不同的东西，缺一个另一个就白做。

## Part 4：真实功能仍然可用

- 老师先在浏览器/curl 里**加载**页面（页面打印 token），再提交：**302**，eve 成绩回到 **9.1 / Very strong final exam.**
- 管理员：`/admin` 渲染 **37** 个 token 字段（35 个用户的删除表单 + 新建 + ping）；不带 token 的 ping **400**，带 token **200**；临时用户 `csrf_demo` 创建（302，id 36）后立刻删除（302），用户数回到 **35**。
- 修复后浏览器再打开 Eve 的页面：**400 Bad Request — "CSRF token missing or wrong"**，成绩不动。

## 与课件的差异（要在报告里讲清楚）

1. **`/verify-export` 没有被全局检查覆盖**。它在第四课的 HMAC 上传功能里就自带**每会话 token**（`export_verify_csrf`），再套一层是重复；它仍然拒绝无 token 的上传（400）。这是“已经防住”，不是“放过”。
2. **匿名 POST 跳过检查**。课件的写法会让未登录的 POST 也返回 400；本版让路由照旧跳转登录页（302），因为未登录请求没有可被伪造的权限。已登录的 POST 一律检查。
3. **“四个表单”是静态说法**。`admin.html` 对**每个用户**渲染一个删除表单（种子数据 35 个），所以实际是 37 个 token 字段。新测试不写死数字，而是断言“每个 POST 表单都带 token”。

## 代码入口

| 文件 | 位置 | 作用 |
|---|---|---|
| `web/app.py` | `app.config["MAX_CONTENT_LENGTH"]` 之后 | `csrf_token()`、Jinja 全局、`check_csrf()` |
| `web/app.py` | `verify_export()` | 第四课自带的独立 token（本课保持不动） |
| `web/templates/teacher.html` | 成绩表单 | 新增 hidden token |
| `web/templates/admin.html` | 删除 / 新建 / ping 三个表单 | 新增 hidden token |
| `tests/test_csrf.py` | 全文件（9 项） | 拒绝伪造、真实提交、匿名跳转、表单守卫 |

## 运行方法

```bash
docker compose -f docker-compose.yml -f compose.windows.yml up -d --build
node verify_csrf.js attack  ./evidence/before   # 修复前：302，成绩变 19.5
node verify_csrf.js blocked ./evidence/after    # 修复后：400，成绩不变
node verify_csrf.js realform ./evidence/after   # 真实表单：302，保存成功
python -m pytest -q
```

`verify_csrf.js` 自己起一个 9000 端口的“攻击网站”，并用系统 Chrome/Edge 驱动，不需要下载 Playwright 浏览器。

## 证据清单

```
evidence/before/  part1_curl_transcript.txt    只用 cookie 的伪造请求（302）
                  prize.html                   攻击页面源码（隐藏表单自动提交）
                  csrf-attack.json             真实浏览器：302，成绩 19.5
                  csrf-attack-grades.png       攻击后教师在表格里看到 19.5
evidence/after/   part3_forged_refused_transcript.txt   同一请求现在 400
                  part4_real_form_transcript.txt        真实表单 302、管理员表单
                  csrf-blocked.json            浏览器：400，成绩不变
                  csrf-blocked-landing.png     落在 400 错误页
                  csrf-realform.json           真实表单：302，保存成功
                  pytest.txt                   115 项通过
```

## 常见坑

1. **只给 teacher 表单加 token，忘了 admin 三个表单**：管理员入口仍可被伪造。
2. **校验写成 `if sent != expected` 却没处理 `expected is None`**：`"" == ""` 放行。
3. **忘记登录豁免**：登录表单在拿到 token 之前提交，会造成永远登不进去。
4. **以为 `SameSite` 就够了**：同站不同端口（本课的攻击）照样成立。
5. **把 token 放到 URL 或 JS 可读的 cookie 里**：可能被日志或 XSS 拿走；放在表单隐藏字段（或同源可读的 meta）里更稳。
6. **改了 `app.py`/模板却没重建镜像**。

## 自测题

1. `curl -H "Origin: http://evil.example"` 返回 302，能证明服务器不校验 Origin 吗？为什么？
2. `localhost:9000` 与 `localhost:8080` 同源吗？同站吗？这对 `SameSite=Lax` 意味着什么？
3. 少了 `not expected or` 会发生什么？请构造一个能通过的例子。
4. 攻击页面为什么不先 `fetch` 出 token 再提交？
5. 如果 NotesApp 还有存储型 XSS，CSRF token 还挡得住吗？
6. 登录接口为什么要豁免？登录本身有没有 CSRF 风险（login CSRF）？

> 提示：第 5 题答案是“挡不住”——XSS 运行在同源里，可以直接读 token；这也说明两类漏洞的防护不能互相替代。

## 一句话带走

**认证回答“你是谁”，CSRF 防御回答“这真是你要发的吗”。** 对任何改数据的请求，服务端都要额外要一份“只有自己页面才知道”的证明。

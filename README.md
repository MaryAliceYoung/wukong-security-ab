# 悟空众筹 · A/B 双模块安全加固实验（可运行）

本工程以教师提供的原始 Spring Boot + Thymeleaf + MyBatis 众筹管理源码为基础，**保留原有用户管理、登录、订单管理等全部业务功能**，在其上完成：

- **A 组（身份鉴别）**：用户身份唯一性、口令复杂度与 PBKDF2 散列存储、90 天强制修改口令、连续登录失败锁定、会话超时与旧凭证重放（401）。
- **B 组（入侵防范）**：全局 SQL 注入 / XSS 拦截、攻击行为审计留痕（文件 + 数据库）、HTML 输出转义、纵深防御（HttpOnly / CSP / 数据库最小权限）。

另新增一个独立的**安全实验留言板**（提交、列表、搜索、删除、身份关联、安全输出），用于存储型 XSS 的输出阶段验证。
仅在本地授权实验环境使用；攻击测试只针对本机自建实验系统。

**代码仓库**：https://github.com/MaryAliceYoung/wukong-security-ab （分支 `main`）

> **凭据与敏感信息说明**：本仓库**不包含**任何真实 Token、个人数据库口令、会话 ID 或 `.env` 文件。
> 自动化测试所需的 MySQL DBA 口令通过环境变量 `DB_ADMIN_PASSWORD` 传入（源码中不写死、也不设默认值）；
> 测试输出中的会话 ID 一律脱敏为 `***REDACTED***`。
> 仓库中出现的 `LabDb@2026!` / `Lab@Pass2026` 是**本地实验库专用演示账号**的固定口令（仅存在于本机自建
> 实验库，无任何真实数据），用于让评审者一条命令即可复现；任何非实验环境部署前必须修改。

---

## 一、环境要求

| 组件 | 版本 | 说明 |
|---|---|---|
| JDK | 8 / 11 / 17 / 21 | 本工程已验证 **JDK 21** 可编译可运行 |
| Maven | 3.8+ | 或直接使用工程自带的 `mvnw` |
| MySQL | 5.7 / 8.0 | 本工程已验证 MySQL 8.0 |
| Python | 3.10+ | 仅运行自动化测试时需要（requests / pymysql / playwright） |

> **版本说明**：原工程为 Spring Boot 2.5.3。因本机仅有 JDK 21（Spring Boot 2.5.3 对 JDK 17+ 存在已知兼容问题），
> 已升级到 **Spring Boot 2.7.18**（仍为 Spring Boot 2.x，仍在 `javax.*` 命名空间体系内，官方支持 JDK 8~21）。
> MyBatis 启动器 2.1.4→2.3.2，PageHelper 1.2.5→1.4.7，mysql-connector-java→mysql-connector-j。
> 业务代码与数据库表结构未因此改变。

> **内存受限机器注意**：若构建时报 `There is insufficient memory for the Java Runtime Environment to continue`，
> 请加 `MAVEN_OPTS="-Xms32m -Xmx900m -XX:+UseSerialGC -Xss2m"`，并用 `java -XX:+UseSerialGC -Xmx512m -jar ...` 启动。

---

## 二、数据库初始化（务必先做）

> 只在**独立的实验库**执行。`db/01_init_fresh.sql` 会 `DROP` 同名表，请先备份。

```bash
# 1) 建库建表 + 预置业务数据 + 安全实验表（仅本地实验库）
mysql -u root -p < db/01_init_fresh.sql

# 2) 创建最小权限应用账号并授权（以 DBA 身份执行）
mysql -u root -p < db/02_grants.sql

# 3) 可选：把演示账号口令重置为统一的实验口令，并在 90 天强制改口令场景下使用
mysql -u root -p < db/04_reset_demo_passwords.sql

# 4) 可选：单独构造"口令超过 90 天"的演示账号 wb
mysql -u root -p < db/03_expire_demo.sql
```

`db/02_grants.sql` 创建的最小权限账号：

| 项目 | 值 |
|---|---|
| 账号 | `crowdfunding_app`@`localhost` |
| 密码 | `LabDb@2026!`（本地实验库专用演示口令，非真实凭据；非实验环境部署前必须修改） |
| 权限 | `user`(SELECT/INSERT/UPDATE)、`bill`(SELECT/DELETE)、`goods`(SELECT)、`security_message`(SELECT/INSERT/DELETE)、`security_audit_log`(SELECT/INSERT) |
| 明确不含 | DROP / ALTER / CREATE / GRANT 等 DDL 与授权权限，无任何全局权限 |

---

## 三、编译与启动

```bash
# 编译打包
mvn clean package -DskipTests
# 或 Windows： mvnw.cmd clean package -DskipTests

# 启动（默认 127.0.0.1:8080）
java -jar target/crowdfunding-0.0.1.jar
```

访问：`http://127.0.0.1:8080/user/login.html`

### 可配置参数（环境变量）

| 变量 | 默认值 | 说明 |
|---|---|---|
| `SERVER_PORT` | 8080 | 监听端口 |
| `SERVER_ADDRESS` | 127.0.0.1 | 监听地址（对外演示需显式设为 0.0.0.0，且仅限授权局域网） |
| `DB_URL` / `DB_USER` / `DB_PASSWORD` | 见 `application.properties` | 数据源 |
| `SECURITY_LOCK_SECONDS` | 600 | 登录失败锁定时长（正式模式 10 分钟） |
| `SECURITY_SESSION_SECONDS` | 900 | 会话无操作超时（正式模式 15 分钟） |
| `COOKIE_SECURE` | false | 本地 HTTP 演示用；HTTPS 部署需置为 true |

### 演示账号

| 账号 | 口令 | 角色 | 说明 |
|---|---|---|---|
| `Tom` | `Lab@Pass2026` | 管理员 | 需先执行 `db/04_reset_demo_passwords.sql` |
| `wb` | `Lab@Pass2026` | 普通用户 | 同上；执行 `db/03_expire_demo.sql` 后用于演示 90 天强制改密 |
| 自注册 | 自定 | 普通用户 | 走注册接口自动分配 |

> 原始 SQL 中的历史口令已被替换为随机 PBKDF2 散列，原文不可复原，故统一用上述实验口令。

### 便捷启停脚本

```bash
bash tests/run-app.sh start 8080 600 900   # 正式模式
bash tests/run-app.sh start 8081 10 15     # 测试模式（锁定10秒 / 会话15秒，便于录屏验收）
bash tests/run-app.sh stop 8080
```

---

## 四、自动化测试

> **必须先设置 MySQL DBA 口令环境变量**（脚本源码中不保存任何口令，也不会跳过数据库断言）：
> ```bash
> # Windows CMD
> set DB_ADMIN_PASSWORD=<你的DBA口令>
> # PowerShell
> $env:DB_ADMIN_PASSWORD='<你的DBA口令>'
> # Linux / macOS
> export DB_ADMIN_PASSWORD='<你的DBA口令>'
> ```
> 未设置时脚本会打印提示并跳过**数据库断言类**用例，HTTP 用例照常执行。

```bash
# 1) 核心单元测试（无外部依赖）
bash tests/run-core.sh                      # 期望：TOTAL 39 PASS
# 结果：tests/core-results.txt

# 2) HTTP 层验收（需应用已启动）
python tests/acceptance.py                                   # 针对 8080 正式模式实例
BASE=http://127.0.0.1:8081 SECURITY_LOCK_SECONDS=10 \
SECURITY_SESSION_SECONDS=15 SECURITY_TEST_MODE=1 python tests/acceptance.py   # 测试模式实例
# 结果：tests/http-results.txt

# 3) 浏览器层验证与截图（需 playwright + chromium）
python tests/browser_check.py
# 结果：tests/browser-results.txt、tests/screenshots/*.png
```

测试脚本只会对本机实验服务执行攻击载荷，并使用随机命名的临时账号；数据库断言使用 DBA 连接，
其中的"解除锁定 / 回拨口令时间"仅用于**推进测试状态**，不改变被测代码逻辑。
脚本输出中的会话 Cookie 一律脱敏为 `JSESSIONID=***REDACTED***`，不会把真实会话标识写进结果文件。

---

## 五、安全实现要点

### A 组（身份鉴别）

| 要求 | 实现 | 代码位置 |
|---|---|---|
| 用户名唯一性 | 注册前服务端校验 + 数据库唯一索引 `uk_user_login`，捕获 `DuplicateKeyException`；登录使用 `SELECT ... FOR UPDATE` 串行化同账号并发 | `security/AuthService.java`、`db/01_init_fresh.sql` |
| 口令复杂度 | 长度≥8 且含大写、小写、数字、特殊字符；注册与修改口令均校验 | `security/PasswordPolicy.java` |
| 口令散列存储 | PBKDF2-HMAC-SHA256，600000 次迭代，16 字节随机盐，格式 `pbkdf2$600000$salt$hash` | `security/PasswordPolicy.java` |
| 90 天强制改口令 | `user.password_changed_at` 记录最后修改时间（毫秒）；登录时判定，过期会话仅允许改密/退出 | `security/AuthService.java`、`security/WebMvcConfig.java` |
| 登录失败锁定 | 连续 5 次失败锁定，锁定截止时间与失败次数持久化在 `user` 表，成功登录后清零 | `security/AuthService.java` |
| 会话超时与旧凭证 | Tomcat 会话 `maxInactiveInterval=900`；退出即销毁会话；`user.auth_version` 变更后旧会话一律返回 **401** | `config/WebMvcConfig.java`、`security/AuthService.java` |

### B 组（入侵防范）

| 要求 | 实现 | 代码位置 |
|---|---|---|
| SQL 注入防护 | 全局 `SecurityFilter`（最高优先级）覆盖 Query / 表单参数 / JSON 请求体 / 文本请求体 / Cookie / Multipart 文本字段 / URI；统一返回 400 | `security/SecurityFilter.java`、`security/AttackDetector.java` |
| 参数化查询 | MyBatis `#{}` 与 `JdbcTemplate` 预编译占位符，全工程无字符串拼接 SQL | `mapper/*.xml`、`service/`、`controller/LabController.java` |
| XSS 防护 | 同一全局过滤器做输入侧拦截（URL 编码、HTML 实体、大小写、宽字节归一化后匹配） | `security/AttackDetector.java` |
| 输出转义 | Thymeleaf 全站使用 `th:text`（自动 HTML 转义），**无任何 `th:utext`**；数据库按原文保存 | `templates/*.html` |
| 攻击留痕 | 双写 `logs/security-audit.log` 与 `security_audit_log` 表；记录时间、IP、地址、方法、攻击类型、**攻击特征规则名**、处置结果；**不记录明文口令、完整 Cookie、SessionId 与攻击载荷原文** | `security/AuditService.java` |
| 纵深防御 | `JSESSIONID` 带 `HttpOnly`；每个响应下发带 nonce 的 CSP；应用使用最小权限数据库账号 | `application.properties`、`security/SecurityFilter.java`、`db/02_grants.sql` |

---

## 六、已知限制（如实说明）

- 输入过滤基于特征匹配，**不可能覆盖全部变形**，仍存在漏报与误报风险；参数化查询与输出编码才是主要防线。
- 未实现 CSRF 令牌、TLS、依赖组件全面升级、WAF 等生产级措施；`COOKIE_SECURE=false` 仅适用于本地 HTTP 演示。
- 头像等二进制文件内容不按文本规则过滤，仅按图片解码重编码处理。
- 本实验不构成完整等级保护测评结论。
- 真实互评得分、签字、线上仓库地址与录屏 MP4 需本人补充，**不得伪造**。

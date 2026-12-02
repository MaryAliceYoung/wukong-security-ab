# 悟空众筹 · A/B 双模块安全加固实验

本工程以教师提供的原始 Spring Boot + Thymeleaf + MyBatis 众筹管理源码为基础，保留原用户与订单管理，新增普通用户注册、强制改密和安全实验留言板。A/B 在同一工程，按功能分别验收；并非已通过整系统验收的成品。仅在本地授权实验使用。

## 运行（Windows / IDEA）

1. 解压至纯英文路径（如 `D:\crowdfunding`），使用 JDK 8/11/17、Maven 3.8+、MySQL 5.7/8.0；首次构建需联网下载 Maven 依赖。建议 JDK 17。导入 `pom.xml`，IDEA 开启 Lombok 注解处理。
2. **只在独立实验库执行** `db/01_init_fresh.sql`，会删除原 `crowdfunding` 中同名表；请先备份，禁止直接用于生产数据。再以 DBA 执行 `db/02_grants.sql` 创建专用账号。若账号已存在，先核对权限和密码，勿盲目执行；专用账号不得有额外全局权限。Navicat 可执行两个 SQL 文件；或 CMD：`mysql -u root -p < db\01_init_fresh.sql`，然后 `mysql -u root -p < db\02_grants.sql`。终端应使用 UTF-8。
3. 数据源默认 `crowdfunding_app` / `LabDb@2026!`，仅为实验演示密码；可用环境变量 `DB_USER`、`DB_PASSWORD`、`DB_URL` 覆盖。不要给应用 root 权限。默认绑定 127.0.0.1:8080；端口冲突可改 SERVER_PORT。教师互评可在隔离局域网设 SERVER_ADDRESS=0.0.0.0，明确授权后访问，测试结束关闭。HTTP 演示为明文网络，不能用于生产。
4. IDEA 运行 `com.qst.CrowdfundingApplication`；或 `mvnw.cmd clean package`（Linux `./mvnw clean package`），`java -jar target/crowdfunding-0.0.1.jar`。访问 `http://127.0.0.1:8080/user/login.html`。
5. 管理员演示账号 `Tom` / `Wukong@2026`；普通用户 `wb` / `LabUser@2026`。原始明文123已替换为带盐 PBKDF2 哈希；其他原始示例账号密码随机重置，不能用原密码登录。可另行注册实验普通用户。管理员首页可进入安全实验留言板；普通用户登录直接进入留言板。修改密码成功后须重新登录。

## A/B 验收

- A：用户名唯一约束 + 服务端校验；密码复杂度、PBKDF2-SHA256；数据库事务加行锁维护失败次数，5次失败锁600秒；密码90天强制修改；900秒无操作过期；退出后旧会话请求401；修改密码令原会话版本失效。
- B：全局 Servlet Filter 检测查询、表单、Cookie、JSON、multipart 文本/文件名、文本请求体；拒绝400并在 `logs/security-audit.log` 留痕（不记录口令或原始 Cookie）；SQL参数化；留言板原文存储及 Thymeleaf `th:text` 转义；CSP nonce、HttpOnly、专用数据库权限。任意文件二进制内容不按文本过滤，头像仅按图片解码重编码。过滤规则不能覆盖所有可能输入，误报和绕过风险仍存在；参数化与上下文编码是主要防线。
- 指导书要求输入拦截与输出兜底分别验收。所有已知恶意输入均拦截，不为了加分削弱过滤；初始化 SQL 仅在授权实验数据库预置两个历史恶意文本，用来独立验证输出转义。该替代路径需教师认可。浏览器测试须刷新并换账号观察，不能仅以 CSP 阻止弹窗替代 HTML 编码。
- 本地自动验收：先执行 `db/03_expire_demo.sql`，它只将 wb 密码时间设为91天前。为了录屏，使用 `java -jar target/crowdfunding-0.0.1.jar --security.lock-seconds=10 --security.session-seconds=30`（临时演示配置），确认端口8080和应用标识，再在项目根目录运行 `python tests/acceptance.py`。脚本会注册临时用户、写入正常留言并修改临时用户密码，只能对本机实验服务执行。测试完恢复默认600/900秒；90天无需真实等待。若已有业务数据，请改用全新实验库。测试结果 `tests/http-results.txt`；审计日志、数据库权限和浏览器换账号需人工补证。脚本默认端口固定8080，若改端口请同步调整 BASE。
- 核心单元测试无需依赖：Linux `sh tests/run-core.sh`；Windows CMD：`mkdir core-out`，`javac -encoding UTF-8 -d core-out src/main/java/com/qst/security/PasswordPolicy.java src/main/java/com/qst/security/AttackDetector.java tests/CoreTest.java`，`java -cp core-out CoreTest`。当前实际运行证据在 `tests/core-results.txt`。不是 HTTP、MySQL 或浏览器联调证据。

## 未完成/限制

当前构建环境无法访问 Maven 仓库，无 Maven/MySQL，不能完成 Spring Boot 依赖构建和实际联调，未生成可执行 JAR 或真实录屏。原 Spring Boot 2.5.3/旧前端依赖保留以控制改造范围，不代表适合生产；本实验不覆盖完整等保或生产级安全（包括 CSRF、TLS、第三方依赖全面升级、WAF、文件安全全面检测等）。默认 Cookie Secure=false 仅适用于本地 HTTP，HTTPS 需要启用。真实互评得分、签字和线上仓库地址需本人补充，不得伪造。

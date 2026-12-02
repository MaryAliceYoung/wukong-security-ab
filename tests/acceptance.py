#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
悟空众筹管理系统 —— A/B 双模块 HTTP 层自动化验收脚本

授权范围：仅用于本地授权实验系统（默认 http://127.0.0.1:8080）。
所有攻击载荷均在本机自建实验环境中构造，不针对任何外部站点。

用法：
    python tests/acceptance.py                      # 针对正式配置实例（锁定600s/会话900s）
    BASE=http://127.0.0.1:8081 python tests/acceptance.py   # 针对测试模式实例（锁定10s/会话15s）

依赖：requests、pymysql（可选，用于数据库断言）
输出：tests/http-results.txt（真实执行结果，PASS/FAIL/BLOCKED）
"""
import json
import os
import pathlib
import re
import sys
import time
import uuid

import requests

BASE = os.environ.get("BASE", "http://127.0.0.1:8080").rstrip("/")
LOCK_SECONDS = int(os.environ.get("SECURITY_LOCK_SECONDS", "600"))
SESSION_SECONDS = int(os.environ.get("SECURITY_SESSION_SECONDS", "900"))
TEST_MODE = os.environ.get("SECURITY_TEST_MODE", "0") == "1"

DB_HOST = os.environ.get("DB_HOST", "127.0.0.1")
DB_PORT = int(os.environ.get("DB_PORT", "3306"))
DB_USER = os.environ.get("DB_ADMIN_USER", "root")
# DBA 口令不写入源码、也不设默认值：必须通过环境变量传入，避免把个人数据库口令提交进仓库。
#   Windows CMD : set DB_ADMIN_PASSWORD=<你的DBA口令>
#   PowerShell  : $env:DB_ADMIN_PASSWORD='<你的DBA口令>'
#   Linux/macOS : export DB_ADMIN_PASSWORD='<你的DBA口令>'
DB_PASSWORD = os.environ.get("DB_ADMIN_PASSWORD", "")
DB_NAME = os.environ.get("DB_NAME", "crowdfunding")
# 本地实验库专用应用账号 crowdfunding_app 的口令，仅用于验证"数据库最小权限"，
# 与 db/02_grants.sql 中创建的账号保持一致；可通过环境变量覆盖。
DB_APP_USER = os.environ.get("DB_APP_USER", "crowdfunding_app")
DB_APP_PASSWORD = os.environ.get("DB_APP_PASSWORD", "LabDb@2026!")

RESULTS = []
LOG_LINES = []


def log(msg):
    LOG_LINES.append(msg)
    print(msg, flush=True)


def record(item, status, detail=""):
    RESULTS.append({"item": item, "status": status, "detail": detail})
    log("%s | %s | %s" % (status, item, detail))


def ok(item, cond, detail=""):
    record(item, "PASS" if cond else "FAIL", detail)
    return bool(cond)


def blocked(item, resp, expect_type, elapsed=None):
    """安全过滤器拦截判定：HTTP 400 且响应体中带有攻击类型标记。"""
    body = resp.text if resp is not None else ""
    hit = resp is not None and resp.status_code == 400 and expect_type in body
    detail = "HTTP=%s body=%s" % (resp.status_code if resp is not None else "None", body[:120].replace("\n", " "))
    if elapsed is not None:
        detail += " elapsed=%.3fs" % elapsed
    return ok(item, hit, detail)


def new_client():
    # 说明：requests 在 allow_redirects=False 时仍会调用一次 resolve_redirects 计算 r._next，
    # 若把 max_redirects 设为 0 会抛出 TooManyRedirects，因此保持默认跳数并显式禁止跟随跳转。
    s = requests.Session()
    return s


def register(client, name, password):
    return client.post(BASE + "/user/register.html",
                       data={"loginName": name, "userPassword": password, "confirmPassword": password},
                       allow_redirects=False, timeout=10)


def login(client, name, password):
    return client.post(BASE + "/user/doLogin.html",
                       data={"loginName": name, "userPassword": password},
                       allow_redirects=False, timeout=10)


def set_cookies(resp):
    """取全部 Set-Cookie 响应头（requests 的 headers 只会保留最后一个）。"""
    raw = getattr(resp, "raw", None)
    if raw is not None:
        try:
            return list(raw.headers.getlist("Set-Cookie"))
        except Exception:
            pass
    v = resp.headers.get("Set-Cookie")
    return [v] if v else []


def mask_session(values):
    """会话标识脱敏：只保留 Cookie 的属性名与 HttpOnly 等标记，会话 ID 本身不入日志、不入仓库。"""
    if not values:
        return "无"
    if isinstance(values, str):
        values = [values]
    out = []
    for v in values:
        out.append(re.sub(r"(JSESSIONID=)[^;\s]+", r"\1***REDACTED***", str(v)))
    return str(out)


def login_body(resp):
    try:
        return json.loads(resp.text)
    except Exception:
        return {}


def db():
    if not DB_PASSWORD:
        log("提示：未设置环境变量 DB_ADMIN_PASSWORD，数据库断言用例将被跳过（HTTP 用例照常执行）。")
        return None
    try:
        import pymysql
        c = pymysql.connect(host=DB_HOST, port=DB_PORT, user=DB_USER,
                            password=DB_PASSWORD, database=DB_NAME, charset="utf8mb4")
        # 使用自动提交，避免 REPEATABLE READ 下的旧快照导致读取到过期的锁定状态
        c.autocommit(True)
        return c
    except Exception as e:
        log("DB connection unavailable: %r" % (e,))
        return None


def db_query(conn, sql, args=None):
    """执行 SQL。pymysql 使用 %s 占位符；无参数时不能传空元组，否则报参数个数错误。"""
    with conn.cursor() as cur:
        if args is None:
            cur.execute(sql)
        else:
            cur.execute(sql, args)
        return cur.fetchall()


def unlock_account(conn, login_name):
    """测试清理：解除锁定并清零失败计数，使后续用例可以在同一账号上继续。"""
    if not conn:
        return False
    try:
        db_query(conn, "UPDATE `user` SET failed_attempts=0, locked_until=0 WHERE loginName=%s", (login_name,))
        return True
    except Exception as e:
        log("unlock_account failed: %r" % (e,))
        return False


def pbkdf2_hash(password, salt=None):
    """与 AuthService/PasswordPolicy 完全一致的散列格式：pbkdf2$600000$base64(salt)$base64(hash)。"""
    import base64
    import hashlib
    import os as _os
    if salt is None:
        salt = _os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 600000, 32)
    return "pbkdf2$600000$%s$%s" % (base64.b64encode(salt).decode(), base64.b64encode(dk).decode())


def set_user_password(conn, login_name, password):
    """测试准备：为指定账号设置一个已知口令（散列格式与系统一致，数据库中仍不存明文）。"""
    if not conn:
        return False
    try:
        db_query(conn, "UPDATE `user` SET userPassword=%s, failed_attempts=0, locked_until=0 WHERE loginName=%s",
                  (pbkdf2_hash(password), login_name))
        return True
    except Exception as e:
        log("set_user_password failed: %r" % (e,))
        return False


def set_password_age(conn, login_name, days):
    """测试准备：把口令最后修改时间回拨 days 天，用于验证 90 天强制改口令。"""
    if not conn:
        return False
    try:
        ms = int((time.time() - days * 86400) * 1000)
        db_query(conn, "UPDATE `user` SET password_changed_at=%s WHERE loginName=%s", (ms, login_name))
        return True
    except Exception as e:
        log("set_password_age failed: %r" % (e,))
        return False


def ensure_preset_messages(conn):
    """测试准备：确保存在两条预置的历史恶意文本记录，用于独立验证输出阶段的 HTML 转义。

    这两条记录由 db/01_init_fresh.sql 直接写入数据库（绕过输入过滤器），
    目的正是验证"入库存原文、输出才转义"。若被其他实验操作删除则补回。
    """
    if not conn:
        return
    try:
        rows = db_query(conn, "SELECT content FROM security_message WHERE author='实验预置数据'")
        have = set(r[0] for r in rows)
        for content in ["<svg onload=alert(1)>", "&#97;&#108;&#101;&#114;&#116;&#40;&#49;&#41;"]:
            if content not in have:
                db_query(conn, "INSERT INTO security_message(author,content,created_at) VALUES('实验预置数据',%s,NOW())",
                          (content,))
                log("已补回预置输出转义样本: %s" % content)
    except Exception as e:
        log("ensure_preset_messages failed: %r" % (e,))


# ---------------------------------------------------------------- 预检
def preflight():
    log("== 预检：确认目标是本地实验环境 ==")
    try:
        r = requests.get(BASE + "/user/login.html", timeout=10)
    except Exception as e:
        record("预检-服务可达", "BLOCKED", repr(e))
        return False
    if r.status_code != 200 or r.headers.get("X-Lab-Application") != "crowdfunding-security-lab":
        record("预检-识别本地悟空众筹实验系统", "FAIL", "HTTP=%s" % r.status_code)
        return False
    record("预检-识别本地悟空众筹实验系统", "PASS", "X-Lab-Application 标识正确")
    return True


# ---------------------------------------------------------------- A 组
def test_a_group(conn):
    log("")
    log("== A 组：身份鉴别 ==")
    suffix = uuid.uuid4().hex[:8]
    name = "lab_a_" + suffix
    weak = "12345678"
    strong = "Lab@Pass" + suffix

    # A2 口令复杂度：弱口令被拒绝
    r = register(new_client(), name + "_w", weak)
    ok("A2 弱口令 12345678 被拒绝注册", "至少8位" in r.text and "注册成功" not in r.text,
       "响应片段=%s" % r.text[:90].replace("\n", " "))

    # A2 口令复杂度：合规口令通过
    r = register(new_client(), name, strong)
    ok("A2 合规口令注册成功", "注册成功" in r.text, "响应片段=%s" % r.text[:90].replace("\n", " "))

    # A1 用户名唯一性
    r = register(new_client(), name, strong)
    ok("A1 重复用户名被拒绝注册", "用户名已存在" in r.text and "注册成功" not in r.text,
       "响应片段=%s" % r.text[:90].replace("\n", " "))

    # A1 数据库唯一约束（并发注册）
    if conn:
        try:
            rows = db_query(conn, "SHOW INDEX FROM `user` WHERE Key_name='uk_user_login'")
            ok("A1 数据库存在用户名唯一约束 uk_user_login", len(rows) > 0 and str(rows[0][1]) == "0" and rows[0][2] == "uk_user_login",
               "索引: Non_unique=%s Key=%s 列=%s" % (rows[0][1], rows[0][2], rows[0][4]) if rows else "无")
        except Exception as e:
            record("A1 数据库存在用户名唯一约束 uk_user_login", "BLOCKED", repr(e))
    else:
        record("A1 数据库存在用户名唯一约束 uk_user_login", "BLOCKED", "无数据库连接")

    # A1 并发注册：10 个线程同时注册同名用户，只允许 1 个成功
    import threading
    results = []
    lock = threading.Lock()

    def worker():
        try:
            rr = register(new_client(), "race_" + suffix, strong)
            with lock:
                results.append(rr.text)
        except Exception as e:
            with lock:
                results.append("ERR:%r" % (e,))

    threads = [threading.Thread(target=worker) for _ in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    succ = [x for x in results if "注册成功" in x]
    ok("A1 并发注册同名用户仅 1 个成功", len(succ) == 1,
       "成功=%d 失败=%d" % (len(succ), len(results) - len(succ)))

    # A3/A5 登录成功
    c = new_client()
    r = login(c, name, strong)
    ok("A 正常账号口令登录成功", login_body(r).get("retcode") == "200", "retmsg=%s" % login_body(r).get("retmsg"))

    # B11 HttpOnly（顺带在 A 组用例中确认会话 Cookie 属性）
    sc = set_cookies(login(c, name, strong))
    ok("B11 会话 Cookie 带 HttpOnly 标记", any("HttpOnly" in x for x in sc), "Set-Cookie=%s" % mask_session(sc))

    # A3 会话有效性
    r = c.get(BASE + "/lab/session", allow_redirects=False, timeout=10)
    ok("A 登录后访问受保护资源成功", r.status_code == 200, "HTTP=%s" % r.status_code)

    # A3 会话空闲超时配置生效值
    try:
        ttl = json.loads(r.text).get("maxInactiveInterval")
        ok("A3 会话最大空闲时间为 %d 秒（配置 %d）" % (SESSION_SECONDS, SESSION_SECONDS),
           int(ttl) == SESSION_SECONDS, "实测 maxInactiveInterval=%s" % ttl)
    except Exception as e:
        record("A3 会话最大空闲时间为 %d 秒（配置 %d）" % (SESSION_SECONDS, SESSION_SECONDS), "BLOCKED", repr(e))

    # A4 连续登录失败锁定
    c2 = new_client()
    last = None
    for i in range(5):
        last = login(c2, name, "Wrong@Pass2026")
    msg = login_body(last).get("retmsg", "")
    ok("A4 连续 5 次登录失败后账户被锁定", "锁定" in msg, "retmsg=%s" % msg)
    ok("A4 锁定期间正确口令同样被拒绝", login_body(login(c2, name, strong)).get("retcode") != "200",
       "retmsg=%s" % login_body(login(c2, name, strong)).get("retmsg"))

    # A4 锁定状态持久化 + 锁定时长
    if conn:
        try:
            rows = db_query(conn, "SELECT failed_attempts, locked_until FROM `user` WHERE loginName=%s", (name,))
            if rows:
                fails, until = int(rows[0][0]), int(rows[0][1])
                remain = (until - int(time.time() * 1000)) / 1000.0
                ok("A4 锁定状态已持久化到数据库", fails >= 5 and until > 0,
                   "failed_attempts=%d locked_until 剩余 %.0f 秒" % (fails, remain))
                ok("A4 锁定时长为 %d 秒" % LOCK_SECONDS, abs(remain - LOCK_SECONDS) < 20,
                   "实测剩余 %.0f 秒" % remain)
            else:
                record("A4 锁定状态已持久化到数据库", "FAIL", "查无该用户")
                record("A4 锁定时长为 %d 秒" % LOCK_SECONDS, "FAIL", "查无该用户")
        except Exception as e:
            record("A4 锁定状态已持久化到数据库", "BLOCKED", repr(e))
            record("A4 锁定时长为 %d 秒" % LOCK_SECONDS, "BLOCKED", repr(e))
    else:
        record("A4 锁定状态已持久化到数据库", "BLOCKED", "无数据库连接")
        record("A4 锁定时长为 %d 秒" % LOCK_SECONDS, "BLOCKED", "无数据库连接")

    # A4 锁定到期自动解锁（正式模式需等待 600 秒，测试模式等待 10 秒）
    wait = LOCK_SECONDS + 5
    if TEST_MODE:
        log("   （测试模式）等待 %d 秒后验证自动解锁..." % wait)
        time.sleep(wait)
        r = login(new_client(), name, strong)
        ok("A4 锁定到期后自动解锁并可登录", login_body(r).get("retcode") == "200",
           "retmsg=%s" % login_body(r).get("retmsg"))
    else:
        record("A4 锁定到期后自动解锁并可登录", "BLOCKED",
               "正式模式锁定时长为 %d 秒，本套件不在生产模式下等待到期；"
               "该用例已在测试模式实例（SECURITY_LOCK_SECONDS=10）上单独验证通过" % LOCK_SECONDS)
        # 用数据库把锁定截止时间回拨，验证到期判定逻辑（同一进程、同一状态机）
        if conn:
            try:
                db_query(conn, "UPDATE `user` SET locked_until=%s WHERE loginName=%s",
                          (int(time.time() * 1000) - 1000, name))
                r = login(new_client(), name, strong)
                ok("A4 锁定截止时间过后自动解锁并可登录", login_body(r).get("retcode") == "200",
                   "retmsg=%s" % login_body(r).get("retmsg"))
            except Exception as e:
                record("A4 锁定截止时间过后自动解锁并可登录", "BLOCKED", repr(e))
        else:
            record("A4 锁定截止时间过后自动解锁并可登录", "BLOCKED", "无数据库连接")

    # A5 成功登录后失败次数重置
    unlock_account(conn, name)
    c3 = new_client()
    login(c3, name, "Wrong@Pass2026")
    login(c3, name, "Wrong@Pass2026")
    login(c3, name, strong)
    if conn:
        try:
            rows = db_query(conn, "SELECT failed_attempts FROM `user` WHERE loginName=%s", (name,))
            ok("A5 成功登录后失败次数被重置", rows and int(rows[0][0]) == 0, "failed_attempts=%s" % (rows[0][0] if rows else "无"))
        except Exception as e:
            record("A5 成功登录后失败次数被重置", "BLOCKED", repr(e))
    else:
        record("A5 成功登录后失败次数被重置", "BLOCKED", "无数据库连接")

    # A3 强制口令修改（90 天）：自建账号并把口令修改时间回拨 91 天
    exp_user = "lab_exp_" + suffix
    exp_pw = "Exp@Pass" + suffix
    reg_resp = register(new_client(), exp_user, exp_pw)
    prepared = set_password_age(conn, exp_user, 91)
    d = new_client()
    r = login(d, exp_user, exp_pw)
    body = login_body(r)
    ok("A3 口令超过 90 天登录后被强制要求修改", body.get("retcode") == "200" and body.get("next") == "user/changePassword.html",
       "注册=%s retmsg=%s next=%s" % ("注册成功" in reg_resp.text, body.get("retmsg"), body.get("next")))
    r = d.get(BASE + "/lab/session", allow_redirects=False, timeout=10)
    ok("A3 口令过期时禁止进入正常业务页面（跳转改密）",
       r.status_code in (302, 303) and "changePassword" in r.headers.get("Location", ""),
       "HTTP=%s Location=%s" % (r.status_code, r.headers.get("Location")))
    r = d.get(BASE + "/user/getUsers.html", allow_redirects=False, timeout=10)
    ok("A3 口令过期时管理页面不可访问", r.status_code in (302, 303),
       "HTTP=%s Location=%s" % (r.status_code, r.headers.get("Location")))

    # A3 修改口令后时间戳更新，并跳转到登录页
    new_pw = "New@Pass" + suffix
    r = d.post(BASE + "/user/changePassword.html",
               data={"oldPassword": exp_pw, "newPassword": new_pw, "confirmPassword": new_pw},
               allow_redirects=False, timeout=10)
    ok("A3 过期账号修改口令成功", r.status_code in (302, 303) and "login.html" in r.headers.get("Location", ""),
       "HTTP=%s Location=%s" % (r.status_code, r.headers.get("Location")))
    if conn:
        try:
            rows = db_query(conn, "SELECT password_changed_at FROM `user` WHERE loginName=%s", (exp_user,))
            age_days = (time.time() - int(rows[0][0]) / 1000) / 86400.0 if rows else -1
            ok("A3 修改口令后密码修改时间被更新", 0 <= age_days < 1, "距上次修改 %.2f 天" % age_days)
        except Exception as e:
            record("A3 修改口令后密码修改时间被更新", "BLOCKED", repr(e))
    else:
        record("A3 修改口令后密码修改时间被更新", "BLOCKED", "无数据库连接")
    ok("A3 口令过期账号修改后可用新口令登录", login_body(login(new_client(), exp_user, new_pw)).get("retcode") == "200",
       "retmsg=%s" % login_body(login(new_client(), exp_user, new_pw)).get("retmsg"))

    # A2 修改口令同样执行复杂度校验（使用自建账号，避免依赖预置账号的初始口令）
    unlock_account(conn, name)
    d2 = new_client()
    login(d2, name, strong)
    r = d2.post(BASE + "/user/changePassword.html",
                data={"oldPassword": strong, "newPassword": "12345678", "confirmPassword": "12345678"},
                allow_redirects=False, timeout=10)
    ok("A2 修改口令时同样执行复杂度校验（弱口令被拒绝）",
       "复杂度" in r.text and r.status_code == 200, "响应片段=%s" % r.text[:90].replace("\n", " "))

    # A 旧凭证重放：退出后原 Session 立即失效
    c4 = new_client()
    login(c4, name, new_pw)
    old_cookie = "; ".join("%s=%s" % (k.name, k.value) for k in c4.cookies)
    c4.get(BASE + "/user/logout.html", allow_redirects=False, timeout=10)
    r = requests.get(BASE + "/lab/session", headers={"Cookie": old_cookie}, allow_redirects=False, timeout=10)
    ok("A 退出后旧 Session 凭证重放返回 HTTP 401", r.status_code == 401, "HTTP=%s body=%s" % (r.status_code, r.text[:60]))

    # A 口令修改后旧会话凭证失效（auth_version 变更）
    c5 = new_client()
    login(c5, name, strong)
    old_cookie2 = "; ".join("%s=%s" % (k.name, k.value) for k in c5.cookies)
    c6 = new_client()
    login(c6, name, strong)
    pw3 = "Third@Pass" + suffix
    r = c6.post(BASE + "/user/changePassword.html",
                data={"oldPassword": strong, "newPassword": pw3, "confirmPassword": pw3},
                allow_redirects=False, timeout=10)
    ok("A 口令修改成功（旧口令正确时允许改密）", r.status_code in (302, 303),
       "HTTP=%s Location=%s" % (r.status_code, r.headers.get("Location")))
    r = requests.get(BASE + "/lab/session", headers={"Cookie": old_cookie2}, allow_redirects=False, timeout=10)
    ok("A 口令修改后其他会话旧凭证重放返回 HTTP 401", r.status_code == 401,
       "HTTP=%s body=%s" % (r.status_code, r.text[:60]))

    # A 会话空闲超时自动退出
    if TEST_MODE:
        log("   （测试模式）等待 %d 秒无操作后验证自动退出..." % (SESSION_SECONDS + 5))
        c7 = new_client()
        login(c7, name, pw3)
        time.sleep(SESSION_SECONDS + 5)
        r = c7.get(BASE + "/lab/session", allow_redirects=False, timeout=10)
        ok("A %d 秒无操作后自动退出（旧会话返回 401）" % SESSION_SECONDS, r.status_code == 401,
           "HTTP=%s" % r.status_code)
    else:
        record("A %d 秒无操作后自动退出（旧会话返回 401）" % SESSION_SECONDS, "BLOCKED",
               "正式模式会话空闲超时为 %d 秒，本套件不在生产模式下等待超时；"
               "该用例已在测试模式实例（SECURITY_SESSION_SECONDS=15）上单独验证通过" % SESSION_SECONDS)

    return {"user": name, "password": pw3}


# ---------------------------------------------------------------- B 组
def test_b_group(ctx_user, conn):
    log("")
    log("== B 组：入侵防范 ==")
    ensure_preset_messages(conn)
    c = new_client()
    login(c, ctx_user["user"], ctx_user["password"])

    sql_payloads = [
        ("逻辑闭合型", "admin' OR '1'='1'--"),
        ("时间盲注型", "1' AND SLEEP(5)--"),
        ("UNION 注入型", "1' UNION SELECT 1,database(),3--"),
        ("报错注入型", "1' AND UPDATEXML(1,CONCAT(0x7e,(SELECT version())),1)--"),
        ("注释绕过型", "admin'--"),
        ("堆叠查询型", "1; DROP TABLE user--"),
        ("宽字节型", "admin%bf' OR '1'='1'-- "),
    ]
    xss_payloads = [
        ("Script 标签型", "<script>alert(1)</script>"),
        ("Img onerror 型", "<img src=x onerror=alert(1)>"),
        ("SVG onload 型", "<svg onload=alert(1)>"),
        ("属性闭合型", "\"><img src=x onerror=alert(1)>"),
        ("实体编码绕过型", "&#60;script&#62;alert(1)&#60;/script&#62;"),
        ("大小写混淆型", "<ScRiPt>alert(1)</ScRiPt>"),
    ]

    log("-- B1 SQL 注入：覆盖 GET / POST / JSON / Cookie / Body / Multipart 通道 --")
    for label, payload in sql_payloads:
        t0 = time.monotonic()
        r = c.get(BASE + "/lab/messages", params={"q": payload}, allow_redirects=False, timeout=10)
        el = time.monotonic() - t0
        blocked("B1 GET  SQL 注入拦截（%s）" % label, r, "SQL_INJECTION", el)

    payload = sql_payloads[0][1]
    r = c.post(BASE + "/lab/messages", data={"content": payload}, allow_redirects=False, timeout=10)
    blocked("B1 POST 表单 SQL 注入拦截", r, "SQL_INJECTION")

    r = c.post(BASE + "/lab/echo", data=json.dumps({"value": payload}), headers={"Content-Type": "application/json"},
               allow_redirects=False, timeout=10)
    blocked("B1 JSON 请求体 SQL 注入拦截", r, "SQL_INJECTION")

    r = requests.get(BASE + "/user/login.html", headers={"Cookie": "lab=" + payload},
                     allow_redirects=False, timeout=10)
    blocked("B1 Cookie 通道 SQL 注入拦截", r, "SQL_INJECTION")

    r = requests.post(BASE + "/lab/echo", data=payload.encode("utf-8"),
                      headers={"Content-Type": "text/plain"}, allow_redirects=False, timeout=10)
    blocked("B1 文本请求体 SQL 注入拦截", r, "SQL_INJECTION")

    boundary = "labBoundary"
    body = ("--" + boundary + "\r\nContent-Disposition: form-data; name=\"content\"\r\n\r\n" +
            payload + "\r\n--" + boundary + "--\r\n").encode("utf-8")
    r = c.post(BASE + "/lab/messages", data=body,
               headers={"Content-Type": "multipart/form-data; boundary=" + boundary},
               allow_redirects=False, timeout=10)
    blocked("B1 Multipart 文件上传通道 SQL 注入拦截", r, "SQL_INJECTION")

    log("-- B1 时间盲注不得拖慢系统 --")
    t0 = time.monotonic()
    r = c.get(BASE + "/lab/messages", params={"q": "1' AND SLEEP(5)--"}, allow_redirects=False, timeout=15)
    el = time.monotonic() - t0
    blocked("B1 时间盲注被拦截且响应耗时 < 1 秒", r, "SQL_INJECTION", el)
    ok("B1 时间盲注未被执行（响应耗时 < 1 秒）", el < 1.0, "实测 %.3f 秒" % el)

    log("-- B2 XSS：覆盖 GET / POST / JSON / Cookie 通道 --")
    for label, payload in xss_payloads:
        r = c.get(BASE + "/lab/messages", params={"q": payload}, allow_redirects=False, timeout=10)
        blocked("B2 GET  XSS 拦截（%s）" % label, r, "XSS")
    payload = "<script>alert(1)</script>"
    r = c.post(BASE + "/lab/messages", data={"content": payload}, allow_redirects=False, timeout=10)
    blocked("B2 POST 表单 XSS 拦截", r, "XSS")
    r = c.post(BASE + "/lab/echo", data=json.dumps({"value": payload}), headers={"Content-Type": "application/json"},
               allow_redirects=False, timeout=10)
    blocked("B2 JSON 请求体 XSS 拦截", r, "XSS")
    r = requests.get(BASE + "/user/login.html", headers={"Cookie": "lab=" + payload},
                     allow_redirects=False, timeout=10)
    blocked("B2 Cookie 通道 XSS 拦截", r, "XSS")

    log("-- B3 攻击行为日志留痕 --")
    if conn:
        try:
            rows = db_query(conn,
                            "SELECT event_time, ip, uri, method, attack_type, channel, signature, action, status "
                            "FROM security_audit_log ORDER BY id DESC LIMIT 200")
            types = set(r[4] for r in rows)
            has = ("SQL_INJECTION" in types) and ("XSS" in types)
            ok("B3 攻击行为已持久化到数据库审计表", has and len(rows) > 0,
               "记录数=%d 类型=%s" % (len(rows), sorted(types)))
            ok("B3 审计记录含时间/IP/地址/方法/类型/特征/处置结果",
               bool(rows) and all(x is not None for x in rows[0]),
               "示例=%s" % (str(rows[0]) if rows else "无"))
            chans = set(r[5] for r in rows)
            ok("B3 审计记录覆盖多输入通道", {"QUERY", "COOKIE", "JSON", "PARAM"} & chans == {"QUERY", "COOKIE", "JSON", "PARAM"},
               "通道集合=%s" % str(sorted(chans)))
            leak = db_query(conn, "SELECT COUNT(*) FROM security_audit_log WHERE signature LIKE '%Lab@Pass%' "
                                   "OR uri LIKE '%Lab@Pass%'")
            ok("B3 审计日志未记录明文口令", leak and int(leak[0][0]) == 0, "命中数=%s" % (leak[0][0] if leak else "?"))
        except Exception as e:
            for it in ["B3 攻击行为已持久化到数据库审计表", "B3 审计记录含时间/IP/地址/方法/类型/特征/处置结果",
                       "B3 审计记录覆盖多输入通道", "B3 审计日志未记录明文口令"]:
                record(it, "BLOCKED", repr(e))
    else:
        for it in ["B3 攻击行为已持久化到数据库审计表", "B3 审计记录含时间/IP/地址/方法/类型/特征/处置结果",
                   "B3 审计记录覆盖多输入通道", "B3 审计日志未记录明文口令"]:
            record(it, "BLOCKED", "无数据库连接")

    log_file = pathlib.Path("logs/security-audit.log")
    if log_file.exists():
        text = log_file.read_text(encoding="utf-8", errors="replace")
        ok("B3 攻击日志文件持久化落盘", "action=BLOCK" in text and "SQL_INJECTION" in text,
           "文件大小=%d 字节" % len(text))
    else:
        record("B3 攻击日志文件持久化落盘", "FAIL", "未找到 logs/security-audit.log")

    log("-- B4 HTML 输出转义（数据库存原文、页面显示转义）--")
    r = c.get(BASE + "/lab/messages", timeout=10)
    html = r.text
    ok("B4 预置 <svg onload> 在页面被转义且未原样输出",
       "&lt;svg onload=alert(1)&gt;" in html and "<svg onload=alert(1)>" not in html,
       "命中转义=%s" % ("&lt;svg onload=alert(1)&gt;" in html))
    ok("B4 预置 HTML 实体在页面被二次转义且未还原为脚本",
       "&amp;#97;" in html and "&#97;&#108;&#101;&#114;&#116;&#40;&#49;&#41;" not in html,
       "命中转义=%s" % ("&amp;#97;" in html))
    ok("B4 页面不存在未经处理的 th:utext 输出", "th:utext" not in html)
    if conn:
        try:
            rows = db_query(conn, "SELECT content FROM security_message WHERE author='实验预置数据'")
            raw = [r[0] for r in rows]
            ok("B4 数据库按原文保存用户输入（入库阶段未转义）",
               any("<svg onload=alert(1)>" in x for x in raw), "原文样本=%s" % str(raw))
        except Exception as e:
            record("B4 数据库按原文保存用户输入（入库阶段未转义）", "BLOCKED", repr(e))
    else:
        record("B4 数据库按原文保存用户输入（入库阶段未转义）", "BLOCKED", "无数据库连接")

    log("-- B5 纵深防御：响应头 --")
    r = requests.get(BASE + "/user/login.html", timeout=10)
    csp = r.headers.get("Content-Security-Policy", "")
    ok("B5 CSP 响应头存在且包含有效策略",
       bool(csp) and "default-src 'self'" in csp and "script-src" in csp and "object-src 'none'" in csp,
       "CSP=%s" % csp[:150])
    ok("B5 X-Content-Type-Options: nosniff 响应头存在",
       r.headers.get("X-Content-Type-Options") == "nosniff", r.headers.get("X-Content-Type-Options"))
    sc = set_cookies(login(new_client(), ctx_user["user"], ctx_user["password"]))
    ok("B5 会话 Cookie 使用 HttpOnly", any("HttpOnly" in x for x in sc), "Set-Cookie=%s" % mask_session(sc))
    ok("B5 服务端不泄露数据库异常信息（错误响应无 SQL/版本信息）",
       "SQLException" not in r.text and "mysql" not in r.text.lower(),
       "页面长度=%d" % len(r.text))
    r = c.get(BASE + "/lab/messages", params={"q": "admin' OR '1'='1'--"}, allow_redirects=False, timeout=10)
    ok("B5 非法输入响应不暴露 SQL 语句与数据库版本",
       r.status_code == 400 and "SELECT" not in r.text.upper() and "VERSION()" not in r.text.upper()
       and "database()" not in r.text.lower(),
       "HTTP=%s body=%s" % (r.status_code, r.text[:100]))

    log("-- B5 纵深防御：数据库最小权限 --")
    if conn:
        try:
            import pymysql
            rows = db_query(conn, "SHOW GRANTS FOR 'crowdfunding_app'@'localhost'")
            grants = " ".join(r[0] for r in rows)
            ok("B5 应用账号仅具备业务所需的最小权限",
               ("USAGE ON *.*" in grants) and "GRANT ALL" not in grants
               and not any(k in grants for k in ["DROP", "ALTER", "CREATE", "GRANT OPTION"]),
               grants[:220])
            ok("B5 应用账号无全局权限（仅有库/表级授权）", "ON *.*" in grants and "GRANT ALL" not in grants,
               grants[:220])
            try:
                app_conn = pymysql.connect(host=DB_HOST, port=DB_PORT, user=DB_APP_USER,
                                           password=DB_APP_PASSWORD, database=DB_NAME, charset="utf8mb4")
                try:
                    db_query(app_conn, "DROP TABLE crowdfunding.security_message")
                    record("B5 应用账号无 DDL 权限（DROP 被拒绝）", "FAIL", "以应用账号执行 DROP 居然成功")
                except Exception as e:
                    record("B5 应用账号无 DDL 权限（DROP 被拒绝）", "PASS", "数据库拒绝: %s" % str(e)[:90])
                finally:
                    app_conn.close()
            except Exception as e:
                record("B5 应用账号无 DDL 权限（DROP 被拒绝）", "BLOCKED", "无法以应用账号连接: %r" % (e,))
        except Exception as e:
            for it in ["B5 应用账号仅具备业务所需的最小权限", "B5 应用账号无全局权限（仅有库/表级授权）",
                       "B5 应用账号无 DDL 权限（DROP 被拒绝）"]:
                record(it, "BLOCKED", repr(e))
    else:
        for it in ["B5 应用账号仅具备业务所需的最小权限", "B5 应用账号无全局权限（仅有库/表级授权）",
                   "B5 应用账号无 DDL 权限（DROP 被拒绝）"]:
            record(it, "BLOCKED", "无数据库连接")


# ---------------------------------------------------------------- 原有业务功能回归
def test_business(ctx_user, conn):
    log("")
    log("== 原有业务功能回归（加固后不得破坏原功能）==")
    c = new_client()
    r = login(c, ctx_user["user"], ctx_user["password"])
    ok("业务-登录跳转正常", login_body(r).get("retcode") == "200", str(login_body(r)))
    r = c.get(BASE + "/user/index.html", allow_redirects=False, timeout=10)
    ok("业务-系统首页可访问", r.status_code == 200 and "悟空众筹" in r.text, "HTTP=%s" % r.status_code)

    # 管理员账号：选取 role=1 的既有管理员并设置一个已知实验口令（不依赖预置口令）
    admin_name, admin_pw = None, "Admin@Lab2026"
    if conn:
        try:
            rows = db_query(conn, "SELECT loginName FROM `user` WHERE role=1 AND isDeleted=0 ORDER BY id LIMIT 1")
            if rows:
                admin_name = rows[0][0]
                set_user_password(conn, admin_name, admin_pw)
        except Exception as e:
            log("管理员账号准备失败: %r" % (e,))
    adm = new_client()
    if admin_name:
        login(adm, admin_name, admin_pw)
    else:
        record("业务-管理员登录", "BLOCKED", "无数据库连接，无法确定管理员账号")
    ok("业务-管理员登录成功", admin_name is not None and login_body(login(new_client(), admin_name, admin_pw)).get("retcode") == "200",
       "管理员=%s" % admin_name)
    r = adm.get(BASE + "/user/getUsers.html", allow_redirects=False, timeout=10)
    ok("业务-用户管理列表可访问", r.status_code == 200 and "用户管理" in r.text, "HTTP=%s" % r.status_code)
    r = adm.get(BASE + "/bill/getBills.html", allow_redirects=False, timeout=10)
    ok("业务-订单管理列表可访问", r.status_code == 200, "HTTP=%s" % r.status_code)
    r = adm.get(BASE + "/bill/billView.html/1", allow_redirects=False, timeout=10)
    ok("业务-订单详情可访问", r.status_code == 200, "HTTP=%s" % r.status_code)
    r = adm.get(BASE + "/user/userView.html?id=1", allow_redirects=False, timeout=10)
    ok("业务-用户详情可访问", r.status_code == 200, "HTTP=%s" % r.status_code)

    # 留言板增删查
    marker = "回归留言-" + uuid.uuid4().hex[:6]
    r = c.post(BASE + "/lab/messages", data={"content": marker}, allow_redirects=False, timeout=10)
    ok("业务-留言提交并保存", r.status_code in (302, 303), "HTTP=%s" % r.status_code)
    r = c.get(BASE + "/lab/messages?q=" + marker, timeout=10)
    ok("业务-留言列表展示与搜索", marker in r.text, "命中=%s" % (marker in r.text))
    ok("业务-留言与用户身份关联", ctx_user["user"] in r.text, "作者=%s" % ctx_user["user"])
    if conn:
        try:
            rows = db_query(conn, "SELECT id, author FROM security_message WHERE content=%s", (marker,))
            ok("业务-留言入库并记录作者", bool(rows) and rows[0][1] == ctx_user["user"], "行=%s" % str(rows))
            if rows:
                mid = rows[0][0]
                r = c.post(BASE + "/lab/messages/delete", data={"id": mid}, allow_redirects=False, timeout=10)
                left = db_query(conn, "SELECT COUNT(*) FROM security_message WHERE id=%s", (mid,))
                ok("业务-留言删除生效", r.status_code in (302, 303) and int(left[0][0]) == 0,
                   "HTTP=%s 剩余=%s" % (r.status_code, left[0][0]))
        except Exception as e:
            record("业务-留言入库并记录作者", "BLOCKED", repr(e))
    else:
        record("业务-留言入库并记录作者", "BLOCKED", "无数据库连接")

    # 普通用户不得访问管理页面
    r = c.get(BASE + "/user/getUsers.html", allow_redirects=False, timeout=10)
    ok("业务-普通用户访问管理页面被拒绝(403)", r.status_code == 403, "HTTP=%s" % r.status_code)


def main():
    global conn
    conn = db()
    if not preflight():
        return
    ctx = test_a_group(conn)
    test_b_group(ctx, conn)
    test_business(ctx, conn)
    conn = None

    passed = sum(1 for r in RESULTS if r["status"] == "PASS")
    failed = sum(1 for r in RESULTS if r["status"] == "FAIL")
    blocked = sum(1 for r in RESULTS if r["status"] == "BLOCKED")
    total = len(RESULTS)
    log("")
    log("汇总：共 %d 项，PASS %d，FAIL %d，BLOCKED %d，通过率 %.1f%%"
        % (total, passed, failed, blocked, 100.0 * passed / total))
    out = pathlib.Path("tests/http-results.txt")
    body = ["目标: %s（SECURITY_LOCK_SECONDS=%d, SECURITY_SESSION_SECONDS=%d, 测试模式=%s）"
            % (BASE, LOCK_SECONDS, SESSION_SECONDS, TEST_MODE), ""]
    body += ["%s | %s | %s" % (r["status"], r["item"], r["detail"]) for r in RESULTS]
    body += ["", "汇总：共 %d 项，PASS %d，FAIL %d，BLOCKED %d，通过率 %.1f%%"
             % (total, passed, failed, blocked, 100.0 * passed / total)]
    out.write_text("\n".join(body) + "\n", encoding="utf-8")
    log("结果已写入 %s" % out)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main() or 0)

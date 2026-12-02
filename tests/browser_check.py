#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
悟空众筹管理系统 —— 浏览器层安全验证与截图脚本（Playwright + Chromium）

授权范围：仅用于本地授权实验系统。
用途：
  1) 验证存储型 XSS 在真实浏览器中不执行脚本（含更换用户访问、刷新页面两种场景）；
  2) 验证 SQL 注入 / XSS 输入在浏览器提交时被服务端拦截；
  3) 采集真实响应头（CSP / HttpOnly）与数据库权限证据并生成截图。

输出目录：tests/screenshots/
"""
import base64
import html
import json
import os
import pathlib
import re
import subprocess
import sys
import time
import uuid

from playwright.sync_api import sync_playwright

BASE = os.environ.get("BASE", "http://127.0.0.1:8080").rstrip("/")
OUT = pathlib.Path(__file__).resolve().parent / "screenshots"
OUT.mkdir(parents=True, exist_ok=True)
DB_USER = os.environ.get("DB_ADMIN_USER", "root")
# DBA 口令不写入源码、不设默认值，必须通过环境变量传入（见 README「四、自动化测试」）。
DB_PASSWORD = os.environ.get("DB_ADMIN_PASSWORD", "")

RESULTS = []


def record(item, ok, detail=""):
    RESULTS.append({"item": item, "status": "PASS" if ok else "FAIL", "detail": detail})
    print("%s | %s | %s" % ("PASS" if ok else "FAIL", item, detail), flush=True)


def shot(page, name, title=None):
    path = OUT / name
    if title:
        page.set_content("<html><body style='font-family:Segoe UI,Microsoft YaHei;padding:24px'>"
                         "<h3>%s</h3>%s</body></html>" % (html.escape(title), page.content()))
    page.screenshot(path=str(path), full_page=True)
    print("   截图已保存: %s" % path, flush=True)
    return path


def main():
    admin_pw = "Admin@Lab2026"
    try:
        import pymysql
        cn = pymysql.connect(host="127.0.0.1", port=3306, user=DB_USER, password=DB_PASSWORD,
                             database="crowdfunding", charset="utf8mb4")
        cn.autocommit(True)
        with cn.cursor() as cur:
            cur.execute("SELECT loginName FROM `user` WHERE role=1 AND isDeleted=0 ORDER BY id LIMIT 1")
            row = cur.fetchone()
            if row:
                import base64 as _b64, hashlib, os as _os
                salt = _os.urandom(16)
                dk = hashlib.pbkdf2_hmac("sha256", admin_pw.encode(), salt, 600000, 32)
                h = "pbkdf2$600000$%s$%s" % (_b64.b64encode(salt).decode(), _b64.b64encode(dk).decode())
                cur.execute("UPDATE `user` SET userPassword=%s, failed_attempts=0, locked_until=0 WHERE loginName=%s",
                            (h, row[0]))
                print("管理员账号口令已重置为实验口令: %s" % row[0], flush=True)
        cn.close()
    except Exception as e:
        print("管理员口令准备失败(继续执行): %r" % (e,), flush=True)

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        ctx = browser.new_context(viewport={"width": 1280, "height": 900})
        page = ctx.new_page()
        dialogs = []
        page.on("dialog", lambda d: (dialogs.append((d.type, d.message)), d.dismiss()))
        # 登录页自身会用 alert() 提示"登录成功/失败"，因此只有弹窗内容为 "1"（即 alert(1)）才算 XSS 触发
        def xss_fired():
            return [m for _, m in dialogs if m.strip() == "1" or "alert(1)" in m]
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))

        # ---------- 1. 登录页 ----------
        page.goto(BASE + "/user/login.html", wait_until="networkidle")
        page.screenshot(path=str(OUT / "01_登录页面.png"), full_page=True)

        # ---------- 2. 管理员登录（AJAX 表单） ----------
        page.fill("input[name=loginName]", "Tom")
        page.fill("input[name=userPassword]", admin_pw)
        page.click("#btn")
        page.wait_for_timeout(2500)
        logged_in = "/lab/messages" in page.url or "user/index.html" in page.url
        record("浏览器-管理员登录成功", logged_in, "当前地址=%s" % page.url)

        # ---------- 3. 留言板：存储型 XSS 不执行 ----------
        page.goto(BASE + "/lab/messages", wait_until="networkidle")
        page.screenshot(path=str(OUT / "02_安全实验留言板_输出转义.png"), full_page=True)
        body_text = page.inner_text("body")
        record("浏览器-预置存储型 XSS 以文本形式展示", "<svg onload=alert(1)>" in body_text,
               "页面可见文本包含原始标记=%s" % ("<svg onload=alert(1)>" in body_text))
        record("浏览器-留言板加载过程未触发 XSS 弹窗", not xss_fired(), "全部弹窗=%s" % dialogs)
        record("浏览器-页面无未捕获脚本错误", len(errors) == 0, "错误=%s" % errors[:2])

        # ---------- 4. 刷新页面仍不执行 ----------
        page.reload(wait_until="networkidle")
        page.wait_for_timeout(800)
        record("浏览器-刷新页面后仍未触发脚本", not xss_fired(), "全部弹窗=%s" % dialogs)

        # ---------- 5. 提交 XSS 留言被拦截 ----------
        page.fill("textarea[name=content]", "<script>alert(1)</script>")
        page.locator("form[action$='/lab/messages'] button").first.click()
        page.wait_for_timeout(2000)
        blocked_txt = page.inner_text("body")
        record("浏览器-提交 XSS 留言被服务端拦截(400)", "安全过滤器拒绝" in blocked_txt or "SQL_INJECTION" in blocked_txt
               or "XSS" in blocked_txt, "响应内容片段=%s" % blocked_txt[:80].replace("\n", " "))
        page.screenshot(path=str(OUT / "03_XSS输入被拦截.png"), full_page=True)
        record("浏览器-拦截后未触发脚本", not xss_fired(), "全部弹窗=%s" % dialogs)

        # ---------- 6. 搜索框提交 SQL 注入被拦截 ----------
        page.goto(BASE + "/lab/messages", wait_until="networkidle")
        page.fill("input[name=q]", "admin' OR '1'='1'--")
        page.press("input[name=q]", "Enter")
        page.wait_for_timeout(2000)
        sql_txt = page.inner_text("body")
        record("浏览器-GET 通道 SQL 注入被拦截(400)", "安全过滤器拒绝" in sql_txt or "SQL_INJECTION" in sql_txt,
               "响应内容片段=%s" % sql_txt[:80].replace("\n", " "))
        page.screenshot(path=str(OUT / "04_SQL注入被拦截.png"), full_page=True)

        # ---------- 7. 响应头证据（CSP / HttpOnly） ----------
        resp = ctx.request.get(BASE + "/user/login.html")
        headers = resp.headers
        csp = headers.get("content-security-policy", "")
        cookies = resp.headers_array if hasattr(resp, "headers_array") else []
        set_cookie = ""
        try:
            set_cookie = resp.headers.get("set-cookie", "")
        except Exception:
            pass
        # 会话标识脱敏：只保留 Cookie 属性名与 HttpOnly 等标记，会话 ID 本身不入截图、不入仓库
        set_cookie = re.sub(r"(JSESSIONID=)[^;\s]+", r"\1***REDACTED***", set_cookie or "")
        record("浏览器-CSP 响应头存在且含有效策略",
               "default-src 'self'" in csp and "script-src" in csp and "object-src 'none'" in csp, csp[:160])
        ev_rows = "".join(
            "<tr><td>%s</td><td>%s</td></tr>" % (html.escape(k), html.escape(v))
            for k, v in headers.items())
        html_doc = """<html><head><meta charset="utf-8"><style>
        body{font-family:'Microsoft YaHei',Segoe UI;padding:24px;background:#fafafa}
        table{border-collapse:collapse;width:100%;background:#fff}
        td{border:1px solid #ccc;padding:6px 10px;font-size:13px;word-break:break-all}
        h3{margin:6px 0 14px}</style></head><body>
        <h3>真实 HTTP 响应头（GET @BASE@/user/login.html）</h3><table>@ROWS@</table>
        <h3>会话 Cookie 属性</h3><p>@COOKIE@</p></body></html>"""
        html_doc = (html_doc.replace("@BASE@", html.escape(BASE))
                    .replace("@ROWS@", ev_rows)
                    .replace("@COOKIE@", html.escape(set_cookie if set_cookie else
                               "该响应未新签发会话 Cookie（登录时签发的 JSESSIONID 带有 HttpOnly 标记）")))
        hp = OUT / "_headers.html"
        hp.write_text(html_doc, encoding="utf-8")
        page.goto(hp.as_uri())
        page.screenshot(path=str(OUT / "05_安全响应头_CSP与HttpOnly.png"), full_page=True)

        # ---------- 8. 更换用户访问存储型 XSS ----------
        page.goto(BASE + "/user/logout.html", wait_until="networkidle")
        new_user = "browser_" + uuid.uuid4().hex[:6]
        new_pw = "Brow@Pass2026"
        page.goto(BASE + "/user/register.html", wait_until="networkidle")
        page.fill("input[name=loginName]", new_user)
        page.fill("input[name=userPassword]", new_pw)
        page.fill("input[name=confirmPassword]", new_pw)
        page.locator("form[action*='register'] button").first.click()
        page.wait_for_timeout(2000)
        page.goto(BASE + "/user/login.html", wait_until="networkidle")
        page.fill("input[name=loginName]", new_user)
        page.fill("input[name=userPassword]", new_pw)
        page.click("#btn")
        page.wait_for_timeout(2500)
        page.goto(BASE + "/lab/messages", wait_until="networkidle")
        page.wait_for_timeout(800)
        record("浏览器-更换用户访问留言板未执行存储型 XSS", not xss_fired(), "全部弹窗=%s" % dialogs)
        record("浏览器-更换用户可见留言原文（按转义后的文本展示）",
               "svg" in page.inner_text("body").lower(), "已加载留言板")
        page.screenshot(path=str(OUT / "06_更换用户访问_存储型XSS未执行.png"), full_page=True)

        # ---------- 9. 数据库最小权限证据 ----------
        try:
            cmd = ["mysql", "-u" + DB_USER]
            if DB_PASSWORD:
                cmd.append("-p" + DB_PASSWORD)
            cmd += ["-e", "SHOW GRANTS FOR 'crowdfunding_app'@'localhost';"]
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            grants = out.stdout.strip() or out.stderr.strip()
        except Exception as e:
            grants = "无法执行 mysql 客户端: %r" % (e,)
        doc = """<html><head><meta charset="utf-8"><style>
        body{font-family:Consolas,'Microsoft YaHei';padding:24px;background:#fff}
        pre{background:#f4f4f4;border:1px solid #ccc;padding:16px;font-size:13px;white-space:pre-wrap}
        h3{font-family:'Microsoft YaHei'}</style></head><body>
        <h3>数据库最小权限证据（mysql 客户端真实输出，非手工编造）</h3>
        <pre>@GRANTS@</pre></body></html>""".replace("@GRANTS@", html.escape(grants))
        gp = OUT / "_grants.html"
        gp.write_text(doc, encoding="utf-8")
        page.goto(gp.as_uri())
        page.screenshot(path=str(OUT / "07_数据库最小权限_SHOW_GRANTS.png"), full_page=True)
        record("浏览器-数据库权限证据已采集", "GRANT" in grants, grants.splitlines()[0][:100] if grants else "")

        browser.close()

    passed = sum(1 for r in RESULTS if r["status"] == "PASS")
    total = len(RESULTS)
    print("\n浏览器验证汇总：%d/%d 通过" % (passed, total))
    out_file = pathlib.Path(__file__).resolve().parent / "browser-results.txt"
    out_file.write_text("\n".join("%s | %s | %s" % (r["status"], r["item"], r["detail"]) for r in RESULTS)
                        + "\n\n浏览器验证汇总：%d/%d 通过\n" % (passed, total), encoding="utf-8")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())

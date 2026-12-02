#!/usr/bin/env python3
"""Authorized local lab only. Run from project directory with Python 3; demo server: lock=10s, timeout=30s."""
import urllib.request as U, urllib.parse as P, urllib.error as E, http.cookiejar, json, time, uuid, pathlib, sys
BASE='http://127.0.0.1:8080'; checks=[]
class NoRedirect(U.HTTPRedirectHandler):
 def redirect_request(self,*a,**k):return None
class Client:
 def __init__(self):self.jar=http.cookiejar.CookieJar();self.op=U.build_opener(U.HTTPCookieProcessor(self.jar),NoRedirect())
 def req(self,path,form=None,body=None,headers=None):
  h=dict(headers or {});data=body
  if form is not None:data=P.urlencode(form).encode();h['Content-Type']='application/x-www-form-urlencoded'
  req=U.Request(BASE+path,data=data,headers=h);start=time.monotonic()
  try:r=self.op.open(req,timeout=8)
  except E.HTTPError as e:r=e
  with r:return r.code,r.read().decode('utf-8','replace'),r.headers,time.monotonic()-start
 def login(self,n,p):return self.req('/user/doLogin.html',{'loginName':n,'userPassword':p})
 def cookie(self):return '; '.join(c.name+'='+c.value for c in self.jar)
def check(n,ok):checks.append((n,bool(ok)));print(('PASS' if ok else 'FAIL')+' | '+n,flush=True)
def reg(c,n,p):return c.req('/user/register.html',{'loginName':n,'userPassword':p,'confirmPassword':p})
def success(r):return r[0]==200 and json.loads(r[1]).get('retcode')=='200'
def blocked(r,t):return r[0]==400 and t in r[1]
def run():
 c=Client();name='lab_'+uuid.uuid4().hex[:10];pw='SafePass@2026';new='NewPass@2026'
 probe=c.req('/user/login.html')
 if probe[0]!=200 or probe[2].get('X-Lab-Application')!='crowdfunding-security-lab':
  raise RuntimeError('Preflight failed: expected local crowdfunding lab application, no security test executed')
 check('A/B server reachable',True)
 check('A weak password refused', '至少8位' in reg(c,name,'12345678')[1]);check('A valid registration','注册成功' in reg(c,name,pw)[1]);check('A duplicate rejected','用户名已存在' in reg(c,name,pw)[1])
 r=c.login(name,pw);check('A successful login',success(r));check('B HttpOnly','httponly' in str(r[2].get_all('Set-Cookie')).lower());check('B CSP header',"script-src 'self' 'nonce-" in r[2].get('Content-Security-Policy',''))
 check('A normal role admin denied',c.req('/user/getUsers.html')[0]==403)
 check('B normal search',c.req('/lab/messages?q=hello')[0]==200)
 check('B normal post',c.req('/lab/messages',{'content':'normal-'+name})[0]==302)
 html=c.req('/lab/messages')[1];check('B normal persistence','normal-'+name in html)
 check('B output encoding preset SVG and entity','&lt;svg onload=alert(1)&gt;' in html and '<svg onload=alert(1)>' not in html and '&amp;#97;' in html)
 sql="admin' OR '1'='1'--";xss='<script>alert(1)</script>'
 for label,payload,t in [('SQL',sql,'SQL_INJECTION'),('XSS',xss,'XSS')]:
  check('B GET '+label,blocked(c.req('/lab/messages?'+P.urlencode({'q':payload})),t))
  check('B POST '+label,blocked(c.req('/lab/messages',{'content':payload}),t))
  check('B JSON '+label,blocked(c.req('/lab/echo',body=json.dumps({'value':payload}).encode(),headers={'Content-Type':'application/json'}),t))
  check('B Cookie '+label,blocked(Client().req('/user/login.html',headers={'Cookie':'lab='+P.quote(payload,safe='')}),t))
  boundary='labBoundary';body=('--'+boundary+'\r\nContent-Disposition: form-data; name="content"\r\n\r\n'+payload+'\r\n--'+boundary+'--\r\n').encode()
  check('B multipart '+label,blocked(c.req('/lab/messages',body=body,headers={'Content-Type':'multipart/form-data; boundary='+boundary}),t))
 r=c.req('/lab/messages?'+P.urlencode({'q':"1' AND SLEEP(5)--"}));check('B time-based sample blocked <1s',blocked(r,'SQL_INJECTION') and r[3]<1)
 check('B nested JSON escaped XSS',blocked(c.req('/lab/echo',body=b'{"a":["\\u003cscript\\u003ealert(1)\\u003c/script\\u003e"]}',headers={'Content-Type':'application/json'}),'XSS'))
 old=c.cookie();c.req('/user/logout.html');check('A old session replay 401',Client().req('/lab/session',headers={'Cookie':old})[0]==401)
 for i in range(5):r=c.login(name,'WrongPass@2026')
 check('A fifth failure locked','锁定' in json.loads(r[1])['retmsg']);check('A correct password while locked refused',not success(c.login(name,pw)))
 print('Demo mode: waiting 11s for configured 10s lock',flush=True);time.sleep(11);check('A automatic unlock',success(c.login(name,pw)))
 old=c.cookie();r=c.req('/user/changePassword.html',{'oldPassword':pw,'newPassword':new,'confirmPassword':new});check('A password change',r[0]==302);check('A old credential invalidated',Client().req('/lab/session',headers={'Cookie':old})[0]==401);check('A new password works',success(c.login(name,new)))
 print('Demo mode: waiting 32s for configured 30s inactivity timeout',flush=True);time.sleep(32);check('A inactivity timeout',c.req('/lab/session')[0]==401)
 # 03_expire_demo.sql must be applied prior to this script, use fresh sample wb account.
 d=Client();r=d.login('wb','LabUser@2026');check('A expired user login restricted',success(r) and json.loads(r[1]).get('next')=='user/changePassword.html');r=d.req('/lab/session');check('A forced password update redirect',r[0]==302 and 'changePassword' in r[2].get('Location',''))
 log=pathlib.Path('logs/security-audit.log');text=log.read_text(encoding='utf-8',errors='replace') if log.exists() else '';check('B audit persistent SQL and XSS',all(x in text for x in ['SQL_INJECTION','XSS','COOKIE','JSON','action=BLOCK']))
 print('Manual checks still required: database unique index & SHOW GRANTS; browser no popup with two accounts; 600/900 second production settings; actual peer scoring.')
try:run()
except Exception as e:print('ERROR | '+repr(e));checks.append(('preflight or run completed',False))
finally:
 summary='HTTP automated checks: '+str(sum(ok for _,ok in checks))+'/'+str(len(checks))+' passed';print(summary)
 pathlib.Path('tests/http-results.txt').write_text('\n'.join(('PASS' if ok else 'FAIL')+' | '+n for n,ok in checks)+'\n'+summary+'\n',encoding='utf-8')
sys.exit(0 if all(ok for _,ok in checks) else 1)

import com.qst.security.*;
public class CoreTest {
 static int n; static void check(String name,boolean ok){System.out.println((ok?"PASS":"FAIL")+" | "+name);if(!ok)throw new AssertionError(name);n++;}
 public static void main(String[] args){
  check("A weak password",!PasswordPolicy.valid("12345678"));check("A mixed password",PasswordPolicy.valid("SafePass@2026"));check("A missing lowercase",!PasswordPolicy.valid("SAFE123!"));check("A missing symbol",!PasswordPolicy.valid("Safe1234"));check("A short",!PasswordPolicy.valid("Aa1!"));
  String hash=PasswordPolicy.hash("SafePass@2026");check("A salted hash verify",PasswordPolicy.verify("SafePass@2026",hash));check("A wrong password",!PasswordPolicy.verify("BadPass@2026",hash));check("A random salt",!hash.equals(PasswordPolicy.hash("SafePass@2026")));
  long t=2000000000000L;check("A 90 day boundary",PasswordPolicy.expired(t-PasswordPolicy.AGE,t));check("A before 90 days",!PasswordPolicy.expired(t-PasswordPolicy.AGE+1,t));check("A fail four not locked",PasswordPolicy.lockUntil(4,t,600)==0);long lock=PasswordPolicy.lockUntil(5,t,600);check("A fail five lock 10min",lock==t+600000 && PasswordPolicy.locked(lock,t));check("A automatic unlock boundary",!PasswordPolicy.locked(lock,lock)&&PasswordPolicy.failures(lock,5)==0);
  check("B normal Chinese text",AttackDetector.detect("悟空众筹项目，正常留言！")==null);check("B normal apostrophe",AttackDetector.detect("O'Reilly book")==null);check("B normal complex password",AttackDetector.detect("SafePass@2026")==null);
  String[] sql={"admin' OR '1'='1'--","1' AND SLEEP(5)--","1' UNION SELECT 1,database(),3--","1' AND UPDATEXML(1,CONCAT(0x7e,version(),0x7e),1)--","1%df' UNION SELECT 1","1'/*!UNION*/SELECT 1"};for(int i=0;i<sql.length;i++)check("B SQL sample "+(i+1),"SQL_INJECTION".equals(AttackDetector.detect(sql[i])));
  String[] xss={"<script>alert(1)</script>","<img src=x onerror=alert(1)>","<svg onload=alert(1)>","%3Cscript%3Ealert(1)%3C/script%3E","&lt;img src=x onerror=alert(1)&gt;","&#60;svg onload=alert(1)&#62;"};for(int i=0;i<xss.length;i++)check("B XSS sample "+(i+1),"XSS".equals(AttackDetector.detect(xss[i])));
  // 攻击特征规则：用于审计日志留痕，只返回类别/规则名，不回显载荷原文
  check("B rule union select",AttackDetector.detectRule("1' UNION SELECT 1,database(),3--").startsWith("SQL_INJECTION/UNION_SELECT"));
  check("B rule time blind",AttackDetector.detectRule("1' AND SLEEP(5)--").startsWith("SQL_INJECTION/TIME_BLIND"));
  check("B rule xpath error",AttackDetector.detectRule("1' AND UPDATEXML(1,CONCAT(0x7e,version()),1)--").startsWith("SQL_INJECTION/XPATH_ERROR"));
  check("B rule script tag",AttackDetector.detectRule("<script>alert(1)</script>").startsWith("XSS/SCRIPT_TAG"));
  check("B rule event handler",AttackDetector.detectRule("<img src=x onerror=alert(1)>").startsWith("XSS/EVENT_HANDLER"));
  check("B rule normal input is null",AttackDetector.detectRule("悟空众筹项目，正常留言！")==null);
  check("B rule does not leak payload",!AttackDetector.detectRule("admin' OR '1'='1'--").contains("admin")
        &&!AttackDetector.detectRule("admin' OR '1'='1'--").contains("'1'='1'"));
  // 属性闭合与大小写混淆等绕过样例
  String[] bypass={"\"><img src=x onerror=alert(1)>","<ScRiPt>alert(1)</ScRiPt>","<svg/onload=alert(1)>","<body onload=alert(1)>"};for(int i=0;i<bypass.length;i++)check("B bypass sample "+(i+1),"XSS".equals(AttackDetector.detect(bypass[i])));
  System.out.println("TOTAL "+n+" PASS (core only; no HTTP or database)");
 }
}

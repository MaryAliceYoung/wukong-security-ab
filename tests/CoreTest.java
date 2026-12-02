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
  System.out.println("TOTAL "+n+" PASS (core only; no HTTP or database)");
 }
}

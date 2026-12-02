package com.qst.security;
import java.text.Normalizer;
import java.util.regex.Pattern;
import java.net.URLDecoder;
public final class AttackDetector {
    private static final Pattern SQL=Pattern.compile("(?is)(?:['\"]\\s*(?:or|and)\\b|\\b(?:or|and)\\s+['\"0-9]+\\s*=|\\bunion\\s+(?:all\\s+)?select\\b|\\b(?:sleep|benchmark|updatexml|extractvalue)\\s*\\(|;\\s*(?:select|drop|insert|update|delete|alter)\\b|/\\*!|(?:['\"]|\\d)\\s*(?:--|/\\*))");
    private static final Pattern XSS=Pattern.compile("(?is)(?:<\\s*/?\\s*(?:script|iframe|object|embed|svg|math|img|style|link|meta|base|form|input|body|video|audio)\\b|<[^>]*\\bon[a-z]+\\s*=|(?:javascript|vbscript)\\s*:|data\\s*:\\s*text/html)");
    private static final Pattern ENTITY=Pattern.compile("(?i)&#(x[0-9a-f]{1,6}|[0-9]{1,7});?");
    public static String normalize(String s){
        String x=Normalizer.normalize(s,Normalizer.Form.NFKC);
        for(int i=0;i<3;i++){
            String old=x; try{x=URLDecoder.decode(x.replace("+","%2B"),"UTF-8");}catch(Exception ignored){}
            java.util.regex.Matcher m=ENTITY.matcher(x); StringBuffer b=new StringBuffer();
            while(m.find()){String a=m.group(1);String v=m.group();try{int cp=a.toLowerCase(java.util.Locale.ROOT).startsWith("x")?Integer.parseInt(a.substring(1),16):Integer.parseInt(a); if(Character.isValidCodePoint(cp))v=new String(Character.toChars(cp));}catch(Exception ignored){}m.appendReplacement(b,java.util.regex.Matcher.quoteReplacement(v));}m.appendTail(b);
            x=b.toString().replaceAll("(?i)&lt;","<").replaceAll("(?i)&gt;",">").replaceAll("(?i)&quot;","\"").replaceAll("(?i)&apos;","'").replaceAll("(?i)&amp;","&");
            x=x.replace("\u0000",""); if(x.equals(old))break;
        }return x;
    }
    public static String detect(String s){if(s==null)return null;String x=normalize(s);if(SQL.matcher(x).find())return "SQL_INJECTION";if(XSS.matcher(x).find())return "XSS";return null;}
    private AttackDetector(){}
}

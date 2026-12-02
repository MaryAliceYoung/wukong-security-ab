package com.qst.security;
import java.text.Normalizer;
import java.util.regex.Pattern;
import java.net.URLDecoder;
public final class AttackDetector {
    private static final Pattern SQL=Pattern.compile("(?is)(?:['\"]\\s*(?:or|and)\\b|\\b(?:or|and)\\s+['\"0-9]+\\s*=|\\bunion\\s+(?:all\\s+)?select\\b|\\b(?:sleep|benchmark|updatexml|extractvalue)\\s*\\(|;\\s*(?:select|drop|insert|update|delete|alter)\\b|/\\*!|(?:['\"]|\\d)\\s*(?:--|/\\*))");
    private static final Pattern XSS=Pattern.compile("(?is)(?:<\\s*/?\\s*(?:script|iframe|object|embed|svg|math|img|style|link|meta|base|form|input|body|video|audio)\\b|<[^>]*\\bon[a-z]+\\s*=|(?:javascript|vbscript)\\s*:|data\\s*:\\s*text/html)");
    private static final Pattern ENTITY=Pattern.compile("(?i)&#(x[0-9a-f]{1,6}|[0-9]{1,7});?");
    /** 细化的攻击特征规则：既给出攻击大类，也给出具体命中特征名，用于审计日志留痕（不记录攻击载荷原文）。 */
    private static final Pattern[] SQL_RULES={
        Pattern.compile("(?is)\\bunion\\s+(?:all\\s+)?select\\b"),
        Pattern.compile("(?is)\\b(?:sleep|benchmark)\\s*\\("),
        Pattern.compile("(?is)\\b(?:updatexml|extractvalue)\\s*\\("),
        Pattern.compile("(?is)['\"]\\s*(?:or|and)\\b"),
        Pattern.compile("(?is)\\b(?:or|and)\\s+['\"0-9]+\\s*="),
        Pattern.compile("(?is);\\s*(?:select|drop|insert|update|delete|alter)\\b"),
        Pattern.compile("(?is)/\\*!"),
        Pattern.compile("(?is)(?:['\"]|\\d)\\s*(?:--|/\\*)")
    };
    private static final String[] SQL_RULE_NAMES={"UNION_SELECT","TIME_BLIND","XPATH_ERROR","BOOLEAN_OR_AND","BOOLEAN_COMPARE","STACKED_QUERY","VERSIONED_COMMENT","COMMENT_TERMINATOR"};
    private static final Pattern[] XSS_RULES={
        Pattern.compile("(?is)<\\s*/?\\s*script\\b"),
        Pattern.compile("(?is)<\\s*/?\\s*(?:iframe|object|embed|svg|math)\\b"),
        Pattern.compile("(?is)<[^>]*\\bon[a-z]+\\s*="),
        Pattern.compile("(?is)<\\s*/?\\s*(?:img|style|link|meta|base|form|input|body|video|audio)\\b"),
        Pattern.compile("(?is)(?:javascript|vbscript)\\s*:"),
        Pattern.compile("(?is)data\\s*:\\s*text/html")
    };
    private static final String[] XSS_RULE_NAMES={"SCRIPT_TAG","DANGEROUS_TAG","EVENT_HANDLER","HTML_TAG","JS_URI","DATA_HTML"};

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
    /**
     * 返回可留痕的攻击特征描述，例如 "SQL_INJECTION/UNION_SELECT"。
     * 只返回类别与规则名，不回显攻击载荷原文，避免明文口令等内容进入日志。
     */
    public static String detectRule(String s){
        if(s==null)return null;
        String x=normalize(s);
        for(int i=0;i<SQL_RULES.length;i++) if(SQL_RULES[i].matcher(x).find()) return "SQL_INJECTION/"+SQL_RULE_NAMES[i];
        for(int i=0;i<XSS_RULES.length;i++) if(XSS_RULES[i].matcher(x).find()) return "XSS/"+XSS_RULE_NAMES[i];
        return null;
    }
    private AttackDetector(){}
}

package com.qst.security;
import com.fasterxml.jackson.databind.*;
import org.slf4j.*;
import javax.servlet.*;
import javax.servlet.http.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.*;
public class SecurityFilter implements Filter {
    private static final Logger AUDIT=LoggerFactory.getLogger("SECURITY_AUDIT");
    private static final ObjectMapper JSON=new ObjectMapper();
    private static final SecureRandom RNG=new SecureRandom();
    private static final int LIMIT=1024*1024;
    private final AuditService audit;
    public SecurityFilter(AuditService audit){this.audit=audit;}
    private static class Block extends RuntimeException {final String type,channel,rule;Block(String t,String c){this(t,c,null);}Block(String t,String c,String r){super(t,null,false,false);type=t;channel=c;rule=r;}}
    private void inspect(String value,String channel){if(value!=null && value.length()>LIMIT)throw new Block("INPUT_TOO_LARGE",channel);String t=AttackDetector.detect(value);if(t!=null){String rule=AttackDetector.detectRule(value);throw new Block(t,channel,rule);}}
    private void json(JsonNode n,int depth){if(depth>64)throw new Block("JSON_TOO_DEEP","JSON");if(n.isTextual())inspect(n.asText(),"JSON");else if(n.isObject()){Iterator<Map.Entry<String,JsonNode>> it=n.fields();while(it.hasNext()){Map.Entry<String,JsonNode> e=it.next();inspect(e.getKey(),"JSON_KEY");json(e.getValue(),depth+1);}}else if(n.isArray())for(JsonNode c:n)json(c,depth+1);}
    private byte[] read(InputStream in)throws IOException{ByteArrayOutputStream out=new ByteArrayOutputStream();byte[] b=new byte[8192];int n;while((n=in.read(b))!=-1){if(out.size()+n>LIMIT)throw new Block("INPUT_TOO_LARGE","BODY");out.write(b,0,n);}return out.toByteArray();}
    private void reject(HttpServletRequest r,HttpServletResponse s,Block b)throws IOException{
        // No passwords, cookies or payloads are written to log; fixed event type, sanitized URI.
        String uri=r.getRequestURI().replaceAll("[\\r\\n\\p{Cntrl}]","_");if(uri.length()>240)uri=uri.substring(0,240);
        String ip=r.getRemoteAddr()==null?"unknown":r.getRemoteAddr().replaceAll("[\\r\\n\\p{Cntrl}]","_");
        String signature=b.rule==null?b.type:b.rule;
        AUDIT.warn("event={} channel={} signature={} method={} path={} ip={} action=BLOCK status=400",b.type,b.channel,signature,r.getMethod(),uri,ip);
        if(audit!=null)audit.record(b.type,b.channel,signature,uri,r.getMethod(),ip,400);
        s.setStatus(400);s.setContentType("application/json;charset=UTF-8");s.getWriter().write("{\"error\":\"请求被安全过滤器拒绝\",\"type\":\""+b.type+"\"}");
    }
    @Override public void doFilter(ServletRequest req,ServletResponse res,FilterChain chain)throws IOException,ServletException{
        HttpServletRequest r=(HttpServletRequest)req;HttpServletResponse s=(HttpServletResponse)res;
        byte[] random=new byte[18];RNG.nextBytes(random);String nonce=Base64.getEncoder().encodeToString(random);r.setAttribute("cspNonce",nonce);
        s.setHeader("X-Lab-Application","crowdfunding-security-lab");
        s.setHeader("Content-Security-Policy","default-src 'self'; script-src 'self' 'nonce-"+nonce+"'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'");s.setHeader("X-Content-Type-Options","nosniff");s.setHeader("Referrer-Policy","same-origin");s.setHeader("Cache-Control","no-store");
        HttpServletRequest forwarded=r;
        try{
            inspect(r.getRequestURI(),"PATH");inspect(r.getQueryString(),"QUERY");
            Enumeration<String> cookies=r.getHeaders("Cookie");while(cookies!=null&&cookies.hasMoreElements())inspect(cookies.nextElement(),"COOKIE");
            String ct=r.getContentType()==null?"":r.getContentType().toLowerCase(Locale.ROOT);
            for(Map.Entry<String,String[]> e:r.getParameterMap().entrySet()){inspect(e.getKey(),"PARAM_NAME");for(String v:e.getValue())inspect(v,"PARAM");}
            if(ct.startsWith("multipart/form-data")){for(Part p:r.getParts()){inspect(p.getName(),"MULTIPART_NAME");if(p.getSubmittedFileName()==null)inspect(new String(read(p.getInputStream()),StandardCharsets.UTF_8),"MULTIPART");else inspect(p.getSubmittedFileName(),"FILENAME");}}
            else if(ct.contains("json")||ct.startsWith("text/")||ct.contains("xml")){byte[] body=read(r.getInputStream());String raw=new String(body,StandardCharsets.UTF_8);if(ct.contains("json")&&body.length>0){try{JsonNode tree=JSON.readTree(raw);if(tree!=null)json(tree,0);}catch(com.fasterxml.jackson.core.JsonProcessingException ex){throw new Block("INVALID_JSON","JSON");}}else inspect(raw,"BODY");forwarded=new CachedRequest(r,body);}
        }catch(Block b){reject(r,s,b);return;}catch(IllegalStateException ex){reject(r,s,new Block("INVALID_REQUEST","PARAM"));return;}
        chain.doFilter(forwarded,s);
    }
    private static class CachedRequest extends HttpServletRequestWrapper{
        private final byte[] body;CachedRequest(HttpServletRequest r,byte[] b){super(r);body=b;}
        @Override public ServletInputStream getInputStream(){ByteArrayInputStream in=new ByteArrayInputStream(body);return new ServletInputStream(){public int read(){return in.read();}public boolean isFinished(){return in.available()==0;}public boolean isReady(){return true;}public void setReadListener(ReadListener l){throw new UnsupportedOperationException("synchronous only");}};}
        @Override public BufferedReader getReader(){return new BufferedReader(new InputStreamReader(getInputStream(),StandardCharsets.UTF_8));}
    }
}

package com.qst.security;
import com.qst.entity.User;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.beans.factory.annotation.Value;
import java.util.*;
@Service
public class AuthService {
    private final JdbcTemplate db;
    @Value("${security.lock-seconds:600}") private long lockSeconds;
    public AuthService(JdbcTemplate db){this.db=db;}
    public static boolean validName(String n){return n!=null && n.matches("[\\p{L}\\p{N}_.-]{1,50}");}
    public String register(String name,String pass,String phone,String pic){
        if(!validName(name))return "用户名仅允许字母、汉字、数字、点、下划线、短横线（1-50位）";
        if(!PasswordPolicy.valid(pass))return "密码至少8位，包含大小写字母、数字和特殊字符，最长128位";
        try{db.update("INSERT INTO user(loginName,userPassword,phone,isDeleted,role,picPath,createtime,password_changed_at,failed_attempts,locked_until,auth_version) VALUES(?,?,?,0,2,?,NOW(),?,0,0,0)",name,PasswordPolicy.hash(pass),phone,pic,System.currentTimeMillis());return null;}
        catch(DuplicateKeyException e){return "用户名已存在";}
    }
    private List<Map<String,Object>> get(String query,Object arg){return db.queryForList(query,arg);}
    private long num(Map<String,Object> r,String k){return ((Number)r.get(k)).longValue();}
    public static class Result {public final String error;public final User user;public final long version;public final boolean expired;Result(String e,User u,long v,boolean x){error=e;user=u;version=v;expired=x;}}
    private Result fail(String s){return new Result(s,null,0,false);}
    @Transactional
    public Result login(String name,String password){
        List<Map<String,Object>> rows=get("SELECT * FROM user WHERE loginName=? AND isDeleted=0 FOR UPDATE",name);
        if(rows.isEmpty())return fail("用户名或密码错误"); Map<String,Object> r=rows.get(0);
        long now=System.currentTimeMillis(), id=num(r,"id"), until=num(r,"locked_until");
        if(PasswordPolicy.locked(until,now))return fail("账户已锁定，请稍后重试");
        int failures=PasswordPolicy.failures(until,(int)num(r,"failed_attempts"));
        if(!PasswordPolicy.verify(password,(String)r.get("userPassword"))){
            failures++;long next=PasswordPolicy.lockUntil(failures,now,lockSeconds);
            db.update("UPDATE user SET failed_attempts=?,locked_until=? WHERE id=?",failures,next,id);
            return fail(next>0?"连续5次失败，账户已锁定":"用户名或密码错误");
        }
        db.update("UPDATE user SET failed_attempts=0,locked_until=0 WHERE id=?",id);
        User u=new User();u.setId(id);u.setLoginName((String)r.get("loginName"));u.setRole((int)num(r,"role"));u.setPicPath((String)r.get("picPath"));
        return new Result(null,u,num(r,"auth_version"),PasswordPolicy.expired(num(r,"password_changed_at"),now));
    }
    public Map<String,Object> state(long id){List<Map<String,Object>> r=get("SELECT isDeleted,role,password_changed_at,auth_version FROM user WHERE id=?",id);return r.isEmpty()?null:r.get(0);}
    @Transactional
    public String change(long id,String old,String next){
        if(!PasswordPolicy.valid(next))return "新密码不符合复杂度要求";
        List<Map<String,Object>> rows=get("SELECT * FROM user WHERE id=? AND isDeleted=0 FOR UPDATE",id);if(rows.isEmpty())return "账户不可用";
        Map<String,Object> r=rows.get(0); if(!PasswordPolicy.verify(old,(String)r.get("userPassword")))return "原密码错误";
        if(PasswordPolicy.verify(next,(String)r.get("userPassword")))return "新密码不能与原密码相同";
        db.update("UPDATE user SET userPassword=?,password_changed_at=?,failed_attempts=0,locked_until=0,auth_version=auth_version+1 WHERE id=?",PasswordPolicy.hash(next),System.currentTimeMillis(),id);return null;
    }
}

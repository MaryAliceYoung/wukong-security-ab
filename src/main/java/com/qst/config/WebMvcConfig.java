package com.qst.config;
import com.qst.entity.User;
import com.qst.security.*;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.config.annotation.*;
import javax.servlet.http.*;
import java.util.Map;
@Configuration public class WebMvcConfig implements WebMvcConfigurer {
 private final AuthService auth;public WebMvcConfig(AuthService auth){this.auth=auth;}
 @Override public void addViewControllers(ViewControllerRegistry r){r.addViewController("/").setViewName("login");}
 @Override public void addInterceptors(InterceptorRegistry registry){
  registry.addInterceptor(new HandlerInterceptor(){
   @Override public boolean preHandle(HttpServletRequest r,HttpServletResponse s,Object h)throws Exception{
    String p=r.getRequestURI().substring(r.getContextPath().length());
    if(p.equals("/")||p.equals("/user/login.html")||p.equals("/user/doLogin.html")||p.equals("/user/register.html")||p.equals("/404.html")||p.equals("/500.html")||p.equals("/error"))return true;
    HttpSession session=r.getSession(false);User u=session==null?null:(User)session.getAttribute("user");
    if(u==null){s.setStatus(401);s.setContentType("text/plain;charset=UTF-8");s.getWriter().write("401 未登录或会话已失效，请重新登录 /user/login.html");return false;}
    Map<String,Object> state=auth.state(u.getId());Long version=(Long)session.getAttribute("authVersion");
    if(state==null||((Number)state.get("isDeleted")).intValue()!=0||version==null||version.longValue()!=((Number)state.get("auth_version")).longValue()){session.invalidate();s.setStatus(401);return false;}
    if(p.equals("/user/logout.html")||p.equals("/user/changePassword.html"))return true;
    if(PasswordPolicy.expired(((Number)state.get("password_changed_at")).longValue(),System.currentTimeMillis())){s.sendRedirect(r.getContextPath()+"/user/changePassword.html");return false;}
    if(p.startsWith("/lab/")||p.equals("/user/index.html")||((Number)state.get("role")).intValue()==1)return true;
    s.setStatus(403);return false;
   }
  }).addPathPatterns("/**").excludePathPatterns("/css/**","/js/**","/img/**","/images/**","/static/**","/outsideImg/**","/favicon.ico");
 }
 @Override public void addResourceHandlers(ResourceHandlerRegistry r){r.addResourceHandler("/static/**").addResourceLocations("classpath:/static/");r.addResourceHandler("/outsideImg/**").addResourceLocations(java.nio.file.Paths.get("uploads").toAbsolutePath().toUri().toString()+"/");}
}

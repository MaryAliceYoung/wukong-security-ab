package com.qst.security;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.*;
import org.springframework.core.Ordered;
@Configuration public class SecurityConfig {
 private final AuditService audit;
 public SecurityConfig(AuditService audit){this.audit=audit;}
 @Bean public FilterRegistrationBean<SecurityFilter> securityFilter(){FilterRegistrationBean<SecurityFilter> b=new FilterRegistrationBean<>();b.setFilter(new SecurityFilter(audit));b.addUrlPatterns("/*");b.setOrder(Ordered.HIGHEST_PRECEDENCE+20);return b;}
}

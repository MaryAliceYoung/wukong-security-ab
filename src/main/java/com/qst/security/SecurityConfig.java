package com.qst.security;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.*;
import org.springframework.core.Ordered;
@Configuration public class SecurityConfig {
 @Bean public FilterRegistrationBean<SecurityFilter> securityFilter(){FilterRegistrationBean<SecurityFilter> b=new FilterRegistrationBean<>();b.setFilter(new SecurityFilter());b.addUrlPatterns("/*");b.setOrder(Ordered.HIGHEST_PRECEDENCE+20);return b;}
}

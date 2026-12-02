package com.qst;

import org.mybatis.spring.annotation.MapperScan;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.transaction.annotation.EnableTransactionManagement;

@SpringBootApplication
@MapperScan("com.qst.mapper")
@EnableTransactionManagement
public class CrowdfundingApplication {
    public static void main(String[] args) {
        SpringApplication.run(CrowdfundingApplication.class, args);
    }

}

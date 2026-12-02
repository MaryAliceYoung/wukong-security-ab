package com.qst.controller;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.RequestMapping;

@Controller
public class ErrorController {
    @RequestMapping("/404.html")
    public String error404(){
        return "404";
    }
    @RequestMapping("/500.html")
    public String error500(){
        return "500";
    }
}

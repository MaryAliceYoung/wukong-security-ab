package com.qst.controller;

import com.github.pagehelper.PageInfo;
import com.qst.entity.User;
import com.qst.service.UserService;
import com.qst.util.Constants;
import com.qst.security.AuthService;
import org.springframework.dao.DuplicateKeyException;
import java.nio.file.*;
import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.servlet.ModelAndView;

import javax.annotation.Resource;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import java.io.File;
import java.io.IOException;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.UUID;

@Controller
@RequestMapping("/user")
public class UserController {
    @Resource
    private UserService userService;
    @Resource private AuthService auth;
    @org.springframework.beans.factory.annotation.Value("${security.session-seconds:900}") private int sessionSeconds;

/////////////////////////////////line 136////////////////////////////////////
    //退出
    @RequestMapping("/logout.html")
    public String logout(HttpSession session){
        session.invalidate();
        return "redirect:/user/login.html";
    }
    //查看用户详情
    @RequestMapping("/userView.html")
    public String getUserById(Long id,Model model){
        model.addAttribute("user0",userService.getUserById(id));
        return "userView";
    }

    //跳转首页
    @RequestMapping("/index.html")
    public String index(){
        return "index";
    }
    //删除用户
    @ResponseBody
    @RequestMapping("/deleteUser.html")
    public int deleteUser(Long id, Integer isDeleted){
        User target=userService.getUserById(id);
        return target!=null && Constants.NORMAL_USER.equals(target.getRole()) && (Integer.valueOf(0).equals(isDeleted)||Integer.valueOf(1).equals(isDeleted))?userService.enabledUser(id,isDeleted):0;
    }
    //跳转到修改页面
    @RequestMapping("/toUpdateUser.html")
    public String toUpdateUser(Long id, Model model){
        //根据id获取用户然后进行修改
        User user = userService.getUserById(id);
        model.addAttribute("user0",user);
        return "userUpdate";
    }
    // 修改普通用户，不接受前端传入的密码和角色
    @ResponseBody @PostMapping("/updateUser.html")
    public int updateUser(User user, @RequestParam(value="file",required=false) MultipartFile file) throws IOException {
        User old=userService.getUserById(user.getId());
        if(old==null || !Constants.NORMAL_USER.equals(old.getRole()) || !AuthService.validName(user.getLoginName()))return 0;
        user.setIsDeleted(old.getIsDeleted());user.setPicPath(file==null||file.isEmpty()?old.getPicPath():saveImage(file));
        try{return userService.updateUser(user);}catch(DuplicateKeyException e){return 0;}
    }
    private String saveImage(MultipartFile file)throws IOException{
        if(file==null||file.isEmpty())return null;
        if(file.getSize()>2*1024*1024)throw new IOException("图片过大");
        BufferedImage image=ImageIO.read(file.getInputStream());if(image==null||image.getWidth()>4096||image.getHeight()>4096)throw new IOException("图片无效");
        Path dir=Paths.get("uploads").toAbsolutePath();Files.createDirectories(dir);String name=UUID.randomUUID()+".png";ImageIO.write(image,"png",dir.resolve(name).toFile());return name;
    }
    //跳转到新增页面
    @RequestMapping("/toAddUser.html")
    public String toAddUser(){
        return "userAdd";
    }
    @ResponseBody @PostMapping("/addUser.html")
    public int addUser(User user,@RequestParam(value="file",required=false) MultipartFile file)throws IOException{
        return auth.register(user.getLoginName(),user.getUserPassword(),user.getPhone(),saveImage(file))==null?1:0;
    }
    @ResponseBody @PostMapping("/doLogin.html")
    public HashMap<String,Object> doLogin(@RequestParam String loginName,@RequestParam String userPassword,HttpServletRequest request){
        HashMap<String,Object> map=new HashMap<>();AuthService.Result result=auth.login(loginName,userPassword);
        if(result.error!=null){map.put("retcode","500");map.put("retmsg",result.error);return map;}
        HttpSession old=request.getSession(false);if(old!=null)old.invalidate();HttpSession session=request.getSession(true);session.setMaxInactiveInterval(sessionSeconds);session.setAttribute("user",result.user);session.setAttribute("authVersion",result.version);
        map.put("retcode","200");map.put("retmsg",result.expired?"口令已满90天，必须修改":"登录成功");map.put("next",result.expired?"user/changePassword.html":Constants.ADNIMISTRATOR.equals(result.user.getRole())?"user/index.html":"lab/messages");return map;
    }
    @GetMapping("/register.html") public String registerPage(){return "register";}
    @PostMapping("/register.html") public String register(@RequestParam String loginName,@RequestParam String userPassword,@RequestParam String confirmPassword,Model model){
        String error=userPassword.equals(confirmPassword)?auth.register(loginName,userPassword,null,null):"两次密码不一致";model.addAttribute("message",error==null?"注册成功，请登录":error);return "register";
    }
    @GetMapping("/changePassword.html") public String changePage(){return "changePassword";}
    @PostMapping("/changePassword.html") public String change(@RequestParam String oldPassword,@RequestParam String newPassword,@RequestParam String confirmPassword,HttpSession session,Model model){
        User u=(User)session.getAttribute("user");String error=newPassword.equals(confirmPassword)?auth.change(u.getId(),oldPassword,newPassword):"两次密码不一致";
        if(error==null){session.invalidate();return "redirect:/user/login.html";}model.addAttribute("message",error);return "changePassword";
    }
    //访问登录页面
    @RequestMapping("/login.html")
    public String toLogin(){
        return "login";
    }

    //获取所有用户
    @RequestMapping("/getUsers.html")
    public ModelAndView getUsers(@ModelAttribute("loginName") String loginName, Integer pageIndex, Integer pageSize, HttpSession session){
        if(pageIndex==null)pageIndex= Constants.PAGE_INDEX;
        if(pageSize==null)pageSize= Constants.PAGE_SIZE;
        User user = (User)session.getAttribute("user");

        PageInfo<User> info = userService.getAllUser(loginName,Constants.NORMAL_USER,pageIndex,pageSize);
        ModelAndView modelAndView = new ModelAndView();
        modelAndView.addObject("info",info);
        modelAndView.setViewName("userList");
        return modelAndView;
    }

}


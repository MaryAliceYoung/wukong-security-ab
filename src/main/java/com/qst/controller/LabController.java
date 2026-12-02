package com.qst.controller;
import com.qst.entity.User;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import javax.servlet.http.HttpSession;
import java.util.*;
@Controller @RequestMapping("/lab") public class LabController {
 private final JdbcTemplate db;public LabController(JdbcTemplate db){this.db=db;}
 @GetMapping("/messages") public String list(@RequestParam(defaultValue="") String q,Model model){
  model.addAttribute("q",q);model.addAttribute("messages",db.queryForList("SELECT author,content,created_at FROM security_message WHERE content LIKE CONCAT('%',?,'%') ORDER BY id DESC LIMIT 100",q));return "messages";
 }
 @PostMapping("/messages") public String post(@RequestParam String content,HttpSession session){
  if(content.trim().isEmpty()||content.length()>500)throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.BAD_REQUEST,"1-500 characters");
  User u=(User)session.getAttribute("user");db.update("INSERT INTO security_message(author,content,created_at) VALUES(?,?,NOW())",u.getLoginName(),content);return "redirect:/lab/messages";
 }
 @PostMapping("/echo") @ResponseBody public Map<String,Object> echo(@RequestBody Map<String,Object> body){return body;}
 @GetMapping("/session") @ResponseBody public Map<String,String> session(){return Collections.singletonMap("status","authenticated");}
}

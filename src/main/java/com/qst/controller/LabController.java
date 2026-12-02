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
  model.addAttribute("q",q);model.addAttribute("messages",db.queryForList("SELECT id,author,content,created_at FROM security_message WHERE content LIKE CONCAT('%',?,'%') ORDER BY id DESC LIMIT 100",q));return "messages";
 }
 @PostMapping("/messages") public String post(@RequestParam String content,HttpSession session){
  if(content.trim().isEmpty()||content.length()>500)throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.BAD_REQUEST,"1-500 characters");
  User u=(User)session.getAttribute("user");db.update("INSERT INTO security_message(author,content,created_at) VALUES(?,?,NOW())",u.getLoginName(),content);return "redirect:/lab/messages";
 }
 /** 删除留言：管理员可删除任意留言，普通用户只能删除自己的留言。 */
 @PostMapping("/messages/delete") public String delete(@RequestParam Long id,HttpSession session){
  User u=(User)session.getAttribute("user");
  if(u==null)throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.UNAUTHORIZED,"login required");
  boolean admin=u.getRole()!=null&&u.getRole()==1;
  int rows=admin
    ?db.update("DELETE FROM security_message WHERE id=?",id)
    :db.update("DELETE FROM security_message WHERE id=? AND author=?",id,u.getLoginName());
  if(rows==0)throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.FORBIDDEN,"not permitted");
  return "redirect:/lab/messages";
 }
 @PostMapping("/echo") @ResponseBody public Map<String,Object> echo(@RequestBody Map<String,Object> body){return body;}
 /** 返回当前会话的存活信息，便于验收时核对"15 分钟无操作自动退出"的实际生效值。 */
 @GetMapping("/session") @ResponseBody public Map<String,Object> session(HttpSession session){
  Map<String,Object> m=new LinkedHashMap<>();m.put("status","authenticated");
  m.put("maxInactiveInterval",session.getMaxInactiveInterval());
  m.put("serverTime",System.currentTimeMillis());return m;
 }
}

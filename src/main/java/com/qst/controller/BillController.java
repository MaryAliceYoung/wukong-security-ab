package com.qst.controller;

import com.github.pagehelper.PageInfo;
import com.qst.entity.Bill;
import com.qst.entity.User;
import com.qst.service.BillService;
import com.qst.service.UserService;
import com.qst.util.Constants;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.ModelAndView;

import javax.annotation.Resource;
import javax.servlet.http.HttpSession;
import java.util.Date;
import java.util.HashMap;

@Controller
@RequestMapping("/bill")
public class BillController {
    @Resource
    private BillService billService;
    //详情
    @RequestMapping("/billView.html/{id}")
    public String getBillById(@PathVariable("id") Long id,Model model){
        model.addAttribute("bill",billService.getBillById(id));
        return "billView";
    }

    //删除
    @ResponseBody
    @RequestMapping("/deleteBill.html")
    public int deleteBill(Long id){
        return billService.deleteBill(id);
    }

    //获取所有
    @RequestMapping("/getBills.html")
    public ModelAndView getBills(Integer pageIndex, Integer pageSize, HttpSession session){
        if(pageIndex==null)pageIndex= Constants.PAGE_INDEX;
        if(pageSize==null)pageSize= Constants.PAGE_SIZE;
        PageInfo<Bill> info = billService.getAllBills(pageIndex,pageSize);
        ModelAndView modelAndView = new ModelAndView();
        modelAndView.addObject("info",info);
        
        modelAndView.setViewName("billList");
        return modelAndView;
    }

}


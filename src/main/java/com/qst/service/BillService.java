package com.qst.service;

import com.github.pagehelper.PageInfo;
import com.qst.entity.Bill;
import com.qst.entity.User;

import java.util.List;

public interface BillService {
    // 获取所有用户
    // 获取所有用户
    PageInfo<Bill> getAllBills(Integer pageIndex, Integer pageSize);

    // 根据id进行查询
    Bill getBillById(Long id);

    // 删除账单
    int deleteBill(Long id);// 单个参数

}

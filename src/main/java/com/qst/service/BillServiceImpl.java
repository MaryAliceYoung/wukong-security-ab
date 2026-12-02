package com.qst.service;

import com.github.pagehelper.Page;
import com.github.pagehelper.PageHelper;
import com.github.pagehelper.PageInfo;
import com.qst.entity.Bill;
import com.qst.entity.User;
import com.qst.mapper.BillMapper;
import org.springframework.stereotype.Service;

import javax.annotation.Resource;
import java.util.List;

@Service("billService")
public class BillServiceImpl implements BillService {
    @Resource
    private BillMapper billMapper;

    @Override
    public PageInfo<Bill> getAllBills(Integer pageIndex, Integer pageSize) {
        Page<User> page = PageHelper.startPage(pageIndex,pageSize);
        //获取list集合
        List<Bill> list = billMapper.getAllBills();
        PageInfo<Bill> pageUtil = new PageInfo<Bill>(list);
        System.out.println("分页得到的数据是：" + pageUtil);
        return pageUtil;
    }

    @Override
    public Bill getBillById(Long id) {
        return billMapper.getBillById(id);
    }

    @Override
    public int deleteBill(Long id) {
        return billMapper.deleteBill(id);
    }
}

package com.qst.mapper;

import com.qst.entity.Bill;
import com.qst.entity.User;
import org.apache.ibatis.annotations.Param;

import java.util.List;

/**
 * 订单持久层操作接口
 * 
 * @author
 *
 */
public interface BillMapper {
	// 获取所有用户
	List<Bill> getAllBills();

	// 根据id进行查询
	 Bill getBillById(Long id);

	// 删除账单
	int deleteBill(Long id);// 单个参数

}

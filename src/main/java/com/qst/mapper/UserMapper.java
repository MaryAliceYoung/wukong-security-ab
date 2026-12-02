package com.qst.mapper;

import com.qst.entity.User;
import org.apache.ibatis.annotations.Param;

import java.util.List;

/**
 * 用户持久层操作接口
 * 
 * @author
 *
 */
public interface UserMapper {
	// 获取所有用户
	List<User> getAllUser(@Param("loginName") String loginName, @Param("role") Integer role);//用户名和角色

	// 修改
	int updateUser(User user);//真正的修改

	// 根据id进行查询
	User getUserById(Long id);
	
	// 新增 注册
	int saveUser(User user);

	// 删除用户
	int deleteUser(Long id);// 单个参数
	//逻辑删除
	int enabledUser(@Param("id") Long id, @Param("isDeleted") Integer isDeleted);

	// 登录
	User login(@Param("loginName") String loginName);

}

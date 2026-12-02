package com.qst.service;

import com.github.pagehelper.PageInfo;
import com.qst.entity.User;
import java.util.List;

public interface UserService {
    // 获取所有用户
    PageInfo<User> getAllUser(String loginName, Integer role, Integer pageIndex, Integer pageSize);//用户名和角色

    // 修改
    int updateUser(User user);//真正的修改

    // 根据id进行查询
    User getUserById(Long id);

    // 新增 注册
    int saveUser(User user);

    // 删除用户
    int deleteUser(Long id);// 单个参数
    //逻辑删除
    int enabledUser(Long id, Integer isDeleted);

    // 登录
    User login(String loginName);
}

package com.qst.service;

import com.github.pagehelper.Page;
import com.github.pagehelper.PageHelper;
import com.github.pagehelper.PageInfo;
import com.qst.entity.User;
import com.qst.mapper.UserMapper;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import javax.annotation.Resource;
import java.util.List;
@Service("userService")
@Transactional
public class UserServiceImpl implements UserService {
    @Resource
    private UserMapper userMapper;

    @Override
    public PageInfo<User> getAllUser(String loginName, Integer role, Integer pageIndex, Integer pageSize) {
        Page<User> page = PageHelper.startPage(pageIndex,pageSize);
        //获取list集合
        List<User> list = userMapper.getAllUser(loginName,role);
        PageInfo<User> pageUtil = new PageInfo<User>(list);
        
        return pageUtil;
    }

    @Override
    public int updateUser(User user) {
        return userMapper.updateUser(user);
    }

    @Override
    public User getUserById(Long id) {
        return userMapper.getUserById(id);
    }

    @Override
    public int saveUser(User user) {
        throw new UnsupportedOperationException("Use AuthService.register");
    }

    @Override
    public int deleteUser(Long id) {
        return userMapper.deleteUser(id);
    }

    @Override
    public int enabledUser(Long id, Integer isDeleted) {
        return userMapper.enabledUser(id,isDeleted);
    }

    @Override
    public User login(String loginName) {
        return userMapper.login(loginName);
    }
}

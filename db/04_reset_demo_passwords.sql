-- 实验演示账号口令重置脚本（仅本地实验环境使用）
-- 说明：初始化脚本中的历史用户口令为不可逆的 PBKDF2 散列，原文无法复原。
-- 本脚本为两个演示账号设置统一的、符合复杂度要求的实验口令，便于课堂演示与自动化验收。
-- 统一实验口令：Lab@Pass2026
-- 注意：口令以 PBKDF2-HMAC-SHA256 / 600000 次迭代 / 16 字节随机盐 的形式存储，数据库中不保存明文。
USE crowdfunding;

UPDATE `user` SET userPassword='pbkdf2$600000$dGt0uAG8wb/C4Zg2KhelrQ==$4M/HjzOCpWckEyPU5c6sN0RkvvRHqSmWpYv3D+84/mI=', password_changed_at=UNIX_TIMESTAMP(NOW())*1000 WHERE loginName='Tom';
UPDATE `user` SET userPassword='pbkdf2$600000$pKKY0rJv1JMEN6bvps2Zrg==$s6EkRGgB6s3abqbzzaaC1g5TBQ6yizthk7wYPD3EE/8=', password_changed_at=UNIX_TIMESTAMP(NOW())*1000 WHERE loginName='wb';

-- 演示 90 天强制改口令：把 wb 的口令修改时间回拨 91 天
UPDATE `user` SET password_changed_at=(UNIX_TIMESTAMP(NOW())-91*24*60*60)*1000 WHERE loginName='wb';

-- 校验（仅输出散列前缀，不输出明文口令）
SELECT loginName, LEFT(userPassword, 22) AS hash_prefix, FROM_UNIXTIME(password_changed_at/1000) AS password_changed_at FROM `user` WHERE loginName IN ('Tom','wb');

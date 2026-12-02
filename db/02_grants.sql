-- Execute as a DBA on the local experiment database. Change demo password before non-local use.
-- 最小权限账号：应用运行账号仅拥有业务所需的 SELECT/INSERT/UPDATE/DELETE，
-- 不授予 DROP / ALTER / CREATE / GRANT 等 DDL 与授权权限，也没有任何全局权限。
-- 下面的口令是"本地实验库专用演示口令"（仅存在于本机自建实验库，不含任何真实数据），
-- 非实验环境部署前必须先修改；本文件不包含真实凭据或个人数据库口令。
CREATE USER IF NOT EXISTS 'crowdfunding_app'@'localhost' IDENTIFIED BY 'LabDb@2026!';
-- For a previously existing account, review SHOW GRANTS first; use a dedicated new account.
GRANT SELECT, INSERT, UPDATE ON crowdfunding.user TO 'crowdfunding_app'@'localhost';
GRANT SELECT, DELETE ON crowdfunding.bill TO 'crowdfunding_app'@'localhost';
GRANT SELECT ON crowdfunding.goods TO 'crowdfunding_app'@'localhost';
GRANT SELECT, INSERT, DELETE ON crowdfunding.security_message TO 'crowdfunding_app'@'localhost';
GRANT SELECT, INSERT ON crowdfunding.security_audit_log TO 'crowdfunding_app'@'localhost';
-- 最小权限校验用：应用账号不得执行 DROP/ALTER/CREATE/GRANT
SHOW GRANTS FOR 'crowdfunding_app'@'localhost';

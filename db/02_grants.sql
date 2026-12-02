-- Execute as a DBA on the local experiment database. Change demo password before non-local use.
-- 最小权限账号：应用运行账号仅拥有业务所需的 SELECT/INSERT/UPDATE/DELETE，
-- 不授予 DROP / ALTER / CREATE / GRANT 等 DDL 与授权权限，也没有任何全局权限。
CREATE USER IF NOT EXISTS 'crowdfunding_app'@'localhost' IDENTIFIED BY 'LabDb@2026!';
-- For a previously existing account, review SHOW GRANTS first; use a dedicated new account.
GRANT SELECT, INSERT, UPDATE ON crowdfunding.user TO 'crowdfunding_app'@'localhost';
GRANT SELECT, DELETE ON crowdfunding.bill TO 'crowdfunding_app'@'localhost';
GRANT SELECT ON crowdfunding.goods TO 'crowdfunding_app'@'localhost';
GRANT SELECT, INSERT, DELETE ON crowdfunding.security_message TO 'crowdfunding_app'@'localhost';
GRANT SELECT, INSERT ON crowdfunding.security_audit_log TO 'crowdfunding_app'@'localhost';
-- 最小权限校验用：应用账号不得执行 DROP/ALTER/CREATE/GRANT
SHOW GRANTS FOR 'crowdfunding_app'@'localhost';

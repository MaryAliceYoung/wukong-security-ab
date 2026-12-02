-- Execute as a DBA on the local experiment database. Change demo password before non-local use.
CREATE USER IF NOT EXISTS 'crowdfunding_app'@'localhost' IDENTIFIED BY 'LabDb@2026!';
-- For a previously existing account, review SHOW GRANTS first; use a dedicated new account.
GRANT SELECT, INSERT, UPDATE ON crowdfunding.user TO 'crowdfunding_app'@'localhost';
GRANT SELECT, DELETE ON crowdfunding.bill TO 'crowdfunding_app'@'localhost';
GRANT SELECT ON crowdfunding.goods TO 'crowdfunding_app'@'localhost';
GRANT SELECT, INSERT ON crowdfunding.security_message TO 'crowdfunding_app'@'localhost';
SHOW GRANTS FOR 'crowdfunding_app'@'localhost';

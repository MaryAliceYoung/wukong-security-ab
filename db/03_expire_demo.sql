-- Only for the isolated lab; use wb to show compulsory password change.
USE crowdfunding;
UPDATE user SET password_changed_at=(UNIX_TIMESTAMP(NOW())-91*24*60*60)*1000 WHERE loginName='wb';

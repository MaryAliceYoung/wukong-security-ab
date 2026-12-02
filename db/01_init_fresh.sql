-- WARNING: fresh isolated lab database only; DROPS existing tables. Back up first.
/*
SQLyog v10.2 
MySQL - 5.5.37 : Database - crowdfunding
*********************************************************************
*/


/*!40101 SET NAMES utf8 */;

/*!40101 SET SQL_MODE=''*/;

/*!40014 SET @OLD_UNIQUE_CHECKS=@@UNIQUE_CHECKS, UNIQUE_CHECKS=0 */;
/*!40014 SET @OLD_FOREIGN_KEY_CHECKS=@@FOREIGN_KEY_CHECKS, FOREIGN_KEY_CHECKS=0 */;
/*!40101 SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO' */;
/*!40111 SET @OLD_SQL_NOTES=@@SQL_NOTES, SQL_NOTES=0 */;
CREATE DATABASE /*!32312 IF NOT EXISTS*/`crowdfunding` /*!40100 DEFAULT CHARACTER SET utf8 */;

USE `crowdfunding`;

/*Table structure for table `bill` */

DROP TABLE IF EXISTS `bill`;

CREATE TABLE `bill` (
  `id` bigint(11) NOT NULL AUTO_INCREMENT COMMENT '主键',
  `billCode` varchar(20) DEFAULT NULL COMMENT '编号',
  `goodsId` bigint(11) DEFAULT NULL COMMENT '商品',
  `userId` bigint(11) DEFAULT NULL COMMENT '用户',
  `accounts` int(11) DEFAULT NULL COMMENT '数量',
  `totalPrice` double DEFAULT NULL COMMENT '总金额',
  `description` varchar(500) DEFAULT NULL COMMENT '描述',
  `state` int(11) DEFAULT NULL COMMENT '1:待支付；2：待发货；3：已发货；4：退回',
  `createtime` datetime DEFAULT NULL COMMENT '创建时间',
  PRIMARY KEY (`id`)
) ENGINE=InnoDB AUTO_INCREMENT=5 DEFAULT CHARSET=utf8 COMMENT='订单表';

/*Data for the table `bill` */

insert  into `bill`(`id`,`billCode`,`goodsId`,`userId`,`accounts`,`totalPrice`,`description`,`state`,`createtime`) values (1,'CF001',1,2,2,600,NULL,2,'2021-05-11 06:03:10'),(2,'CF002',2,2,1,50000,NULL,1,'2021-05-12 09:01:08'),(3,'CF003',3,3,1,3000,NULL,4,'2021-05-11 21:18:40');

/*Table structure for table `funding` */

DROP TABLE IF EXISTS `funding`;

CREATE TABLE `funding` (
  `id` bigint(11) NOT NULL AUTO_INCREMENT COMMENT '主键',
  `goodsId` bigint(11) DEFAULT NULL COMMENT '商品',
  `userId` bigint(11) DEFAULT NULL COMMENT '众筹发起人',
  `descMoney` double DEFAULT NULL COMMENT '预期金额',
  `currentMoney` double DEFAULT NULL COMMENT '当前实际金额',
  `deadline` datetime DEFAULT NULL COMMENT '截止日期',
  `picPath` varchar(100) DEFAULT NULL COMMENT '图片',
  `description` varchar(500) DEFAULT NULL COMMENT '简介',
  `state` varchar(50) DEFAULT NULL COMMENT '状态：1.众筹中；2.众筹成功；3.众筹失败',
  `createTime` datetime DEFAULT NULL COMMENT '创建日期',
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8 COMMENT='众筹表';

/*Data for the table `funding` */

/*Table structure for table `goods` */

DROP TABLE IF EXISTS `goods`;

CREATE TABLE `goods` (
  `id` bigint(11) NOT NULL AUTO_INCREMENT COMMENT '主键',
  `goodsName` varchar(50) DEFAULT NULL COMMENT '商品名称',
  `fundPrice` double DEFAULT NULL COMMENT '众筹价格',
  `truePrice` double DEFAULT NULL COMMENT '实际（回报）价格',
  `description` varchar(500) DEFAULT NULL COMMENT '描述',
  `picPath` varchar(100) DEFAULT NULL COMMENT '图片',
  `isDeleted` int(11) DEFAULT NULL COMMENT '逻辑删除：1：删除；0：正常使用',
  `createtime` datetime DEFAULT NULL COMMENT '创建时间',
  PRIMARY KEY (`id`)
) ENGINE=InnoDB AUTO_INCREMENT=4 DEFAULT CHARSET=utf8 COMMENT='商品表';

/*Data for the table `goods` */

insert  into `goods`(`id`,`goodsName`,`fundPrice`,`truePrice`,`description`,`picPath`,`isDeleted`,`createtime`) values (1,'智能电蚊香',300,500,NULL,NULL,0,'2021-05-11 06:02:18'),(2,'飞行汽车',50000,100000,NULL,NULL,0,'2021-05-13 06:03:59'),(3,'王多鱼的洗澡机',3000,5000,NULL,NULL,0,'2021-05-02 21:18:16');

/*Table structure for table `user` */

DROP TABLE IF EXISTS `user`;

CREATE TABLE `user` (
  `id` bigint(11) NOT NULL AUTO_INCREMENT COMMENT '主键',
  `loginName` varchar(50) NOT NULL COMMENT '登录名',
  `userPassword` varchar(255) NOT NULL COMMENT '密码',
  `phone` varchar(50) DEFAULT NULL COMMENT '电话',
  `isDeleted` int(11) DEFAULT NULL COMMENT '逻辑删除：1：删除；0：正常使用',
  `role` int(11) DEFAULT NULL COMMENT '主键',
  `picPath` varchar(100) DEFAULT NULL COMMENT '图片',
  `createtime` datetime DEFAULT NULL COMMENT '创建时间',
  `password_changed_at` BIGINT NOT NULL DEFAULT 0,
  `failed_attempts` INT NOT NULL DEFAULT 0,
  `locked_until` BIGINT NOT NULL DEFAULT 0,
  `auth_version` BIGINT NOT NULL DEFAULT 0,
  UNIQUE KEY `uk_user_login` (`loginName`),
  PRIMARY KEY (`id`)
) ENGINE=InnoDB AUTO_INCREMENT=11 DEFAULT CHARSET=utf8 COMMENT='用户表';

/*Data for the table `user` */

insert  into `user`(`id`,`loginName`,`userPassword`,`phone`,`isDeleted`,`role`,`picPath`,`createtime`) values (1,'Tom','pbkdf2$600000$hEYapJAjJc/X/fzCbqmFfQ==$Q//Q3I+6TCLu2cOIyUKZsGu1i2n6McEFv2fcQeMbegQ=','18888888888',0,1,'4d2c0ce6ea5042fbbf0b0cb3bf0fe957.jpg','2021-05-12 22:26:32'),(2,'wb','pbkdf2$600000$pJ8eeM1Ef0z0dmXQ81OcNA==$I90j9CMX/u5sMvpEOn36rGguV/WiJF4IgJm7fBJ/d0w=','19999999999',0,2,'4d2c0ce6ea5042fbbf0b0cb3bf0fe957.jpg','2021-05-10 23:30:17'),(3,'张三','pbkdf2$600000$8JQpVzlDwAk9J9cvc+Ipow==$9B4GqOPGWqm9J6qODRRhxXVU65VFfhQ9AzlOEp6L0sQ=','13387676763',0,1,'9152fcb6787d43449321e379f9642467.jpg','2021-05-11 05:50:55'),(4,'王五123','pbkdf2$600000$kqNFSnTlKOJHNDlaBceJDw==$PgzKKyMYusH3nRcOorMtWV9zibebHd9Ci+3HbOrvuxc=','13689674535',0,2,'28cef22a36c6454e8d7156ad8a77d34a.jpg','2021-05-14 05:52:14'),(5,'aaa','pbkdf2$600000$3Mlx09EjGeIvVjIGYQPjNQ==$HnJ6qkihBlXKmPefTq9UqCOjS+hxkUPoEUsQlFaRvVk=','13387676763',0,2,'f2056ae0a8b24d99a36c8a6986f4432b.jpg','2021-05-14 16:30:52'),(6,'bbb','pbkdf2$600000$VxBYMx0fZ8T1zwA8auJLaA==$vdbD6IBgQXaipHgrF2LZe8XohzmqtXOn6zdsM4u3gzY=','1583233515',0,2,'4c382abf2f55484cad4c730e8ae9b230.jpg','2021-05-14 16:32:15'),(7,'dd','pbkdf2$600000$tma9KylyvUir9Z076xjgow==$3K5bzNGwSe1LrlyrldMbT8PLz1CVybTF43deOUqrsc0=','13387676763',0,2,'56a4f0d90abd48e4889dbad25e77eb1c.jpg','2021-05-14 17:09:13'),(8,'ddd','pbkdf2$600000$jOyIqbo86A6lD2WvFzImWg==$sbukvvmGu4RLyVETl/BuMixgHYMuT5gUYnDVvKJGJr8=','13689674534',0,2,'de16e90b6eca4d90936e64c14f1ecc58.jpg','2021-05-14 17:09:50'),(9,'aiguotou','pbkdf2$600000$BIJWyuMNvacYvLgCM8JCpA==$hEJt+gsXrR+ggsWy/zaaNznK1yXW7kPfSmSc419eRws=','13387676763',0,2,'a54ee506d7cf4cdbb22a7c2823308f69.jpg','2021-05-14 17:28:36'),(10,'yyy','pbkdf2$600000$0oETy8/UCeQUeaMkhhiqCw==$Z15SI4ZyLqUxfKrWNE4GSU/Z97w1MSlqarg5yxM5ICY=','13367890900',0,2,'4f36b2748ae547ec9b9e09d1733f8eef.jpg','2021-05-14 21:26:12');

/*Table structure for table `user_fund` */

DROP TABLE IF EXISTS `user_fund`;

CREATE TABLE `user_fund` (
  `id` bigint(11) NOT NULL AUTO_INCREMENT COMMENT '主键',
  `userId` bigint(11) DEFAULT NULL COMMENT '用户',
  `fundId` bigint(11) DEFAULT NULL COMMENT '众筹',
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8 COMMENT='多对多，用户众筹关系表';

/*Data for the table `user_fund` */

/*!40101 SET SQL_MODE=@OLD_SQL_MODE */;
/*!40014 SET FOREIGN_KEY_CHECKS=@OLD_FOREIGN_KEY_CHECKS */;
/*!40014 SET UNIQUE_CHECKS=@OLD_UNIQUE_CHECKS */;
/*!40111 SET SQL_NOTES=@OLD_SQL_NOTES */;

UPDATE `user` SET password_changed_at=UNIX_TIMESTAMP(NOW())*1000;
DROP TABLE IF EXISTS security_message;
CREATE TABLE security_message(id BIGINT PRIMARY KEY AUTO_INCREMENT,author VARCHAR(50) NOT NULL,content VARCHAR(500) NOT NULL,created_at DATETIME NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
INSERT INTO security_message(author,content,created_at) VALUES ('实验预置数据','<svg onload=alert(1)>',NOW()),('实验预置数据','&#97;&#108;&#101;&#114;&#116;&#40;&#49;&#41;',NOW());

-- ============ B组-3 安全审计日志表（攻击行为留痕，持久化保存）============
DROP TABLE IF EXISTS security_audit_log;
CREATE TABLE security_audit_log(
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  trace_id VARCHAR(64) NOT NULL,
  event_time DATETIME NOT NULL,
  ip VARCHAR(64) NOT NULL,
  uri VARCHAR(300) NOT NULL,
  method VARCHAR(16) NOT NULL,
  attack_type VARCHAR(64) NOT NULL,
  channel VARCHAR(32) NOT NULL,
  signature VARCHAR(128) DEFAULT NULL,
  action VARCHAR(32) NOT NULL,
  status INT NOT NULL,
  KEY idx_event_time(event_time),
  KEY idx_attack_type(attack_type),
  KEY idx_ip(ip)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='安全攻击行为审计日志';

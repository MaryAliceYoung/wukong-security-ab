package com.qst.entity;

import lombok.Data;
import org.springframework.format.annotation.DateTimeFormat;

import java.io.Serializable;
import java.util.Date;

@Data
public class Bill implements Serializable {
    private Long id;
    private String billCode;
    private Long goodsId;
    private Long userId;
    private Integer accounts;
    private Double totalPrice;
    private String description;
    private Integer state;
    @DateTimeFormat(pattern = "yyyy-MM-dd")
    private Date createtime;
    private String goodsName;
    private String userName;
}

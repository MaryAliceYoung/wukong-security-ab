package com.qst.entity;

import lombok.Data;
import org.springframework.format.annotation.DateTimeFormat;

import java.io.Serializable;
import java.util.Date;

@Data
public class Funding implements Serializable {
    private Long id;
    private Long goodsId;
    private Long userId;
    private Double descMoney;
    private Double currentMoney;
    private Date deadline;
    private String picPath;
    private String description;
    private Integer state;
    @DateTimeFormat(pattern = "yyyy-MM-dd")
    private Date createtime;
}

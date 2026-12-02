package com.qst.entity;

import lombok.Data;
import org.springframework.format.annotation.DateTimeFormat;

import java.io.Serializable;
import java.util.Date;

@Data
public class Goods implements Serializable {
    private Long id;
    private String goodsName;
    private Double fundPrice;
    private Double truePrice;
    private String description;
    private String picPath;
    private Integer isDeleted;
    @DateTimeFormat(pattern = "yyyy-MM-dd")
    private Date createtime;
}

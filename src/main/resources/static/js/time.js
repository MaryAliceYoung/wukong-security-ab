/**
 * Created by zxy on 2020/11/27.
 */

changeTime();
var interval=window.setInterval(changeTime,1000);
//changTime如何进行
function changeTime() {
    var date=new Date();
    var div=document.getElementById("time");
    //更改时间的格式
    var dateStr=addZero(date.getFullYear())+"年"+addZero(date.getMonth()+1)+"月"+addZero(date.getDate())+"日";
    dateStr+=" "+addZero(date.getHours())+":"+addZero(date.getMinutes())+":"+addZero(date.getSeconds());
    dateStr+=" "+changeWeek(date.getDay());
    div.innerHTML=dateStr;
}
//如果小于10，需要在前面零0
function addZero(val){
    if(val<10){
        val="0"+val;
    }
    return val;
}

//修改星期
function changeWeek(week) {
    switch(week){
        case 0:
            week="星期日";
            break;
        case 1:
            week="星期一";
            break;
        case 2:
            week="星期二";
            break;
        case 3:
            week="星期三";
            break;
        case 4:
            week="星期四";
            break;
        case 5:
            week="星期五";
            break;
        case 6:
            week="星期六";
            break;
    }
    return week;
}

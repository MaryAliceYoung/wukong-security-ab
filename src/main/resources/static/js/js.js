/**
 * Created by zxy on 2020/11/27.
 */

//提高用户体验，在页面进行加载时，需要文本框、文本域提交数据的，会自动获取焦点
$(function(){
	$("textarea:eq(0)").focus();
	$(":text:eq(0)").focus();
});

/*//用户管理页面的弹出框点击确认按钮进行删除操作

$(function () {
    $('.removeUser').click(function () {
        $('.zhezhao').css('display', 'block');
        $('#removeUse').fadeIn();
    });
});


//用户管理页面的弹出框点击确认按钮进行取消操作
$(function () {
    $('#no').click(function () {
        $('.zhezhao').css('display', 'none');
        $('#removeUse').fadeOut();
    });
});
*/
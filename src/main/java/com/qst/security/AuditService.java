package com.qst.security;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

import java.util.UUID;

/**
 * 攻击行为审计留痕（B 组第 3 项）。
 *
 * 双写：文件（logs/security-audit.log）+ 数据库表 security_audit_log，便于集中检查与取证。
 * 落库字段一律为净化后的元数据，绝不写入明文口令、完整 Cookie 或 SessionId。
 */
@Service
public class AuditService {
    private static final Logger AUDIT = LoggerFactory.getLogger("SECURITY_AUDIT");
    private final JdbcTemplate db;

    public AuditService(JdbcTemplate db) {
        this.db = db;
    }

    /**
     * @param attackType 攻击大类，如 SQL_INJECTION / XSS
     * @param channel    输入通道，如 QUERY / PARAM / COOKIE / JSON / BODY / PATH / MULTIPART
     * @param signature  攻击特征，如 SQL_INJECTION/UNION_SELECT（不含载荷原文）
     * @param uri        已净化的请求路径
     * @param method     请求方法
     * @param ip         请求来源 IP
     * @param status     处置结果状态码
     */
    public void record(String attackType, String channel, String signature, String uri, String method, String ip, int status) {
        String traceId = UUID.randomUUID().toString();
        String safeSignature = signature == null ? attackType : signature;
        AUDIT.warn("trace={} event={} channel={} signature={} method={} path={} ip={} action=BLOCK status={}",
                traceId, attackType, channel, safeSignature, method, uri, ip, status);
        try {
            db.update("INSERT INTO security_audit_log(trace_id,event_time,ip,uri,method,attack_type,channel,signature,action,status) "
                            + "VALUES(?,NOW(),?,?,?,?,?,?,?,?)",
                    traceId, ip, uri, method, attackType, channel, safeSignature, "BLOCK", status);
        } catch (Exception e) {
            // 审计落库失败不能影响正常业务响应，失败时以 WARN 记录在文件日志中
            AUDIT.warn("trace={} event={} channel={} signature={} method={} path={} ip={} action=BLOCK status={} audit_db=FAIL",
                    traceId, attackType, channel, safeSignature, method, uri, ip, status);
        }
    }
}

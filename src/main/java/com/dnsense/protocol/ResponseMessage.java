package com.dnsense.protocol;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

@JsonIgnoreProperties(ignoreUnknown = true)
public class ResponseMessage {
    private String messageType = "RESPONSE";
    private String requestId;
    private String status;
    private String errorCode;
    private String errorMessage;
    private String domain;
    private String recordType;
    private List<DnsRecordInfo> records = new ArrayList<>();
    private String cacheStatus;
    private String securityDecision;
    private String upstreamResolver;
    private long processingTimeMs;
    private Map<String, Object> data = new HashMap<>();

    public ResponseMessage() {}

    public static ResponseMessage error(String requestId, String status, String errorCode, String errorMessage) {
        ResponseMessage msg = new ResponseMessage();
        msg.setRequestId(requestId != null ? requestId : "UNKNOWN");
        msg.setStatus(status);
        msg.setErrorCode(errorCode);
        msg.setErrorMessage(errorMessage);
        return msg;
    }

    public String getMessageType() { return messageType; }
    public void setMessageType(String messageType) { this.messageType = messageType; }
    public String getRequestId() { return requestId; }
    public void setRequestId(String requestId) { this.requestId = requestId; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public String getErrorCode() { return errorCode; }
    public void setErrorCode(String errorCode) { this.errorCode = errorCode; }
    public String getErrorMessage() { return errorMessage; }
    public void setErrorMessage(String errorMessage) { this.errorMessage = errorMessage; }
    public String getDomain() { return domain; }
    public void setDomain(String domain) { this.domain = domain; }
    public String getRecordType() { return recordType; }
    public void setRecordType(String recordType) { this.recordType = recordType; }
    public List<DnsRecordInfo> getRecords() { return records; }
    public void setRecords(List<DnsRecordInfo> records) { this.records = records; }
    public String getCacheStatus() { return cacheStatus; }
    public void setCacheStatus(String cacheStatus) { this.cacheStatus = cacheStatus; }
    public String getSecurityDecision() { return securityDecision; }
    public void setSecurityDecision(String securityDecision) { this.securityDecision = securityDecision; }
    public String getUpstreamResolver() { return upstreamResolver; }
    public void setUpstreamResolver(String upstreamResolver) { this.upstreamResolver = upstreamResolver; }
    public long getProcessingTimeMs() { return processingTimeMs; }
    public void setProcessingTimeMs(long processingTimeMs) { this.processingTimeMs = processingTimeMs; }
    public Map<String, Object> getData() { return data; }
    public void setData(Map<String, Object> data) { this.data = data; }
}

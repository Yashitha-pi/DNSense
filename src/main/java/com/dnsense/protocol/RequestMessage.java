package com.dnsense.protocol;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import java.util.HashMap;
import java.util.Map;

@JsonIgnoreProperties(ignoreUnknown = true)
public class RequestMessage {
    private String requestId;
    private String command;
    private String domain;
    private String recordType;
    private Map<String, Object> payload = new HashMap<>();

    public RequestMessage() {}

    public RequestMessage(String requestId, String command, String domain, String recordType) {
        this.requestId = requestId;
        this.command = command;
        this.domain = domain;
        this.recordType = recordType;
    }

    public String getRequestId() { return requestId; }
    public void setRequestId(String requestId) { this.requestId = requestId; }
    public String getCommand() { return command; }
    public void setCommand(String command) { this.command = command; }
    public String getDomain() { return domain; }
    public void setDomain(String domain) { this.domain = domain; }
    public String getRecordType() { return recordType; }
    public void setRecordType(String recordType) { this.recordType = recordType; }
    public Map<String, Object> getPayload() { return payload; }
    public void setPayload(Map<String, Object> payload) { this.payload = payload; }
}

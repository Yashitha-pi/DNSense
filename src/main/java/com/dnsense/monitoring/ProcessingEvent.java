package com.dnsense.monitoring;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

public class ProcessingEvent {
    private String messageType = "EVENT";
    private String requestId;
    private int stageOrder;
    private String stage;
    private String status;
    private String timestamp;
    private String startTime;
    private String endTime;
    private long durationMs;
    private String message;
    private Map<String, Object> details = new LinkedHashMap<>();

    public ProcessingEvent() {}

    public ProcessingEvent(String requestId, int stageOrder, String stage, String status,
                           String startTime, String endTime, long durationMs,
                           String message, Map<String, Object> details) {
        this.requestId = requestId;
        this.stageOrder = stageOrder;
        this.stage = stage;
        this.status = status;
        this.timestamp = endTime != null ? endTime : Instant.now().toString();
        this.startTime = startTime;
        this.endTime = endTime;
        this.durationMs = durationMs;
        this.message = message;
        if (details != null) {
            this.details.putAll(details);
        }
    }

    public String getMessageType() { return messageType; }
    public void setMessageType(String messageType) { this.messageType = messageType; }
    public String getRequestId() { return requestId; }
    public void setRequestId(String requestId) { this.requestId = requestId; }
    public int getStageOrder() { return stageOrder; }
    public void setStageOrder(int stageOrder) { this.stageOrder = stageOrder; }
    public String getStage() { return stage; }
    public void setStage(String stage) { this.stage = stage; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public String getTimestamp() { return timestamp; }
    public void setTimestamp(String timestamp) { this.timestamp = timestamp; }
    public String getStartTime() { return startTime; }
    public void setStartTime(String startTime) { this.startTime = startTime; }
    public String getEndTime() { return endTime; }
    public void setEndTime(String endTime) { this.endTime = endTime; }
    public long getDurationMs() { return durationMs; }
    public void setDurationMs(long durationMs) { this.durationMs = durationMs; }
    public String getMessage() { return message; }
    public void setMessage(String message) { this.message = message; }
    public Map<String, Object> getDetails() { return details; }
    public void setDetails(Map<String, Object> details) { this.details = details; }
}

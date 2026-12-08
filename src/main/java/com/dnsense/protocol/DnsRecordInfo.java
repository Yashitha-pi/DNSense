package com.dnsense.protocol;

public class DnsRecordInfo {
    private String name;
    private String type;
    private String address;
    private long ttl;

    public DnsRecordInfo() {}

    public DnsRecordInfo(String name, String type, String address, long ttl) {
        this.name = name;
        this.type = type;
        this.address = address;
        this.ttl = ttl;
    }

    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getType() { return type; }
    public void setType(String type) { this.type = type; }
    public String getAddress() { return address; }
    public void setAddress(String address) { this.address = address; }
    public long getTtl() { return ttl; }
    public void setTtl(long ttl) { this.ttl = ttl; }
}

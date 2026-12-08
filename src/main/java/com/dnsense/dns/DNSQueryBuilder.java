package com.dnsense.dns;

import org.xbill.DNS.DClass;
import org.xbill.DNS.Flags;
import org.xbill.DNS.Header;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.Record;
import org.xbill.DNS.Section;
import org.xbill.DNS.Type;

import java.security.SecureRandom;

public class DNSQueryBuilder {
    private static final SecureRandom RANDOM = new SecureRandom();

    public record BuiltQuery(int transactionId, byte[] wireBytes, String fqdn, int dnsType) {}

    public BuiltQuery buildQuery(String normalizedDomain, String recordTypeStr) throws Exception {
        String fqdn = normalizedDomain.endsWith(".") ? normalizedDomain : normalizedDomain + ".";
        Name name = Name.fromString(fqdn);

        int dnsType = switch (recordTypeStr.toUpperCase()) {
            case "A" -> Type.A;
            case "AAAA" -> Type.AAAA;
            default -> throw new IllegalArgumentException("Unsupported DNS record type: " + recordTypeStr);
        };

        int txId = RANDOM.nextInt(0xFFFF) + 1;
        Message query = new Message();
        Header header = query.getHeader();
        header.setID(txId);
        header.setFlag(Flags.RD);

        Record question = Record.newRecord(name, dnsType, DClass.IN);
        query.addRecord(question, Section.QUESTION);

        return new BuiltQuery(txId, query.toWire(), fqdn, dnsType);
    }
}

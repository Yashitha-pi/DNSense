package com.dnsense.dns;

import com.dnsense.protocol.DnsRecordInfo;
import org.xbill.DNS.AAAARecord;
import org.xbill.DNS.ARecord;
import org.xbill.DNS.Flags;
import org.xbill.DNS.Message;
import org.xbill.DNS.Rcode;
import org.xbill.DNS.Record;
import org.xbill.DNS.Section;
import org.xbill.DNS.Type;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

public class DNSResponseParser {

    public record ParsedResponse(
            int transactionId,
            int rcode,
            String rcodeName,
            List<DnsRecordInfo> records,
            long minTtlSeconds
    ) {}

    public ParsedResponse parseAndValidate(byte[] rawPacket, int length, int expectedTxId, String expectedFqdn, int expectedType) throws IOException {
        byte[] packetSlice = new byte[length];
        System.arraycopy(rawPacket, 0, packetSlice, 0, length);

        Message response = new Message(packetSlice);
        int actualTxId = response.getHeader().getID();
        if (actualTxId != expectedTxId) {
            throw new IOException("DNS Transaction ID mismatch: expected " + expectedTxId + " but got " + actualTxId);
        }
        if (!response.getHeader().getFlag(Flags.QR)) {
            throw new IOException("Invalid DNS packet: QR flag indicates query rather than response");
        }

        Record question = response.getQuestion();
        if (question != null && !question.getName().toString().equalsIgnoreCase(expectedFqdn)) {
            throw new IOException("DNS Question mismatch: expected " + expectedFqdn + " but got " + question.getName());
        }

        int rcode = response.getHeader().getRcode();
        String rcodeName = Rcode.string(rcode);

        List<DnsRecordInfo> extracted = new ArrayList<>();
        long minTtl = Long.MAX_VALUE;

        for (Record ans : response.getSection(Section.ANSWER)) {
            if (ans.getType() == expectedType) {
                String address = null;
                if (ans instanceof ARecord aRec) {
                    address = aRec.getAddress().getHostAddress();
                } else if (ans instanceof AAAARecord aaaaRec) {
                    address = aaaaRec.getAddress().getHostAddress();
                }
                if (address != null) {
                    long ttl = ans.getTTL();
                    minTtl = Math.min(minTtl, ttl);
                    extracted.add(new DnsRecordInfo(
                            ans.getName().toString(true),
                            Type.string(ans.getType()),
                            address,
                            ttl
                    ));
                }
            }
        }

        if (minTtl == Long.MAX_VALUE) {
            minTtl = 0;
        }

        return new ParsedResponse(actualTxId, rcode, rcodeName, extracted, minTtl);
    }
}

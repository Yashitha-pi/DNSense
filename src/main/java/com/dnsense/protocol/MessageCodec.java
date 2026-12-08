package com.dnsense.protocol;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;

public class MessageCodec {
    private static final ObjectMapper MAPPER = new ObjectMapper()
            .registerModule(new JavaTimeModule());

    public static String encode(Object obj) throws JsonProcessingException {
        return MAPPER.writeValueAsString(obj) + "\n";
    }

    public static void writeFramedMessage(OutputStream out, Object obj) throws IOException {
        byte[] bytes = encode(obj).getBytes(StandardCharsets.UTF_8);
        synchronized (out) {
            out.write(bytes);
            out.flush();
        }
    }

    public static String readLineBounded(InputStream in, int maxBytes) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream(256);
        int b;
        while ((b = in.read()) != -1) {
            if (b == '\n') {
                return buffer.toString(StandardCharsets.UTF_8).trim();
            }
            if (b != '\r') {
                if (buffer.size() >= maxBytes) {
                    throw new IOException("Message exceeded maximum allowed frame size of " + maxBytes + " bytes");
                }
                buffer.write(b);
            }
        }
        if (buffer.size() == 0) {
            return null;
        }
        throw new IOException("Unexpected EOF before newline frame delimiter");
    }

    public static RequestMessage decodeRequest(String json) throws JsonProcessingException {
        return MAPPER.readValue(json, RequestMessage.class);
    }

    public static ResponseMessage decodeResponse(String json) throws JsonProcessingException {
        return MAPPER.readValue(json, ResponseMessage.class);
    }

    public static <T> T treeToValue(Object node, Class<T> clazz) {
        return MAPPER.convertValue(node, clazz);
    }
}

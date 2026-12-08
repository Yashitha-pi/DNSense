package com.dnsense.security;

import java.net.IDN;
import java.util.Locale;
import java.util.regex.Pattern;

public final class DomainValidator {
    private static final Pattern LABEL_PATTERN = Pattern.compile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$");

    private DomainValidator() {}

    public static String normalize(String rawDomain) {
        if (rawDomain == null) {
            return "";
        }
        String trimmed = rawDomain.trim().toLowerCase(Locale.ROOT);
        while (trimmed.endsWith(".")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        try {
            return IDN.toASCII(trimmed);
        } catch (IllegalArgumentException e) {
            return "";
        }
    }

    public static boolean isValidDomain(String rawDomain) {
        String normalized = normalize(rawDomain);
        if (normalized.isEmpty() || normalized.length() > 253) {
            return false;
        }
        String[] labels = normalized.split("\\.");
        if (labels.length < 2) {
            return false;
        }
        for (String label : labels) {
            if (!LABEL_PATTERN.matcher(label).matches()) {
                return false;
            }
        }
        String tld = labels[labels.length - 1];
        return !tld.chars().allMatch(Character::isDigit);
    }

    public static boolean matchesDomainOrSubdomain(String candidateDomain, String ruleDomain) {
        String normCandidate = normalize(candidateDomain);
        String normRule = normalize(ruleDomain);
        if (normCandidate.isEmpty() || normRule.isEmpty()) {
            return false;
        }
        return normCandidate.equals(normRule) || normCandidate.endsWith("." + normRule);
    }
}

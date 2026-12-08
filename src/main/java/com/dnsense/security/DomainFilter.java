package com.dnsense.security;

import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

public class DomainFilter {
    public enum PolicyMode {
        ALLOWLIST_OVERRIDES_BLOCKLIST,
        BLOCKLIST_OVERRIDES_ALLOWLIST,
        DENY_BY_DEFAULT
    }

    public record FilterDecision(
            boolean allowed,
            String decisionLabel,
            String matchedPolicy,
            String matchedRule,
            String reason
    ) {}

    private final BlocklistManager blocklistManager;
    private final AllowlistManager allowlistManager;
    private final AtomicBoolean filteringEnabled = new AtomicBoolean(true);
    private final AtomicReference<PolicyMode> policyMode = new AtomicReference<>(PolicyMode.ALLOWLIST_OVERRIDES_BLOCKLIST);

    public DomainFilter(BlocklistManager blocklistManager, AllowlistManager allowlistManager) {
        this.blocklistManager = blocklistManager;
        this.allowlistManager = allowlistManager;
    }

    public FilterDecision evaluate(String normalizedDomain) {
        if (!filteringEnabled.get()) {
            return new FilterDecision(true, "ALLOWED", "FILTERING_DISABLED", "NONE",
                    "Local DNS filtering is currently disabled by administrator.");
        }

        String allowMatch = allowlistManager.findMatchingRule(normalizedDomain);
        String blockMatch = blocklistManager.findMatchingRule(normalizedDomain);
        PolicyMode mode = policyMode.get();

        if (mode == PolicyMode.DENY_BY_DEFAULT) {
            if (allowMatch != null) {
                return new FilterDecision(true, "ALLOWED", "DENY_BY_DEFAULT_ALLOW", allowMatch,
                        "Permitted by explicit local allowlist rule: " + allowMatch);
            }
            return new FilterDecision(false, "BLOCKED", "DENY_BY_DEFAULT", "IMPLICIT_DENY",
                    "Blocked by Deny-By-Default policy (domain not present in local allowlist).");
        }

        if (mode == PolicyMode.ALLOWLIST_OVERRIDES_BLOCKLIST) {
            if (allowMatch != null) {
                return new FilterDecision(true, "ALLOWED", "LOCAL_ALLOWLIST_OVERRIDE", allowMatch,
                        "Permitted by local allowlist rule '" + allowMatch + "' (overrides blocklist).");
            }
            if (blockMatch != null) {
                return new FilterDecision(false, "BLOCKED", "LOCAL_BLOCKLIST", blockMatch,
                        "Blocked by local administrator blocklist rule: " + blockMatch);
            }
            return new FilterDecision(true, "ALLOWED", "DEFAULT_PERMIT", "NONE",
                    "Domain did not match any local blocklist rules.");
        }

        if (blockMatch != null) {
            return new FilterDecision(false, "BLOCKED", "LOCAL_BLOCKLIST_OVERRIDE", blockMatch,
                    "Blocked by local blocklist rule '" + blockMatch + "' (overrides allowlist).");
        }
        if (allowMatch != null) {
            return new FilterDecision(true, "ALLOWED", "LOCAL_ALLOWLIST", allowMatch,
                    "Permitted by local allowlist rule: " + allowMatch);
        }
        return new FilterDecision(true, "ALLOWED", "DEFAULT_PERMIT", "NONE",
                "Domain did not match any local blocklist rules.");
    }

    public boolean isFilteringEnabled() { return filteringEnabled.get(); }
    public void setFilteringEnabled(boolean enabled) { filteringEnabled.set(enabled); }
    public PolicyMode getPolicyMode() { return policyMode.get(); }
    public void setPolicyMode(PolicyMode mode) { policyMode.set(mode); }
    public BlocklistManager getBlocklistManager() { return blocklistManager; }
    public AllowlistManager getAllowlistManager() { return allowlistManager; }
}

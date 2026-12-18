package com.acme.firewall;

import java.util.ArrayList;
import java.util.List;

/**
 * An ordered list of firewall rules. First match wins; if nothing matches, the decision is DENY.
 */
public class RuleSet {

    private List<FirewallRule> rules = new ArrayList<>();

    public void addRule(FirewallRule rule) {
        rules.add(rule);
    }

    public String decide(String source, String destination, int port) {
        for (FirewallRule rule : rules) {
            if (rule.matches(source, destination, port)) {
                return rule.getAction();
            }
        }
        return "DENY";
    }

    /**
     * The corrected AcmeCorp ruleset (Day 2 fix).
     * Fix 1: the flagged-contractor DENY now sits above the broad staff ALLOW, so it is no longer shadowed.
     * Fix 2: the "telnet (23) from anywhere ALLOW" rule is removed, so the default DENY blocks it.
     */
    public static RuleSet buildAcmeRuleSet() {
        RuleSet ruleSet = new RuleSet();
        ruleSet.addRule(new FirewallRule("10.0.0.50", "192.168.1.", 0, "DENY"));       // 1 flagged contractor (moved up)
        ruleSet.addRule(new FirewallRule("10.", "192.168.1.", 443, "ALLOW"));          // 2 staff to web servers
        ruleSet.addRule(new FirewallRule("203.0.113.45", "192.168.1.5", 8443, "ALLOW")); // 3 vendor nightly feed
        ruleSet.addRule(new FirewallRule("", "", 0, "DENY"));                          // 4 deny all
        return ruleSet;
    }

    public static void main(String[] args) {
        RuleSet acme = buildAcmeRuleSet();

        System.out.println("Flow 1 (staff)      10.0.0.25 -> 192.168.1.5:443      = "
                + acme.decide("10.0.0.25", "192.168.1.5", 443));
        System.out.println("Flow 2 (contractor) 10.0.0.50 -> 192.168.1.5:443      = "
                + acme.decide("10.0.0.50", "192.168.1.5", 443));
        System.out.println("Flow 3 (internet)   198.51.100.77 -> 192.168.1.10:23  = "
                + acme.decide("198.51.100.77", "192.168.1.10", 23));
        System.out.println("Flow 4 (vendor)     203.0.113.45 -> 192.168.1.5:8443  = "
                + acme.decide("203.0.113.45", "192.168.1.5", 8443));
    }
}

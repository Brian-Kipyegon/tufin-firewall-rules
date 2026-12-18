package com.acme.firewall;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for the AcmeCorp ruleset.
 * Each flow test expects the decision the POLICY intends (from my Acme baseline note),
 * not whatever the current ruleset happens to return.
 */
class RuleSetTest {

    private RuleSet acme;

    @BeforeEach
    void setUp() {
        acme = RuleSet.buildAcmeRuleSet();
    }

    @Test
    @DisplayName("Flow 1: staff 10.0.0.25 can reach the web server on 443")
    void allowsStaffToWebServer443() {
        assertEquals("ALLOW", acme.decide("10.0.0.25", "192.168.1.5", 443));
    }

    @Test
    @DisplayName("Flow 2: flagged contractor 10.0.0.50 is denied")
    void blocksFlaggedContractor() {
        assertEquals("DENY", acme.decide("10.0.0.50", "192.168.1.5", 443));
    }

    @Test
    @DisplayName("Flow 3: Telnet (23) from the internet is denied")
    void blocksTelnetFromInternet() {
        assertEquals("DENY", acme.decide("198.51.100.77", "192.168.1.10", 23));
    }

    @Test
    @DisplayName("Flow 4: vendor 203.0.113.45 nightly feed on 8443 is allowed")
    void allowsVendorFeed8443() {
        assertEquals("ALLOW", acme.decide("203.0.113.45", "192.168.1.5", 8443));
    }

    @Test
    @DisplayName("isValidPort: 443 is valid, 0 and 70000 are not")
    void rejectsInvalidPort() {
        assertTrue(PortCheck.isValidPort(443));
        assertFalse(PortCheck.isValidPort(0));      // 0 means "any" in the rule table, but it is not a real port
        assertFalse(PortCheck.isValidPort(70000));  // above 65535
    }
}

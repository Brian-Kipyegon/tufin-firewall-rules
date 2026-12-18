package com.acme.firewall

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Test

/**
 * The same 4 AcmeCorp flows as RuleSetTest, written in Kotlin.
 * Each test expects the decision the POLICY intends.
 */
class RuleSetKotlinTest {

    // val = read-only reference; no "new" keyword and no type needed (Kotlin infers RuleSet).
    // JUnit makes a new test-class instance per test, so each test still gets a fresh ruleset.
    private val acme = RuleSet.buildAcmeRuleSet()

    @Test
    @DisplayName("Kotlin Flow 1: staff 10.0.0.25 can reach the web server on 443")
    fun `staff can reach web server on 443`() {
        assertEquals("ALLOW", acme.decide("10.0.0.25", "192.168.1.5", 443))
    }

    @Test
    @DisplayName("Kotlin Flow 2: flagged contractor 10.0.0.50 is denied")
    fun `flagged contractor is denied`() {
        assertEquals("DENY", acme.decide("10.0.0.50", "192.168.1.5", 443))
    }

    @Test
    @DisplayName("Kotlin Flow 3: Telnet (23) from the internet is denied")
    fun `telnet from the internet is denied`() {
        assertEquals("DENY", acme.decide("198.51.100.77", "192.168.1.10", 23))
    }

    @Test
    @DisplayName("Kotlin Flow 4: vendor 203.0.113.45 nightly feed on 8443 is allowed")
    fun `vendor nightly feed on 8443 is allowed`() {
        assertEquals("ALLOW", acme.decide("203.0.113.45", "192.168.1.5", 8443))
    }
}

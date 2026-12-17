package com.acme.firewall;

public class PortCheck {

    /**
     * A real TCP/UDP port number is 1 to 65535.
     * Note: in the rule table, port 0 means "any port", but 0 is NOT a valid port number,
     * so isValidPort(0) returns false. The two meanings are kept apart on purpose.
     */
    public static boolean isValidPort(int port) {
        return port >= 1 && port <= 65535;
    }

    public static void main(String[] args) {
        System.out.println("isValidPort(443)   = " + isValidPort(443));    // expected true
        System.out.println("isValidPort(0)     = " + isValidPort(0));      // expected false
        System.out.println("isValidPort(70000) = " + isValidPort(70000));  // expected false
    }
}

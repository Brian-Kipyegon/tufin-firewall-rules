package com.acme.firewall;

/**
 * One row of a firewall ruleset.
 *
 * Addresses are matched with startsWith (a simplified simulation, not a real subnet check).
 * An empty prefix "" matches any address. Port 0 means "any port".
 */
public class FirewallRule {

    private String sourcePrefix;
    private String destinationPrefix;
    private int port;
    private String action;

    public FirewallRule(String sourcePrefix, String destinationPrefix, int port, String action) {
        this.sourcePrefix = sourcePrefix;
        this.destinationPrefix = destinationPrefix;
        this.port = port;
        this.action = action;
    }

    public String getSourcePrefix() {
        return sourcePrefix;
    }

    public String getDestinationPrefix() {
        return destinationPrefix;
    }

    public int getPort() {
        return port;
    }

    public String getAction() {
        return action;
    }

    public boolean matches(String source, String destination, int port) {
        boolean sourceMatches = source.startsWith(sourcePrefix);
        boolean destinationMatches = destination.startsWith(destinationPrefix);
        boolean portMatches = this.port == 0 || this.port == port;

        return sourceMatches && destinationMatches && portMatches;
    }
}

import java.io.BufferedReader;
import java.io.FileReader;
import java.io.FileWriter;
import java.io.IOException;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.function.Supplier;

// ============================================================================
// Rule Manager - Manages blocking/filtering rules
// ============================================================================
//
// Rules can be:
// 1. IP-based: Block specific source IPs
// 2. App-based: Block specific applications (detected via SNI)
// 3. Domain-based: Block specific domains
// 4. Port-based: Block specific destination ports
//
// Rules are thread-safe for concurrent access from FP threads
// ============================================================================
public class RuleManager {

    // Reason a packet/connection is blocked
    public record BlockReason(Type type, String detail) {
        public enum Type { IP, APP, DOMAIN, PORT }
    }

    public record RuleStats(int blockedIps, int blockedApps, int blockedDomains, int blockedPorts) { }

    // Thread-safe containers with read-write locks
    private final ReentrantReadWriteLock ipMutex = new ReentrantReadWriteLock();
    private final Set<Integer> blockedIps = new HashSet<>();

    private final ReentrantReadWriteLock appMutex = new ReentrantReadWriteLock();
    private final Set<AppType> blockedApps = EnumSet.noneOf(AppType.class);

    private final ReentrantReadWriteLock domainMutex = new ReentrantReadWriteLock();
    private final Set<String> blockedDomains = new HashSet<>();
    private final List<String> domainPatterns = new ArrayList<>();  // For wildcard matching

    private final ReentrantReadWriteLock portMutex = new ReentrantReadWriteLock();
    private final Set<Integer> blockedPorts = new HashSet<>();

    private static <T> T read(ReentrantReadWriteLock l, Supplier<T> body) {
        l.readLock().lock();
        try { return body.get(); } finally { l.readLock().unlock(); }
    }

    private static void write(ReentrantReadWriteLock l, Runnable body) {
        l.writeLock().lock();
        try { body.run(); } finally { l.writeLock().unlock(); }
    }

    // Helper: Convert IP string to the same 32-bit layout the parser produces
    public static int parseIP(String ip) {
        int result = 0;
        int octet = 0;
        int shift = 0;

        for (char c : ip.toCharArray()) {
            if (c == '.') {
                result |= (octet << shift);
                shift += 8;
                octet = 0;
            } else if (c >= '0' && c <= '9') {
                octet = octet * 10 + (c - '0');
            }
        }
        result |= (octet << shift);

        return result;
    }

    // ========== IP Blocking ==========

    // Block a specific source IP
    public void blockIP(int ip) {
        write(ipMutex, () -> {
            blockedIps.add(ip);
            System.out.println("[RuleManager] Blocked IP: " + PacketParser.ipToString(ip));
        });
    }

    public void blockIP(String ip) {
        blockIP(parseIP(ip));
    }

    // Unblock an IP
    public void unblockIP(int ip) {
        write(ipMutex, () -> {
            blockedIps.remove(ip);
            System.out.println("[RuleManager] Unblocked IP: " + PacketParser.ipToString(ip));
        });
    }

    public void unblockIP(String ip) {
        unblockIP(parseIP(ip));
    }

    // Check if IP is blocked
    public boolean isIPBlocked(int ip) {
        return read(ipMutex, () -> blockedIps.contains(ip));
    }

    // Get list of blocked IPs (for display)
    public List<String> getBlockedIPs() {
        return read(ipMutex, () -> {
            List<String> result = new ArrayList<>();
            for (int ip : blockedIps) {
                result.add(PacketParser.ipToString(ip));
            }
            return result;
        });
    }

    // ========== Application Blocking ==========

    // Block a specific application type
    public void blockApp(AppType app) {
        write(appMutex, () -> {
            blockedApps.add(app);
            System.out.println("[RuleManager] Blocked app: " + app);
        });
    }

    // Unblock an application
    public void unblockApp(AppType app) {
        write(appMutex, () -> {
            blockedApps.remove(app);
            System.out.println("[RuleManager] Unblocked app: " + app);
        });
    }

    // Check if app is blocked
    public boolean isAppBlocked(AppType app) {
        return read(appMutex, () -> blockedApps.contains(app));
    }

    // Get list of blocked apps
    public List<AppType> getBlockedApps() {
        return read(appMutex, () -> new ArrayList<>(blockedApps));
    }

    // ========== Domain Blocking ==========

    // Block a specific domain (or pattern)
    // Supports wildcards: *.facebook.com blocks all facebook subdomains
    public void blockDomain(String domain) {
        write(domainMutex, () -> {
            if (domain.indexOf('*') != -1) {
                domainPatterns.add(domain);
            } else {
                blockedDomains.add(domain);
            }

            System.out.println("[RuleManager] Blocked domain: " + domain);
        });
    }

    // Unblock a domain
    public void unblockDomain(String domain) {
        write(domainMutex, () -> {
            if (domain.indexOf('*') != -1) {
                domainPatterns.remove(domain);
            } else {
                blockedDomains.remove(domain);
            }

            System.out.println("[RuleManager] Unblocked domain: " + domain);
        });
    }

    // Helper: Check if domain matches pattern (supports wildcards)
    private static boolean domainMatchesPattern(String domain, String pattern) {
        // Handle *.example.com pattern
        if (pattern.length() >= 2 && pattern.charAt(0) == '*' && pattern.charAt(1) == '.') {
            String suffix = pattern.substring(1);  // .example.com

            // Check if domain ends with the pattern
            if (domain.endsWith(suffix)) {
                return true;
            }

            // Also match the bare domain (example.com matches *.example.com)
            if (domain.equals(pattern.substring(2))) {
                return true;
            }
        }

        return false;
    }

    // Check if domain matches any block rule
    public boolean isDomainBlocked(String domain) {
        return read(domainMutex, () -> {
            // Check exact match
            if (blockedDomains.contains(domain)) {
                return true;
            }

            // Check patterns
            String lowerDomain = domain.toLowerCase(Locale.ROOT);

            for (String pattern : domainPatterns) {
                if (domainMatchesPattern(lowerDomain, pattern.toLowerCase(Locale.ROOT))) {
                    return true;
                }
            }

            return false;
        });
    }

    // Get list of blocked domains
    public List<String> getBlockedDomains() {
        return read(domainMutex, () -> {
            List<String> result = new ArrayList<>(blockedDomains);
            result.addAll(domainPatterns);
            return result;
        });
    }

    // ========== Port Blocking ==========

    // Block a specific destination port
    public void blockPort(int port) {
        write(portMutex, () -> {
            blockedPorts.add(port);
            System.out.println("[RuleManager] Blocked port: " + port);
        });
    }

    // Unblock a port
    public void unblockPort(int port) {
        write(portMutex, () -> blockedPorts.remove(port));
    }

    // Check if port is blocked
    public boolean isPortBlocked(int port) {
        return read(portMutex, () -> blockedPorts.contains(port));
    }

    // ========== Combined Check ==========

    // Check if a packet/connection should be blocked based on all rules
    // Returns the reason if blocked, empty if allowed
    public Optional<BlockReason> shouldBlock(int srcIp, int dstPort, AppType app, String domain) {
        // Check IP first (most specific)
        if (isIPBlocked(srcIp)) {
            return Optional.of(new BlockReason(BlockReason.Type.IP, PacketParser.ipToString(srcIp)));
        }

        // Check port
        if (isPortBlocked(dstPort)) {
            return Optional.of(new BlockReason(BlockReason.Type.PORT, Integer.toString(dstPort)));
        }

        // Check app
        if (isAppBlocked(app)) {
            return Optional.of(new BlockReason(BlockReason.Type.APP, app.toString()));
        }

        // Check domain
        if (!domain.isEmpty() && isDomainBlocked(domain)) {
            return Optional.of(new BlockReason(BlockReason.Type.DOMAIN, domain));
        }

        return Optional.empty();
    }

    // ========== Rule Persistence ==========

    // Save rules to file
    public boolean saveRules(String filename) {
        try (PrintWriter file = new PrintWriter(new FileWriter(filename))) {
            // Save blocked IPs
            file.print("[BLOCKED_IPS]\n");
            for (String ip : getBlockedIPs()) {
                file.print(ip + "\n");
            }

            // Save blocked apps
            file.print("\n[BLOCKED_APPS]\n");
            for (AppType app : getBlockedApps()) {
                file.print(app + "\n");
            }

            // Save blocked domains
            file.print("\n[BLOCKED_DOMAINS]\n");
            for (String domain : getBlockedDomains()) {
                file.print(domain + "\n");
            }

            // Save blocked ports
            file.print("\n[BLOCKED_PORTS]\n");
            for (int port : read(portMutex, () -> new ArrayList<>(blockedPorts))) {
                file.print(port + "\n");
            }
        } catch (IOException e) {
            return false;
        }

        System.out.println("[RuleManager] Rules saved to: " + filename);
        return true;
    }

    // Load rules from file
    public boolean loadRules(String filename) {
        try (BufferedReader file = new BufferedReader(new FileReader(filename))) {
            String line;
            String currentSection = "";

            while ((line = file.readLine()) != null) {
                // Skip empty lines
                if (line.isEmpty()) continue;

                // Check for section headers
                if (line.charAt(0) == '[') {
                    currentSection = line;
                    continue;
                }

                // Process based on section
                switch (currentSection) {
                    case "[BLOCKED_IPS]" -> blockIP(line);
                    case "[BLOCKED_APPS]" -> {
                        // Convert string back to AppType
                        for (AppType app : AppType.values()) {
                            if (app.toString().equals(line)) {
                                blockApp(app);
                                break;
                            }
                        }
                    }
                    case "[BLOCKED_DOMAINS]" -> blockDomain(line);
                    case "[BLOCKED_PORTS]" -> blockPort(Integer.parseInt(line) & 0xFFFF);
                    default -> { }
                }
            }
        } catch (IOException e) {
            return false;
        }

        System.out.println("[RuleManager] Rules loaded from: " + filename);
        return true;
    }

    // Clear all rules
    public void clearAll() {
        write(ipMutex, blockedIps::clear);
        write(appMutex, blockedApps::clear);
        write(domainMutex, () -> {
            blockedDomains.clear();
            domainPatterns.clear();
        });
        write(portMutex, blockedPorts::clear);
        System.out.println("[RuleManager] All rules cleared");
    }

    // ========== Statistics ==========

    public RuleStats getStats() {
        return new RuleStats(
                read(ipMutex, blockedIps::size),
                read(appMutex, blockedApps::size),
                read(domainMutex, () -> blockedDomains.size() + domainPatterns.size()),
                read(portMutex, blockedPorts::size));
    }
}

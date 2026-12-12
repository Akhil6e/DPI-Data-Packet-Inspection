import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.locks.ReentrantReadWriteLock;

// ============================================================================
// Global Connection Table - Aggregates stats from all FP trackers
// ============================================================================
public class GlobalConnectionTable {
    private final List<ConnectionTracker> trackers;
    private final ReentrantReadWriteLock mutex = new ReentrantReadWriteLock();

    // Aggregated statistics
    public static class GlobalStats {
        public long totalActiveConnections;
        public long totalConnectionsSeen;
        public Map<AppType, Long> appDistribution = new HashMap<>();
        public List<Map.Entry<String, Long>> topDomains = new ArrayList<>();
    }

    public GlobalConnectionTable(int numFps) {
        trackers = new ArrayList<>(Collections.nCopies(numFps, (ConnectionTracker) null));
    }

    // Register an FP's tracker
    public void registerTracker(int fpId, ConnectionTracker tracker) {
        mutex.writeLock().lock();
        try {
            if (fpId < trackers.size()) {
                trackers.set(fpId, tracker);
            }
        } finally {
            mutex.writeLock().unlock();
        }
    }

    // Get aggregated statistics
    public GlobalStats getGlobalStats() {
        mutex.readLock().lock();
        try {
            GlobalStats stats = new GlobalStats();
            Map<String, Long> domainCounts = new HashMap<>();

            for (ConnectionTracker tracker : trackers) {
                if (tracker == null) continue;

                ConnectionTracker.TrackerStats trackerStats = tracker.getStats();
                stats.totalActiveConnections += trackerStats.activeConnections();
                stats.totalConnectionsSeen += trackerStats.totalConnectionsSeen();

                // Collect app distribution
                tracker.forEach(conn -> {
                    stats.appDistribution.merge(conn.appType, 1L, Long::sum);
                    if (!conn.sni.isEmpty()) {
                        domainCounts.merge(conn.sni, 1L, Long::sum);
                    }
                });
            }

            // Get top domains
            List<Map.Entry<String, Long>> domainVec = new ArrayList<>(domainCounts.entrySet());
            domainVec.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));

            // Take top 20
            stats.topDomains = new ArrayList<>(domainVec.subList(0, Math.min(domainVec.size(), 20)));

            return stats;
        } finally {
            mutex.readLock().unlock();
        }
    }

    // Generate report
    public String generateReport() {
        GlobalStats stats = getGlobalStats();

        StringBuilder ss = new StringBuilder();
        ss.append("\n╔══════════════════════════════════════════════════════════════╗\n");
        ss.append("║               CONNECTION STATISTICS REPORT                    ║\n");
        ss.append("╠══════════════════════════════════════════════════════════════╣\n");

        ss.append(String.format("║ Active Connections:     %10d                          ║\n", stats.totalActiveConnections));
        ss.append(String.format("║ Total Connections Seen: %10d                          ║\n", stats.totalConnectionsSeen));

        ss.append("╠══════════════════════════════════════════════════════════════╣\n");
        ss.append("║                    APPLICATION BREAKDOWN                      ║\n");
        ss.append("╠══════════════════════════════════════════════════════════════╣\n");

        // Calculate total for percentages
        long total = 0;
        for (long n : stats.appDistribution.values()) {
            total += n;
        }

        // Sort by count
        List<Map.Entry<AppType, Long>> sortedApps = new ArrayList<>(stats.appDistribution.entrySet());
        sortedApps.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));

        for (Map.Entry<AppType, Long> pair : sortedApps) {
            double pct = total > 0 ? (100.0 * pair.getValue() / total) : 0;
            ss.append(String.format("║ %-20s%10d (%5.1f%%)           ║\n", pair.getKey(), pair.getValue(), pct));
        }

        if (!stats.topDomains.isEmpty()) {
            ss.append("╠══════════════════════════════════════════════════════════════╣\n");
            ss.append("║                      TOP DOMAINS                             ║\n");
            ss.append("╠══════════════════════════════════════════════════════════════╣\n");

            for (Map.Entry<String, Long> pair : stats.topDomains) {
                String domain = pair.getKey();
                if (domain.length() > 35) {
                    domain = domain.substring(0, 32) + "...";
                }
                ss.append(String.format("║ %-40s%10d           ║\n", domain, pair.getValue()));
            }
        }

        ss.append("╚══════════════════════════════════════════════════════════════╝\n");

        return ss.toString();
    }
}

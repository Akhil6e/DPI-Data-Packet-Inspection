import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BiConsumer;

// ============================================================================
// FP Manager - Creates and manages multiple FP threads
// ============================================================================
public class FPManager {

    public record AggregatedStats(long totalProcessed, long totalForwarded,
                                  long totalDropped, long totalConnections) { }

    private final List<FastPathProcessor> fps = new ArrayList<>();

    // numFps: Number of FP threads
    // ruleManager: Shared rule manager
    // outputCallback: Shared output callback
    public FPManager(int numFps, RuleManager ruleManager,
                     BiConsumer<PacketJob, PacketAction> outputCallback) {
        // Create FP processors (each has its own input queue)
        for (int i = 0; i < numFps; i++) {
            fps.add(new FastPathProcessor(i, ruleManager, outputCallback));
        }

        System.out.println("[FPManager] Created " + numFps + " fast path processors");
    }

    // Start all FP threads
    public void startAll() {
        for (FastPathProcessor fp : fps) {
            fp.start();
        }
    }

    // Stop all FP threads
    public void stopAll() {
        // Stop all FPs (they'll shutdown their own queues)
        for (FastPathProcessor fp : fps) {
            fp.stop();
        }
    }

    // Get specific FP
    public FastPathProcessor getFP(int id) { return fps.get(id); }

    // Get FP input queue
    public ThreadSafeQueue<PacketJob> getFPQueue(int id) { return fps.get(id).getInputQueue(); }

    // Get all FP queues (for LB manager)
    public List<ThreadSafeQueue<PacketJob>> getQueuePtrs() {
        List<ThreadSafeQueue<PacketJob>> ptrs = new ArrayList<>();
        for (FastPathProcessor fp : fps) {
            ptrs.add(fp.getInputQueue());
        }
        return ptrs;
    }

    // Get number of FPs
    public int getNumFPs() { return fps.size(); }

    // Get aggregated stats
    public AggregatedStats getAggregatedStats() {
        long processed = 0, forwarded = 0, dropped = 0, connections = 0;

        for (FastPathProcessor fp : fps) {
            FastPathProcessor.FPStats s = fp.getStats();
            processed += s.packetsProcessed();
            forwarded += s.packetsForwarded();
            dropped += s.packetsDropped();
            connections += s.connectionsTracked();
        }

        return new AggregatedStats(processed, forwarded, dropped, connections);
    }

    // Generate classification report
    public String generateClassificationReport() {
        // Aggregate app distribution across all FPs
        Map<AppType, Long> appCounts = new HashMap<>();
        Map<String, Long> domainCounts = new HashMap<>();
        long[] totalClassified = {0};
        long[] totalUnknown = {0};

        for (FastPathProcessor fp : fps) {
            fp.getConnectionTracker().forEach(conn -> {
                appCounts.merge(conn.appType, 1L, Long::sum);

                if (conn.appType == AppType.UNKNOWN) {
                    totalUnknown[0]++;
                } else {
                    totalClassified[0]++;
                }

                if (!conn.sni.isEmpty()) {
                    domainCounts.merge(conn.sni, 1L, Long::sum);
                }
            });
        }

        StringBuilder ss = new StringBuilder();
        ss.append("\n╔══════════════════════════════════════════════════════════════╗\n");
        ss.append("║                 APPLICATION CLASSIFICATION REPORT             ║\n");
        ss.append("╠══════════════════════════════════════════════════════════════╣\n");

        long total = totalClassified[0] + totalUnknown[0];
        double classifiedPct = total > 0 ? (100.0 * totalClassified[0] / total) : 0;
        double unknownPct = total > 0 ? (100.0 * totalUnknown[0] / total) : 0;

        ss.append(String.format("║ Total Connections:    %10d                           ║\n", total));
        ss.append(String.format("║ Classified:           %10d (%.1f%%)                  ║\n", totalClassified[0], classifiedPct));
        ss.append(String.format("║ Unidentified:         %10d (%.1f%%)                  ║\n", totalUnknown[0], unknownPct));

        ss.append("╠══════════════════════════════════════════════════════════════╣\n");
        ss.append("║                    APPLICATION DISTRIBUTION                   ║\n");
        ss.append("╠══════════════════════════════════════════════════════════════╣\n");

        // Sort apps by count
        List<Map.Entry<AppType, Long>> sortedApps = new ArrayList<>(appCounts.entrySet());
        sortedApps.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));

        for (Map.Entry<AppType, Long> pair : sortedApps) {
            double pct = total > 0 ? (100.0 * pair.getValue() / total) : 0;

            // Create a simple bar graph
            String bar = "#".repeat((int) (pct / 5));  // 20 chars max

            ss.append(String.format("║ %-15s%8d %5.1f%% %-20s   ║\n", pair.getKey(), pair.getValue(), pct, bar));
        }

        ss.append("╚══════════════════════════════════════════════════════════════╝\n");

        return ss.toString();
    }
}

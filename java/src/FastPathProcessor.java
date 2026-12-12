import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BiConsumer;

// ============================================================================
// Fast Path Processor Thread
// ============================================================================
//
// Each FP thread is responsible for:
// 1. Receiving packets from its input queue (fed by LB)
// 2. Connection tracking (maintaining flow state)
// 3. Deep Packet Inspection (SNI extraction, protocol detection)
// 4. Rule matching (blocking decisions)
// 5. Forwarding or dropping packets
//
// FP threads are the workhorses of the DPI engine. They do the heavy lifting
// of actually inspecting packet contents and making decisions.
//
// The output callback is called with every
// processed packet and the decided action.
// ============================================================================
public class FastPathProcessor {

    public record FPStats(long packetsProcessed, long packetsForwarded, long packetsDropped,
                          long connectionsTracked, long sniExtractions, long classificationHits) { }

    private final int fpId;

    // Input queue from LB
    private final ThreadSafeQueue<PacketJob> inputQueue = new ThreadSafeQueue<>(10000);

    // Connection tracker (per-FP, no sharing needed)
    private final ConnectionTracker connTracker;

    // Rule manager (shared, read-only)
    private final RuleManager ruleManager;

    // Output callback
    private final BiConsumer<PacketJob, PacketAction> outputCallback;

    // Statistics
    private final AtomicLong packetsProcessed = new AtomicLong();
    private final AtomicLong packetsForwarded = new AtomicLong();
    private final AtomicLong packetsDropped = new AtomicLong();
    private final AtomicLong sniExtractions = new AtomicLong();
    private final AtomicLong classificationHits = new AtomicLong();

    // Thread control
    private volatile boolean running = false;
    private Thread thread;

    // fpId: ID of this FP (0, 1, 2, ...)
    // ruleManager: Shared rule manager (read-only from FP perspective)
    // outputCallback: Called when packet should be forwarded
    public FastPathProcessor(int fpId, RuleManager ruleManager,
                             BiConsumer<PacketJob, PacketAction> outputCallback) {
        this.fpId = fpId;
        this.connTracker = new ConnectionTracker(fpId);
        this.ruleManager = ruleManager;
        this.outputCallback = outputCallback;
    }

    // Start the FP thread
    public void start() {
        if (running) return;

        running = true;
        thread = new Thread(this::run);
        thread.start();

        System.out.println("[FP" + fpId + "] Started");
    }

    // Stop the FP thread
    public void stop() {
        if (!running) return;

        running = false;
        inputQueue.shutdown();

        if (thread != null) {
            try {
                thread.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }

        System.out.println("[FP" + fpId + "] Stopped (processed " + packetsProcessed.get() + " packets)");
    }

    // Get input queue (for LB to push packets)
    public ThreadSafeQueue<PacketJob> getInputQueue() { return inputQueue; }

    // Get connection tracker (for reporting)
    public ConnectionTracker getConnectionTracker() { return connTracker; }

    // Get FP ID
    public int getId() { return fpId; }

    // Check if running
    public boolean isRunning() { return running; }

    // Main processing loop
    private void run() {
        while (running) {
            // Get packet from input queue
            Optional<PacketJob> jobOpt = inputQueue.popWithTimeout(100);

            if (jobOpt.isEmpty()) {
                // Periodically cleanup stale connections
                connTracker.cleanupStale(300);
                continue;
            }

            packetsProcessed.incrementAndGet();

            // Process the packet
            PacketAction action = processPacket(jobOpt.get());

            // Call output callback
            if (outputCallback != null) {
                outputCallback.accept(jobOpt.get(), action);
            }

            // Update stats
            if (action == PacketAction.DROP) {
                packetsDropped.incrementAndGet();
            } else {
                packetsForwarded.incrementAndGet();
            }
        }
    }

    // Process a single packet
    private PacketAction processPacket(PacketJob job) {
        // Get or create connection
        Connection conn = connTracker.getOrCreateConnection(job.tuple);
        if (conn == null) {
            // Should not happen, but handle gracefully
            return PacketAction.FORWARD;
        }

        // Update connection stats
        boolean isOutbound = true;  // In this model, all packets from user are outbound
        connTracker.updateConnection(conn, job.data.length, isOutbound);

        // Update TCP state if applicable
        if (job.tuple.protocol() == 6) {  // TCP
            updateTCPState(conn, job.tcpFlags);
        }

        // If connection is already blocked, drop immediately
        if (conn.state == ConnectionState.BLOCKED) {
            return PacketAction.DROP;
        }

        // If connection not yet classified, try to inspect payload
        if (conn.state != ConnectionState.CLASSIFIED && job.payloadLength > 0) {
            inspectPayload(job, conn);
        }

        // Check rules (even for classified connections, as rules might change)
        return checkRules(job, conn);
    }

    // Inspect packet payload for classification
    private void inspectPayload(PacketJob job, Connection conn) {
        if (job.payloadLength == 0 || job.payloadOffset >= job.data.length) {
            return;
        }

        // Try TLS SNI extraction first (most common for HTTPS)
        if (tryExtractSNI(job, conn)) {
            return;
        }

        // Try HTTP Host header extraction
        if (tryExtractHTTPHost(job, conn)) {
            return;
        }

        // Check for DNS (port 53)
        if (job.tuple.dstPort() == 53 || job.tuple.srcPort() == 53) {
            Optional<String> domain = DNSExtractor.extractQuery(job.data, job.payloadOffset, job.payloadLength);
            if (domain.isPresent()) {
                connTracker.classifyConnection(conn, AppType.DNS, domain.get());
                return;
            }
        }

        // Basic port-based classification as fallback
        if (job.tuple.dstPort() == 80) {
            connTracker.classifyConnection(conn, AppType.HTTP, "");
        } else if (job.tuple.dstPort() == 443) {
            connTracker.classifyConnection(conn, AppType.HTTPS, "");
        }
    }

    // Extract SNI from TLS Client Hello
    private boolean tryExtractSNI(PacketJob job, Connection conn) {
        // Only for port 443 (HTTPS) or if it looks like TLS
        if (job.tuple.dstPort() != 443 && job.payloadLength < 50) {
            return false;
        }

        if (job.payloadOffset >= job.data.length || job.payloadLength == 0) {
            return false;
        }

        Optional<String> sni = SNIExtractor.extract(job.data, job.payloadOffset, job.payloadLength);
        if (sni.isPresent()) {
            sniExtractions.incrementAndGet();

            // Map SNI to app type
            AppType app = AppType.sniToAppType(sni.get());
            connTracker.classifyConnection(conn, app, sni.get());

            if (app != AppType.UNKNOWN && app != AppType.HTTPS) {
                classificationHits.incrementAndGet();
            }

            return true;
        }

        return false;
    }

    // Extract Host from HTTP request
    private boolean tryExtractHTTPHost(PacketJob job, Connection conn) {
        // Only for port 80 (HTTP)
        if (job.tuple.dstPort() != 80) {
            return false;
        }

        if (job.payloadOffset >= job.data.length || job.payloadLength == 0) {
            return false;
        }

        Optional<String> host = HTTPHostExtractor.extract(job.data, job.payloadOffset, job.payloadLength);
        if (host.isPresent()) {
            AppType app = AppType.sniToAppType(host.get());
            connTracker.classifyConnection(conn, app, host.get());

            if (app != AppType.UNKNOWN && app != AppType.HTTP) {
                classificationHits.incrementAndGet();
            }

            return true;
        }

        return false;
    }

    // Check if packet matches any blocking rules
    private PacketAction checkRules(PacketJob job, Connection conn) {
        if (ruleManager == null) {
            return PacketAction.FORWARD;
        }

        // Source IP from tuple
        int srcIp = job.tuple.srcIp();

        // Check blocking rules
        Optional<RuleManager.BlockReason> blockReason =
                ruleManager.shouldBlock(srcIp, job.tuple.dstPort(), conn.appType, conn.sni);

        if (blockReason.isPresent()) {
            // Log the block
            String kind = switch (blockReason.get().type()) {
                case IP -> "IP ";
                case APP -> "App ";
                case DOMAIN -> "Domain ";
                case PORT -> "Port ";
            };
            System.out.println("[FP" + fpId + "] BLOCKED packet: " + kind + blockReason.get().detail());

            // Mark connection as blocked
            connTracker.blockConnection(conn);

            return PacketAction.DROP;
        }

        return PacketAction.FORWARD;
    }

    // Update TCP connection state
    private void updateTCPState(Connection conn, int tcpFlags) {
        final int SYN = 0x02;
        final int ACK = 0x10;
        final int FIN = 0x01;
        final int RST = 0x04;

        if ((tcpFlags & SYN) != 0) {
            if ((tcpFlags & ACK) != 0) {
                conn.synAckSeen = true;
            } else {
                conn.synSeen = true;
            }
        }

        if (conn.synSeen && conn.synAckSeen && (tcpFlags & ACK) != 0) {
            if (conn.state == ConnectionState.NEW) {
                conn.state = ConnectionState.ESTABLISHED;
            }
        }

        if ((tcpFlags & FIN) != 0) {
            conn.finSeen = true;
        }

        if ((tcpFlags & RST) != 0) {
            conn.state = ConnectionState.CLOSED;
        }

        if (conn.finSeen && (tcpFlags & ACK) != 0) {
            conn.state = ConnectionState.CLOSED;
        }
    }

    // Get statistics
    public FPStats getStats() {
        return new FPStats(packetsProcessed.get(), packetsForwarded.get(), packetsDropped.get(),
                connTracker.getActiveCount(), sniExtractions.get(), classificationHits.get());
    }
}

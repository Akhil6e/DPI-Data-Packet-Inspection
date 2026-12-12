import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.function.Consumer;

// ============================================================================
// Connection Tracker - Maintains flow table for all active connections
// ============================================================================
//
// Each FP thread has its own ConnectionTracker instance (no sharing needed
// since connections are consistently hashed to the same FP).
//
// Features:
// - Track connection state (NEW -> ESTABLISHED -> CLASSIFIED -> CLOSED)
// - Store classification results (app type, SNI)
// - Maintain per-flow statistics
// - Timeout inactive connections
// ============================================================================
public class ConnectionTracker {
    private final int fpId;
    private final int maxConnections;

    // Connection table
    // Note: FiveTuple hash ensures consistent mapping, so we don't need
    // to handle bidirectional flows specially here
    private final HashMap<FiveTuple, Connection> connections = new HashMap<>();

    // Statistics
    private long totalSeen = 0;
    private long classifiedCount = 0;
    private long blockedCount = 0;

    public record TrackerStats(long activeConnections, long totalConnectionsSeen,
                               long classifiedConnections, long blockedConnections) { }

    public ConnectionTracker(int fpId) {
        this(fpId, 100000);
    }

    public ConnectionTracker(int fpId, int maxConnections) {
        this.fpId = fpId;
        this.maxConnections = maxConnections;
    }

    // Get or create connection entry
    // Returns existing or newly created connection
    public Connection getOrCreateConnection(FiveTuple tuple) {
        Connection existing = connections.get(tuple);
        if (existing != null) {
            return existing;
        }

        // Check if we need to evict old connections
        if (connections.size() >= maxConnections) {
            evictOldest();
        }

        // Create new connection
        Connection conn = new Connection();
        conn.tuple = tuple;
        conn.state = ConnectionState.NEW;
        conn.firstSeen = System.nanoTime();
        conn.lastSeen = conn.firstSeen;

        connections.put(tuple, conn);
        totalSeen++;

        return conn;
    }

    // Get existing connection (returns null if not found)
    public Connection getConnection(FiveTuple tuple) {
        Connection conn = connections.get(tuple);
        if (conn != null) {
            return conn;
        }

        // Try reverse tuple (for bidirectional matching)
        return connections.get(tuple.reverse());
    }

    // Update connection with new packet
    public void updateConnection(Connection conn, int packetSize, boolean isOutbound) {
        if (conn == null) return;

        conn.lastSeen = System.nanoTime();

        if (isOutbound) {
            conn.packetsOut++;
            conn.bytesOut += packetSize;
        } else {
            conn.packetsIn++;
            conn.bytesIn += packetSize;
        }
    }

    // Mark connection as classified
    public void classifyConnection(Connection conn, AppType app, String sni) {
        if (conn == null) return;

        if (conn.state != ConnectionState.CLASSIFIED) {
            conn.appType = app;
            conn.sni = sni;
            conn.state = ConnectionState.CLASSIFIED;
            classifiedCount++;
        }
    }

    // Mark connection as blocked
    public void blockConnection(Connection conn) {
        if (conn == null) return;

        conn.state = ConnectionState.BLOCKED;
        conn.action = PacketAction.DROP;
        blockedCount++;
    }

    // Mark connection as closed
    public void closeConnection(FiveTuple tuple) {
        Connection conn = connections.get(tuple);
        if (conn != null) {
            conn.state = ConnectionState.CLOSED;
        }
    }

    // Remove timed-out connections
    // Returns number of connections removed
    public int cleanupStale(long timeoutSeconds) {
        long now = System.nanoTime();
        int before = connections.size();

        connections.values().removeIf(c ->
                (now - c.lastSeen) / 1_000_000_000L > timeoutSeconds || c.state == ConnectionState.CLOSED);

        return before - connections.size();
    }

    // Get all connections (for reporting)
    // shortcut: returns the live objects, not copies; copy them if a caller ever mutates the result
    public List<Connection> getAllConnections() {
        return new ArrayList<>(connections.values());
    }

    // Get active connection count
    public int getActiveCount() {
        return connections.size();
    }

    // Get statistics
    public TrackerStats getStats() {
        return new TrackerStats(connections.size(), totalSeen, classifiedCount, blockedCount);
    }

    // Clear all connections
    public void clear() {
        connections.clear();
    }

    // Iteration callback for all connections
    public void forEach(Consumer<Connection> callback) {
        connections.values().forEach(callback);
    }

    // For LRU eviction if table gets full
    private void evictOldest() {
        if (connections.isEmpty()) return;

        // Find oldest connection
        FiveTuple oldest = null;
        long oldestSeen = Long.MAX_VALUE;
        for (Connection c : connections.values()) {
            if (oldest == null || c.lastSeen - oldestSeen < 0) {
                oldest = c.tuple;
                oldestSeen = c.lastSeen;
            }
        }

        connections.remove(oldest);
    }
}

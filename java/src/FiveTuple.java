// ============================================================================
// Five-Tuple: Uniquely identifies a connection/flow
// ============================================================================
public record FiveTuple(int srcIp, int dstIp, int srcPort, int dstPort, int protocol /* TCP=6, UDP=17 */) {

    // Create reverse tuple (for matching bidirectional flows)
    public FiveTuple reverse() {
        return new FiveTuple(dstIp, srcIp, dstPort, srcPort, protocol);
    }

    // Same tuple for both directions of a connection: use it as the flow key and for hashing
    public FiveTuple canonical() {
        int c = Integer.compareUnsigned(srcIp, dstIp);
        return (c < 0 || (c == 0 && srcPort <= dstPort)) ? this : reverse();
    }

    @Override
    public String toString() {
        return PacketParser.ipToString(srcIp) + ":" + srcPort
                + " -> "
                + PacketParser.ipToString(dstIp) + ":" + dstPort
                + " (" + (protocol == 6 ? "TCP" : protocol == 17 ? "UDP" : "?") + ")";
    }

    // 64-bit hash of the tuple (used for load balancing).
    // Treat the result as unsigned (use Long.remainderUnsigned).
    public long hash() {
        long h = 0;
        h ^= Integer.toUnsignedLong(srcIp) + 0x9e3779b9L + (h << 6) + (h >>> 2);
        h ^= Integer.toUnsignedLong(dstIp) + 0x9e3779b9L + (h << 6) + (h >>> 2);
        h ^= srcPort + 0x9e3779b9L + (h << 6) + (h >>> 2);
        h ^= dstPort + 0x9e3779b9L + (h << 6) + (h >>> 2);
        h ^= protocol + 0x9e3779b9L + (h << 6) + (h >>> 2);
        return h;
    }
}

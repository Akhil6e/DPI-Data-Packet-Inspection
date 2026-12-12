import java.nio.ByteBuffer;
import java.nio.ByteOrder;

// Class to parse raw packets
public final class PacketParser {
    private PacketParser() { }

    // Parse a raw packet; returns null if it cannot be parsed
    public static ParsedPacket parse(RawPacket raw) {
        ParsedPacket parsed = new ParsedPacket();
        parsed.timestampSec = raw.header.tsSec;
        parsed.timestampUsec = raw.header.tsUsec;

        byte[] data = raw.data;
        int len = data.length;

        // Parse Ethernet header first
        int offset = parseEthernet(data, len, parsed);
        if (offset < 0) {
            return null;
        }

        // Parse IP layer if it's an IPv4 packet
        if (parsed.etherType == EtherType.IPv4) {
            offset = parseIPv4(data, len, parsed, offset);
            if (offset < 0) {
                return null;
            }

            // Parse transport layer based on protocol
            if (parsed.protocol == Protocol.TCP) {
                offset = parseTCP(data, len, parsed, offset);
                if (offset < 0) {
                    return null;
                }
            } else if (parsed.protocol == Protocol.UDP) {
                offset = parseUDP(data, len, parsed, offset);
                if (offset < 0) {
                    return null;
                }
            }
        }

        // Set payload information
        if (offset < len) {
            parsed.payloadLength = len - offset;
            parsed.payloadData = data;
            parsed.payloadOffset = offset;
        } else {
            parsed.payloadLength = 0;
            parsed.payloadData = null;
        }

        return parsed;
    }

    // Each parseX returns the new offset, or -1 on failure

    private static int parseEthernet(byte[] data, int len, ParsedPacket parsed) {
        // Ethernet header is 14 bytes
        final int ETH_HEADER_LEN = 14;

        if (len < ETH_HEADER_LEN) {
            return -1;  // Packet too short
        }

        // Parse destination MAC (bytes 0-5)
        parsed.destMac = macToString(data, 0);

        // Parse source MAC (bytes 6-11)
        parsed.srcMac = macToString(data, 6);

        // Parse EtherType (bytes 12-13, big-endian)
        parsed.etherType = readUint16BE(data, 12);

        return ETH_HEADER_LEN;
    }

    private static int parseIPv4(byte[] data, int len, ParsedPacket parsed, int offset) {
        // Minimum IPv4 header is 20 bytes
        final int MIN_IP_HEADER_LEN = 20;

        if (len < offset + MIN_IP_HEADER_LEN) {
            return -1;  // Packet too short
        }

        // First byte: version (4 bits) + IHL (4 bits)
        int versionIhl = data[offset] & 0xFF;
        parsed.ipVersion = (versionIhl >> 4) & 0x0F;
        int ihl = versionIhl & 0x0F;  // Header length in 32-bit words

        if (parsed.ipVersion != 4) {
            return -1;  // Not IPv4
        }

        int ipHeaderLen = ihl * 4;  // Convert to bytes
        if (ipHeaderLen < MIN_IP_HEADER_LEN || len < offset + ipHeaderLen) {
            return -1;
        }

        // Parse fields
        parsed.ttl = data[offset + 8] & 0xFF;
        parsed.protocol = data[offset + 9] & 0xFF;

        // Source IP (bytes 12-15) and Destination IP (bytes 16-19), copied as raw memory
        ByteBuffer b = ByteBuffer.wrap(data).order(ByteOrder.nativeOrder());
        parsed.srcIp = ipToString(b.getInt(offset + 12));
        parsed.destIp = ipToString(b.getInt(offset + 16));

        parsed.hasIp = true;
        return offset + ipHeaderLen;
    }

    private static int parseTCP(byte[] data, int len, ParsedPacket parsed, int offset) {
        // Minimum TCP header is 20 bytes
        final int MIN_TCP_HEADER_LEN = 20;

        if (len < offset + MIN_TCP_HEADER_LEN) {
            return -1;
        }

        // Source port (bytes 0-1)
        parsed.srcPort = readUint16BE(data, offset);

        // Destination port (bytes 2-3)
        parsed.destPort = readUint16BE(data, offset + 2);

        // Sequence number (bytes 4-7)
        parsed.seqNumber = readUint32BE(data, offset + 4);

        // Acknowledgment number (bytes 8-11)
        parsed.ackNumber = readUint32BE(data, offset + 8);

        // Data offset (upper 4 bits of byte 12) - header length in 32-bit words
        int dataOffset = ((data[offset + 12] & 0xFF) >> 4) & 0x0F;
        int tcpHeaderLen = dataOffset * 4;

        // Flags (byte 13)
        parsed.tcpFlags = data[offset + 13] & 0xFF;

        if (tcpHeaderLen < MIN_TCP_HEADER_LEN || len < offset + tcpHeaderLen) {
            return -1;
        }

        parsed.hasTcp = true;
        return offset + tcpHeaderLen;
    }

    private static int parseUDP(byte[] data, int len, ParsedPacket parsed, int offset) {
        // UDP header is always 8 bytes
        final int UDP_HEADER_LEN = 8;

        if (len < offset + UDP_HEADER_LEN) {
            return -1;
        }

        // Source port (bytes 0-1)
        parsed.srcPort = readUint16BE(data, offset);

        // Destination port (bytes 2-3)
        parsed.destPort = readUint16BE(data, offset + 2);

        parsed.hasUdp = true;
        return offset + UDP_HEADER_LEN;
    }

    // Network byte order (big-endian) reads
    private static int readUint16BE(byte[] d, int i) {
        return ((d[i] & 0xFF) << 8) | (d[i + 1] & 0xFF);
    }

    private static long readUint32BE(byte[] d, int i) {
        return ((long) readUint16BE(d, i) << 16) | readUint16BE(d, i + 2);
    }

    // Helper functions to convert to human-readable strings

    public static String macToString(byte[] mac, int off) {
        StringBuilder ss = new StringBuilder();
        for (int i = 0; i < 6; i++) {
            if (i > 0) ss.append(':');
            ss.append(String.format("%02x", mac[off + i] & 0xFF));
        }
        return ss.toString();
    }

    public static String ipToString(int ip) {
        // IP is stored in network byte order (big-endian)
        // We need to extract each byte
        return ((ip >>> 0) & 0xFF) + "." + ((ip >>> 8) & 0xFF) + "."
                + ((ip >>> 16) & 0xFF) + "." + ((ip >>> 24) & 0xFF);
    }

    public static String protocolToString(int protocol) {
        switch (protocol) {
            case Protocol.ICMP: return "ICMP";
            case Protocol.TCP:  return "TCP";
            case Protocol.UDP:  return "UDP";
            default: return "Unknown(" + protocol + ")";
        }
    }

    public static String tcpFlagsToString(int flags) {
        StringBuilder result = new StringBuilder();
        if ((flags & TCPFlags.SYN) != 0) result.append("SYN ");
        if ((flags & TCPFlags.ACK) != 0) result.append("ACK ");
        if ((flags & TCPFlags.FIN) != 0) result.append("FIN ");
        if ((flags & TCPFlags.RST) != 0) result.append("RST ");
        if ((flags & TCPFlags.PSH) != 0) result.append("PSH ");
        if ((flags & TCPFlags.URG) != 0) result.append("URG ");
        if (result.length() > 0) result.setLength(result.length() - 1);  // Remove trailing space
        return result.length() == 0 ? "none" : result.toString();
    }
}

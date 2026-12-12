import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Locale;

// Packet Analyzer: prints every packet layer by layer
public class Main {
    private static final String PROGRAM = "java -cp out Main";
    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault());

    static void printPacketSummary(ParsedPacket pkt, int packetNum) {
        // Format timestamp
        System.out.print("\n========== Packet #" + packetNum + " ==========\n");
        System.out.print("Time: " + TIME_FMT.format(Instant.ofEpochSecond(pkt.timestampSec))
                + String.format(".%06d", pkt.timestampUsec) + "\n");

        // Ethernet layer
        System.out.print("\n[Ethernet]\n");
        System.out.print("  Source MAC:      " + pkt.srcMac + "\n");
        System.out.print("  Destination MAC: " + pkt.destMac + "\n");
        System.out.print(String.format("  EtherType:       0x%04x", pkt.etherType));

        if (pkt.etherType == EtherType.IPv4) {
            System.out.print(" (IPv4)");
        } else if (pkt.etherType == EtherType.IPv6) {
            System.out.print(" (IPv6)");
        } else if (pkt.etherType == EtherType.ARP) {
            System.out.print(" (ARP)");
        }
        System.out.print("\n");

        // IP layer
        if (pkt.hasIp) {
            System.out.print("\n[IPv" + pkt.ipVersion + "]\n");
            System.out.print("  Source IP:      " + pkt.srcIp + "\n");
            System.out.print("  Destination IP: " + pkt.destIp + "\n");
            System.out.print("  Protocol:       " + PacketParser.protocolToString(pkt.protocol) + "\n");
            System.out.print("  TTL:            " + pkt.ttl + "\n");
        }

        // TCP layer
        if (pkt.hasTcp) {
            System.out.print("\n[TCP]\n");
            System.out.print("  Source Port:      " + pkt.srcPort + "\n");
            System.out.print("  Destination Port: " + pkt.destPort + "\n");
            System.out.print("  Sequence Number:  " + pkt.seqNumber + "\n");
            System.out.print("  Ack Number:       " + pkt.ackNumber + "\n");
            System.out.print("  Flags:            " + PacketParser.tcpFlagsToString(pkt.tcpFlags) + "\n");
        }

        // UDP layer
        if (pkt.hasUdp) {
            System.out.print("\n[UDP]\n");
            System.out.print("  Source Port:      " + pkt.srcPort + "\n");
            System.out.print("  Destination Port: " + pkt.destPort + "\n");
        }

        // Payload info
        if (pkt.payloadLength > 0) {
            System.out.print("\n[Payload]\n");
            System.out.print("  Length: " + pkt.payloadLength + " bytes\n");

            // Print first 32 bytes of payload as hex (if present)
            System.out.print("  Preview: ");
            int previewLen = Math.min(pkt.payloadLength, 32);
            for (int i = 0; i < previewLen; i++) {
                System.out.print(String.format("%02x ", pkt.payloadData[pkt.payloadOffset + i] & 0xFF));
            }
            if (pkt.payloadLength > 32) {
                System.out.print("...");
            }
            System.out.print("\n");
        }
    }

    static void printUsage(String programName) {
        System.out.print("Usage: " + programName + " <pcap_file> [max_packets]\n");
        System.out.print("\nArguments:\n");
        System.out.print("  pcap_file   - Path to a .pcap file captured by Wireshark\n");
        System.out.print("  max_packets - (Optional) Maximum number of packets to display\n");
        System.out.print("\nExample:\n");
        System.out.print("  " + programName + " capture.pcap\n");
        System.out.print("  " + programName + " capture.pcap 10\n");
    }

    public static void main(String[] args) {
        Locale.setDefault(Locale.ROOT);  // Same number formatting on every machine

        System.out.print("====================================\n");
        System.out.print("     Packet Analyzer v1.0\n");
        System.out.print("====================================\n\n");

        // Check command line arguments
        if (args.length < 1) {
            printUsage(PROGRAM);
            System.exit(1);
        }

        String filename = args[0];
        int maxPackets = -1;  // -1 means no limit

        if (args.length >= 2) {
            maxPackets = Integer.parseInt(args[1]);
        }

        // Open the PCAP file
        PcapReader reader = new PcapReader();
        if (!reader.open(filename)) {
            System.exit(1);
        }

        System.out.print("\n--- Reading packets ---\n");

        // Read and parse packets
        RawPacket rawPacket;
        int packetCount = 0;
        int parseErrors = 0;

        while ((rawPacket = reader.readNextPacket()) != null) {
            packetCount++;

            ParsedPacket parsedPacket = PacketParser.parse(rawPacket);
            if (parsedPacket != null) {
                printPacketSummary(parsedPacket, packetCount);
            } else {
                System.err.print("Warning: Failed to parse packet #" + packetCount + "\n");
                parseErrors++;
            }

            // Check if we've reached the limit
            if (maxPackets > 0 && packetCount >= maxPackets) {
                System.out.print("\n(Stopped after " + maxPackets + " packets)\n");
                break;
            }
        }

        // Summary
        System.out.print("\n====================================\n");
        System.out.print("Summary:\n");
        System.out.print("  Total packets read:  " + packetCount + "\n");
        System.out.print("  Parse errors:        " + parseErrors + "\n");
        System.out.print("====================================\n");

        reader.close();
    }
}

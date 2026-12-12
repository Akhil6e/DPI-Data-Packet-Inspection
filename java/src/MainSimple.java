import java.util.Optional;

// Simple single-threaded test version
public class MainSimple {
    public static void main(String[] args) {
        if (args.length < 1) {
            System.err.print("Usage: java -cp out MainSimple <pcap_file>\n");
            System.exit(1);
        }

        PcapReader reader = new PcapReader();
        if (!reader.open(args[0])) {
            System.exit(1);
        }

        RawPacket raw;
        int count = 0;
        int tlsCount = 0;

        System.out.print("Processing packets...\n");

        while ((raw = reader.readNextPacket()) != null) {
            count++;

            ParsedPacket parsed = PacketParser.parse(raw);
            if (parsed == null) {
                continue;
            }

            if (!parsed.hasIp) continue;

            System.out.print("Packet " + count + ": "
                    + parsed.srcIp + ":" + parsed.srcPort
                    + " -> " + parsed.destIp + ":" + parsed.destPort);

            // Try SNI extraction for HTTPS packets
            if (parsed.hasTcp && parsed.destPort == 443 && parsed.payloadLength > 0) {
                // Calculate payload offset
                int payloadOffset = 14;  // Ethernet
                int ipIhl = raw.data[14] & 0x0F;
                payloadOffset += ipIhl * 4;
                int tcpOffset = ((raw.data[payloadOffset + 12] & 0xFF) >> 4) & 0x0F;
                payloadOffset += tcpOffset * 4;

                if (payloadOffset < raw.data.length) {
                    int payloadLen = raw.data.length - payloadOffset;
                    Optional<String> sni = SNIExtractor.extract(raw.data, payloadOffset, payloadLen);
                    if (sni.isPresent()) {
                        System.out.print(" [SNI: " + sni.get() + "]");
                        tlsCount++;
                    }
                }
            }

            System.out.print("\n");
        }

        System.out.print("\nTotal packets: " + count + "\n");
        System.out.print("SNI extracted: " + tlsCount + "\n");

        reader.close();
    }
}

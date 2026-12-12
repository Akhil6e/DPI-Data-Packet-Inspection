import java.io.BufferedOutputStream;
import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

// Working DPI Engine - Simplified but functional
public class MainWorking {

    // Simplified connection tracking
    static class Flow {
        FiveTuple tuple;
        AppType appType = AppType.UNKNOWN;
        String sni = "";
        long packets = 0;
        long bytes = 0;
        boolean blocked = false;
    }

    // Blocking rules
    static class BlockingRules {
        Set<Integer> blockedIps = new HashSet<>();
        Set<AppType> blockedApps = new HashSet<>();
        List<String> blockedDomains = new ArrayList<>();  // Simple substring match

        void blockIP(String ip) {
            blockedIps.add(RuleManager.parseIP(ip));
            System.out.print("[Rules] Blocked IP: " + ip + "\n");
        }

        void blockApp(String app) {
            for (AppType a : AppType.values()) {
                if (a.toString().equals(app)) {
                    blockedApps.add(a);
                    System.out.print("[Rules] Blocked app: " + app + "\n");
                    return;
                }
            }
            System.err.print("[Rules] Unknown app: " + app + "\n");
        }

        void blockDomain(String domain) {
            blockedDomains.add(domain);
            System.out.print("[Rules] Blocked domain: " + domain + "\n");
        }

        boolean isBlocked(int srcIp, AppType app, String sni) {
            if (blockedIps.contains(srcIp)) return true;
            if (blockedApps.contains(app)) return true;
            for (String dom : blockedDomains) {
                if (sni.contains(dom)) return true;
            }
            return false;
        }
    }

    static void printUsage(String prog) {
        System.out.print("""

DPI Engine - Deep Packet Inspection System
==========================================

Usage: %1$s <input.pcap> <output.pcap> [options]

Options:
  --block-ip <ip>        Block traffic from source IP
  --block-app <app>      Block application (YouTube, Facebook, etc.)
  --block-domain <dom>   Block domain (substring match)

Example:
  %1$s capture.pcap filtered.pcap --block-app YouTube --block-ip 192.168.1.50
""".formatted(prog));
    }

    public static void main(String[] args) throws IOException {
        Locale.setDefault(Locale.ROOT);  // Same number formatting on every machine
        // Print the UTF-8 box characters correctly whatever the shell locale
        System.setOut(new PrintStream(new FileOutputStream(FileDescriptor.out), true, StandardCharsets.UTF_8));

        if (args.length < 2) {
            printUsage("java -cp out MainWorking");
            System.exit(1);
        }

        String inputFile = args[0];
        String outputFile = args[1];

        BlockingRules rules = new BlockingRules();

        // Parse options
        for (int i = 2; i < args.length; i++) {
            String arg = args[i];
            if (arg.equals("--block-ip") && i + 1 < args.length) {
                rules.blockIP(args[++i]);
            } else if (arg.equals("--block-app") && i + 1 < args.length) {
                rules.blockApp(args[++i]);
            } else if (arg.equals("--block-domain") && i + 1 < args.length) {
                rules.blockDomain(args[++i]);
            }
        }

        System.out.print("\n");
        System.out.print("╔══════════════════════════════════════════════════════════════╗\n");
        System.out.print("║                    DPI ENGINE v1.0                            ║\n");
        System.out.print("╚══════════════════════════════════════════════════════════════╝\n\n");

        // Open input
        PcapReader reader = new PcapReader();
        if (!reader.open(inputFile)) {
            System.exit(1);
        }

        // Open output
        OutputStream output;
        try {
            output = new BufferedOutputStream(new FileOutputStream(outputFile));
        } catch (IOException e) {
            System.err.print("Error: Cannot open output file\n");
            System.exit(1);
            return;
        }

        // Write PCAP header
        output.write(reader.getGlobalHeader().toBytes());

        // Flow table
        Map<FiveTuple, Flow> flows = new HashMap<>();

        // Statistics
        long totalPackets = 0;
        long forwarded = 0;
        long dropped = 0;
        Map<AppType, Long> appStats = new HashMap<>();

        RawPacket raw;

        System.out.print("[DPI] Processing packets...\n");

        while ((raw = reader.readNextPacket()) != null) {
            totalPackets++;

            ParsedPacket parsed = PacketParser.parse(raw);
            if (parsed == null) continue;
            if (!parsed.hasIp || (!parsed.hasTcp && !parsed.hasUdp)) continue;

            // Create five-tuple
            FiveTuple tuple = new FiveTuple(
                    RuleManager.parseIP(parsed.srcIp),
                    RuleManager.parseIP(parsed.destIp),
                    parsed.srcPort,
                    parsed.destPort,
                    parsed.protocol);

            // Get or create flow
            Flow flow = flows.computeIfAbsent(tuple, k -> new Flow());
            if (flow.packets == 0) {
                flow.tuple = tuple;
            }
            flow.packets++;
            flow.bytes += raw.data.length;

            // Try SNI extraction - even for flows already marked as generic HTTPS
            if ((flow.appType == AppType.UNKNOWN || flow.appType == AppType.HTTPS) &&
                flow.sni.isEmpty() && parsed.hasTcp && parsed.destPort == 443) {

                int payloadOffset = 14;
                int ipIhl = raw.data[14] & 0x0F;
                payloadOffset += ipIhl * 4;

                if (payloadOffset + 12 < raw.data.length) {
                    int tcpOffset = ((raw.data[payloadOffset + 12] & 0xFF) >> 4) & 0x0F;
                    payloadOffset += tcpOffset * 4;

                    if (payloadOffset < raw.data.length) {
                        int payloadLen = raw.data.length - payloadOffset;
                        if (payloadLen > 5) {  // Minimum TLS record header
                            Optional<String> sni = SNIExtractor.extract(raw.data, payloadOffset, payloadLen);
                            if (sni.isPresent()) {
                                flow.sni = sni.get();
                                flow.appType = AppType.sniToAppType(sni.get());
                            }
                        }
                    }
                }
            }

            // HTTP Host extraction
            if ((flow.appType == AppType.UNKNOWN || flow.appType == AppType.HTTP) &&
                flow.sni.isEmpty() && parsed.hasTcp && parsed.destPort == 80) {

                int payloadOffset = 14;
                int ipIhl = raw.data[14] & 0x0F;
                payloadOffset += ipIhl * 4;

                if (payloadOffset + 12 < raw.data.length) {
                    int tcpOffset = ((raw.data[payloadOffset + 12] & 0xFF) >> 4) & 0x0F;
                    payloadOffset += tcpOffset * 4;

                    if (payloadOffset < raw.data.length) {
                        int payloadLen = raw.data.length - payloadOffset;
                        Optional<String> host = HTTPHostExtractor.extract(raw.data, payloadOffset, payloadLen);
                        if (host.isPresent()) {
                            flow.sni = host.get();
                            flow.appType = AppType.sniToAppType(host.get());
                        }
                    }
                }
            }

            // DNS classification
            if (flow.appType == AppType.UNKNOWN &&
                (parsed.destPort == 53 || parsed.srcPort == 53)) {
                flow.appType = AppType.DNS;
            }

            // Port-based fallback
            if (flow.appType == AppType.UNKNOWN) {
                if (parsed.destPort == 443) flow.appType = AppType.HTTPS;
                else if (parsed.destPort == 80) flow.appType = AppType.HTTP;
            }

            // Check blocking rules
            if (!flow.blocked) {
                flow.blocked = rules.isBlocked(tuple.srcIp(), flow.appType, flow.sni);
                if (flow.blocked) {
                    System.out.print("[BLOCKED] " + parsed.srcIp + " -> " + parsed.destIp
                            + " (" + flow.appType);
                    if (!flow.sni.isEmpty()) System.out.print(": " + flow.sni);
                    System.out.print(")\n");
                }
            }

            // Update app stats
            appStats.merge(flow.appType, 1L, Long::sum);

            // Forward or drop
            if (flow.blocked) {
                dropped++;
            } else {
                forwarded++;
                // Write to output
                PcapPacketHeader pktHdr = new PcapPacketHeader();
                pktHdr.tsSec = raw.header.tsSec;
                pktHdr.tsUsec = raw.header.tsUsec;
                pktHdr.inclLen = raw.data.length;
                pktHdr.origLen = raw.data.length;
                output.write(pktHdr.toBytes());
                output.write(raw.data);
            }
        }

        reader.close();
        output.close();

        // Print report
        System.out.print("\n");
        System.out.print("╔══════════════════════════════════════════════════════════════╗\n");
        System.out.print("║                      PROCESSING REPORT                       ║\n");
        System.out.print("╠══════════════════════════════════════════════════════════════╣\n");
        System.out.print(String.format("║ Total Packets:      %10d                             ║\n", totalPackets));
        System.out.print(String.format("║ Forwarded:          %10d                             ║\n", forwarded));
        System.out.print(String.format("║ Dropped:            %10d                             ║\n", dropped));
        System.out.print(String.format("║ Active Flows:       %10d                             ║\n", flows.size()));
        System.out.print("╠══════════════════════════════════════════════════════════════╣\n");
        System.out.print("║                    APPLICATION BREAKDOWN                     ║\n");
        System.out.print("╠══════════════════════════════════════════════════════════════╣\n");

        // Sort by count
        List<Map.Entry<AppType, Long>> sortedApps = new ArrayList<>(appStats.entrySet());
        sortedApps.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));

        for (Map.Entry<AppType, Long> e : sortedApps) {
            double pct = 100.0 * e.getValue() / totalPackets;
            String bar = "#".repeat((int) (pct / 5));

            System.out.print(String.format("║ %-15s%8d %5.1f%% %-20s  ║\n", e.getKey(), e.getValue(), pct, bar));
        }

        System.out.print("╚══════════════════════════════════════════════════════════════╝\n");

        // List unique SNIs
        System.out.print("\n[Detected Applications/Domains]\n");
        Map<String, AppType> uniqueSnis = new HashMap<>();
        for (Flow flow : flows.values()) {
            if (!flow.sni.isEmpty()) {
                uniqueSnis.put(flow.sni, flow.appType);
            }
        }
        for (Map.Entry<String, AppType> e : uniqueSnis.entrySet()) {
            System.out.print("  - " + e.getKey() + " -> " + e.getValue() + "\n");
        }

        System.out.print("\nOutput written to: " + outputFile + "\n");
    }
}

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
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

// Multi-threaded DPI Engine
// Architecture: Reader -> LB threads -> FP threads -> Output
// Threads pass packets to each other through ThreadSafeQueue.
public class DpiMt {

    // =========================================================================
    // Packet Job - Contains all packet data (self-contained)
    // =========================================================================
    static class Packet {
        int id;
        long tsSec;
        long tsUsec;
        FiveTuple tuple;
        byte[] data;
        int tcpFlags;
        int payloadOffset;
        int payloadLength;
    }

    // =========================================================================
    // Flow Entry
    // =========================================================================
    static class FlowEntry {
        FiveTuple tuple;
        AppType appType = AppType.UNKNOWN;
        String sni = "";
        long packets = 0;
        long bytes = 0;
        boolean blocked = false;
        boolean classified = false;
    }

    // =========================================================================
    // Blocking Rules
    // =========================================================================
    static class Rules {
        private final Set<Integer> blockedIps = new HashSet<>();
        private final Set<AppType> blockedApps = new HashSet<>();
        private final List<String> blockedDomains = new ArrayList<>();

        synchronized void blockIP(String ip) {
            blockedIps.add(RuleManager.parseIP(ip));
            System.out.print("[Rules] Blocked IP: " + ip + "\n");
        }

        // Filled before the threads start and only read afterwards, so no lock needed
        private final Map<AppType, Shaper> throttles = new HashMap<>();

        static AppType appByName(String app) {
            for (AppType a : AppType.values()) {
                if (a.toString().equals(app)) return a;
            }
            System.err.print("[Rules] Unknown app: " + app + "\n");
            return null;
        }

        synchronized void blockApp(String app) {
            AppType a = appByName(app);
            if (a == null) return;
            blockedApps.add(a);
            System.out.print("[Rules] Blocked app: " + app + "\n");
        }

        synchronized void throttleApp(String app, long kbps) {
            AppType a = appByName(app);
            if (a == null) return;
            throttles.put(a, new Shaper(kbps));
            System.out.print("[Rules] Throttled app: " + app + " to " + kbps + " kbps\n");
        }

        Shaper shaperFor(AppType app) { return throttles.get(app); }

        synchronized void blockDomain(String domain) {
            blockedDomains.add(domain);
            System.out.print("[Rules] Blocked domain: " + domain + "\n");
        }

        synchronized boolean isBlocked(int srcIp, AppType app, String sni) {
            if (blockedIps.contains(srcIp)) return true;
            if (blockedApps.contains(app)) return true;
            for (String dom : blockedDomains) {
                if (sni.contains(dom)) return true;
            }
            return false;
        }
    }

    // =========================================================================
    // Bandwidth shaper (one per throttled app, shared by all FP threads)
    // Delays packets by rewriting their timestamps: each packet leaves when the
    // previous one has finished "sending" at the configured rate.
    // =========================================================================
    static class Shaper {
        private final long kbps;
        private long linkFreeUs = 0;  // capture time (µs) when the link is free again

        Shaper(long kbps) { this.kbps = kbps; }

        // Returns the packet's new timestamp in µs.
        // shortcut: unbounded queue, so delay keeps growing while traffic exceeds the rate; a real shaper drops once its queue is full.
        synchronized long depart(long arrivalUs, int bytes) {
            long start = Math.max(arrivalUs, linkFreeUs);
            linkFreeUs = start + bytes * 8_000L / kbps;  // bytes*8 bits / (kbps*1000 bit/s), in µs
            return linkFreeUs;
        }
    }

    // =========================================================================
    // Statistics (thread-safe)
    // =========================================================================
    static class Stats {
        final AtomicLong totalPackets = new AtomicLong();
        final AtomicLong totalBytes = new AtomicLong();
        final AtomicLong forwarded = new AtomicLong();
        final AtomicLong dropped = new AtomicLong();
        final AtomicLong throttled = new AtomicLong();
        final AtomicLong maxDelayUs = new AtomicLong();
        final AtomicLong tcpPackets = new AtomicLong();
        final AtomicLong udpPackets = new AtomicLong();

        // Per-app stats (protected by appMutex)
        final Object appMutex = new Object();
        final Map<AppType, Long> appCounts = new HashMap<>();
        final Map<String, AppType> detectedSnis = new HashMap<>();

        void recordApp(AppType app, String sni) {
            synchronized (appMutex) {
                appCounts.merge(app, 1L, Long::sum);
                if (!sni.isEmpty()) {
                    detectedSnis.put(sni, app);
                }
            }
        }
    }

    // =========================================================================
    // Fast Path Processor (one per FP thread)
    // =========================================================================
    static class FastPath {
        private final int id;
        private final Rules rules;
        private final Stats stats;
        private final ThreadSafeQueue<Packet> outputQueue;
        private final ThreadSafeQueue<Packet> inputQueue = new ThreadSafeQueue<>();
        private final Map<FiveTuple, FlowEntry> flows = new HashMap<>();

        private volatile boolean running = false;
        private Thread thread;
        private final AtomicLong processed = new AtomicLong();

        FastPath(int id, Rules rules, Stats stats, ThreadSafeQueue<Packet> outputQueue) {
            this.id = id;
            this.rules = rules;
            this.stats = stats;
            this.outputQueue = outputQueue;
        }

        void start() {
            running = true;
            thread = new Thread(this::run);
            thread.start();
        }

        void stop() {
            running = false;
            inputQueue.shutdown();
            join(thread);
        }

        ThreadSafeQueue<Packet> queue() { return inputQueue; }

        long processed() { return processed.get(); }

        private void run() {
            while (running) {
                Optional<Packet> pktOpt = inputQueue.popWithTimeout(100);
                if (pktOpt.isEmpty()) continue;

                processed.incrementAndGet();
                Packet pkt = pktOpt.get();

                // Get or create flow
                FlowEntry flow = flows.computeIfAbsent(pkt.tuple.canonical(), k -> new FlowEntry());
                if (flow.packets == 0) {
                    flow.tuple = pkt.tuple;
                }
                flow.packets++;
                flow.bytes += pkt.data.length;

                // Try to classify if not done yet
                if (!flow.classified) {
                    classifyFlow(pkt, flow);
                }

                // Check blocking
                if (!flow.blocked) {
                    flow.blocked = rules.isBlocked(pkt.tuple.srcIp(), flow.appType, flow.sni);
                }

                // Record stats
                stats.recordApp(flow.appType, flow.sni);

                // Forward or drop
                if (flow.blocked) {
                    stats.dropped.incrementAndGet();
                } else {
                    Shaper shaper = rules.shaperFor(flow.appType);
                    if (shaper != null) {
                        long arrivalUs = pkt.tsSec * 1_000_000L + pkt.tsUsec;
                        long departUs = shaper.depart(arrivalUs, pkt.data.length);
                        pkt.tsSec = departUs / 1_000_000L;
                        pkt.tsUsec = departUs % 1_000_000L;
                        stats.throttled.incrementAndGet();
                        stats.maxDelayUs.accumulateAndGet(departUs - arrivalUs, Math::max);
                    }
                    stats.forwarded.incrementAndGet();
                    outputQueue.push(pkt);
                }
            }
        }

        private void classifyFlow(Packet pkt, FlowEntry flow) {
            // Try SNI extraction for HTTPS
            if (pkt.tuple.dstPort() == 443 && pkt.payloadLength > 5) {
                Optional<String> sni = SNIExtractor.extract(pkt.data, pkt.payloadOffset, pkt.payloadLength);
                if (sni.isPresent()) {
                    flow.sni = sni.get();
                    flow.appType = AppType.sniToAppType(sni.get());
                    flow.classified = true;
                    return;
                }
            }

            // Try HTTP Host extraction
            if (pkt.tuple.dstPort() == 80 && pkt.payloadLength > 10) {
                Optional<String> host = HTTPHostExtractor.extract(pkt.data, pkt.payloadOffset, pkt.payloadLength);
                if (host.isPresent()) {
                    flow.sni = host.get();
                    flow.appType = AppType.sniToAppType(host.get());
                    flow.classified = true;
                    return;
                }
            }

            // DNS
            if (pkt.tuple.dstPort() == 53 || pkt.tuple.srcPort() == 53) {
                flow.appType = AppType.DNS;
                flow.classified = true;
                return;
            }

            // Port-based fallback (but don't mark as classified - might get SNI later)
            if (pkt.tuple.dstPort() == 443) {
                flow.appType = AppType.HTTPS;
            } else if (pkt.tuple.dstPort() == 80) {
                flow.appType = AppType.HTTP;
            }
        }
    }

    // =========================================================================
    // Load Balancer (one per LB thread)
    // =========================================================================
    static class LoadBalancer {
        private final int id;
        private final List<FastPath> fps;
        private final int numFps;
        private final ThreadSafeQueue<Packet> inputQueue = new ThreadSafeQueue<>();

        private volatile boolean running = false;
        private Thread thread;
        private final AtomicLong dispatched = new AtomicLong();

        LoadBalancer(int id, List<FastPath> fps) {
            this.id = id;
            this.fps = fps;
            this.numFps = fps.size();
        }

        void start() {
            running = true;
            thread = new Thread(this::run);
            thread.start();
        }

        void stop() {
            running = false;
            inputQueue.shutdown();
            join(thread);
        }

        ThreadSafeQueue<Packet> queue() { return inputQueue; }

        long dispatched() { return dispatched.get(); }

        private void run() {
            while (running) {
                Optional<Packet> pktOpt = inputQueue.popWithTimeout(100);
                if (pktOpt.isEmpty()) continue;

                // Hash to select FP
                int fpIdx = (int) Long.remainderUnsigned(pktOpt.get().tuple.canonical().hash(), numFps);

                fps.get(fpIdx).queue().push(pktOpt.get());
                dispatched.incrementAndGet();
            }
        }
    }

    // =========================================================================
    // DPI Engine
    // =========================================================================
    static class DPIEngine {
        static class Config {
            int numLbs = 2;
            int fpsPerLb = 2;
        }

        private final Config config;
        private final Rules rules = new Rules();
        private final Stats stats = new Stats();
        private final ThreadSafeQueue<Packet> outputQueue = new ThreadSafeQueue<>();
        private final List<FastPath> fps = new ArrayList<>();
        private final List<LoadBalancer> lbs = new ArrayList<>();

        DPIEngine(Config cfg) {
            this.config = cfg;
            int totalFps = cfg.numLbs * cfg.fpsPerLb;

            System.out.print("\n");
            System.out.print("╔══════════════════════════════════════════════════════════════╗\n");
            System.out.print("║              DPI ENGINE v2.0 (Multi-threaded)                 ║\n");
            System.out.print("╠══════════════════════════════════════════════════════════════╣\n");
            System.out.print(String.format("║ Load Balancers: %2d    FPs per LB: %2d    Total FPs: %2d     ║\n",
                    cfg.numLbs, cfg.fpsPerLb, totalFps));
            System.out.print("╚══════════════════════════════════════════════════════════════╝\n\n");

            // Create FP threads
            for (int i = 0; i < totalFps; i++) {
                fps.add(new FastPath(i, rules, stats, outputQueue));
            }

            // Create LB threads, each managing a subset of FPs
            for (int lb = 0; lb < cfg.numLbs; lb++) {
                int start = lb * cfg.fpsPerLb;
                lbs.add(new LoadBalancer(lb, new ArrayList<>(fps.subList(start, start + cfg.fpsPerLb))));
            }
        }

        void blockIP(String ip) { rules.blockIP(ip); }
        void blockApp(String app) { rules.blockApp(app); }
        void blockDomain(String dom) { rules.blockDomain(dom); }
        void throttleApp(String app, long kbps) { rules.throttleApp(app, kbps); }

        boolean process(String inputFile, String outputFile) {
            // Open input
            PcapReader reader = new PcapReader();
            if (!reader.open(inputFile)) return false;

            // Open output
            OutputStream output;
            try {
                output = new BufferedOutputStream(new FileOutputStream(outputFile));
                // Write PCAP header
                output.write(reader.getGlobalHeader().toBytes());
            } catch (IOException e) {
                System.err.print("Cannot open output file\n");
                return false;
            }

            // Start all threads
            for (FastPath fp : fps) fp.start();
            for (LoadBalancer lb : lbs) lb.start();

            // Start output writer thread
            AtomicBoolean outputRunning = new AtomicBoolean(true);
            Thread outputThread = new Thread(() -> {
                while (outputRunning.get() || outputQueue.size() > 0) {
                    Optional<Packet> pktOpt = outputQueue.popWithTimeout(50);
                    if (pktOpt.isEmpty()) continue;

                    PcapPacketHeader phdr = new PcapPacketHeader();
                    phdr.tsSec = pktOpt.get().tsSec;
                    phdr.tsUsec = pktOpt.get().tsUsec;
                    phdr.inclLen = pktOpt.get().data.length;
                    phdr.origLen = pktOpt.get().data.length;

                    try {
                        output.write(phdr.toBytes());
                        output.write(pktOpt.get().data);
                    } catch (IOException ignored) {
                        // A failed write is not reported
                    }
                }
            });
            outputThread.start();

            // Read and dispatch packets
            System.out.print("[Reader] Processing packets...\n");
            RawPacket raw;
            int pktId = 0;

            while ((raw = reader.readNextPacket()) != null) {
                ParsedPacket parsed = PacketParser.parse(raw);
                if (parsed == null) continue;
                if (!parsed.hasIp || (!parsed.hasTcp && !parsed.hasUdp)) continue;

                // Create packet
                Packet pkt = new Packet();
                pkt.id = pktId++;
                pkt.tsSec = raw.header.tsSec;
                pkt.tsUsec = raw.header.tsUsec;
                pkt.tcpFlags = parsed.tcpFlags;
                pkt.data = raw.data;

                // Parse 5-tuple
                pkt.tuple = new FiveTuple(
                        RuleManager.parseIP(parsed.srcIp),
                        RuleManager.parseIP(parsed.destIp),
                        parsed.srcPort,
                        parsed.destPort,
                        parsed.protocol);

                // Calculate payload offset
                pkt.payloadOffset = 14;  // Ethernet
                if (pkt.data.length > 14) {
                    int ipIhl = pkt.data[14] & 0x0F;
                    pkt.payloadOffset += ipIhl * 4;

                    if (parsed.hasTcp && pkt.payloadOffset + 12 < pkt.data.length) {
                        int tcpOff = ((pkt.data[pkt.payloadOffset + 12] & 0xFF) >> 4) & 0x0F;
                        pkt.payloadOffset += tcpOff * 4;
                    } else if (parsed.hasUdp) {
                        pkt.payloadOffset += 8;
                    }

                    if (pkt.payloadOffset < pkt.data.length) {
                        pkt.payloadLength = pkt.data.length - pkt.payloadOffset;
                    } else {
                        pkt.payloadLength = 0;
                    }
                }

                // Update stats
                stats.totalPackets.incrementAndGet();
                stats.totalBytes.addAndGet(pkt.data.length);
                if (parsed.hasTcp) stats.tcpPackets.incrementAndGet();
                else if (parsed.hasUdp) stats.udpPackets.incrementAndGet();

                // Dispatch to LB (hash-based)
                int lbIdx = (int) Long.remainderUnsigned(pkt.tuple.canonical().hash(), lbs.size());
                lbs.get(lbIdx).queue().push(pkt);
            }

            System.out.print("[Reader] Done reading " + pktId + " packets\n");
            reader.close();

            // Wait for queues to drain
            sleep(500);

            // Stop all threads
            for (LoadBalancer lb : lbs) lb.stop();
            for (FastPath fp : fps) fp.stop();

            outputRunning.set(false);
            outputQueue.shutdown();
            join(outputThread);

            try {
                output.close();
            } catch (IOException ignored) {
                // Nothing useful to do if closing fails
            }

            // Print report
            printReport();

            return true;
        }

        private void printReport() {
            System.out.print("\n");
            System.out.print("╔══════════════════════════════════════════════════════════════╗\n");
            System.out.print("║                      PROCESSING REPORT                        ║\n");
            System.out.print("╠══════════════════════════════════════════════════════════════╣\n");
            System.out.print(String.format("║ Total Packets:      %12d                           ║\n", stats.totalPackets.get()));
            System.out.print(String.format("║ Total Bytes:        %12d                           ║\n", stats.totalBytes.get()));
            System.out.print(String.format("║ TCP Packets:        %12d                           ║\n", stats.tcpPackets.get()));
            System.out.print(String.format("║ UDP Packets:        %12d                           ║\n", stats.udpPackets.get()));
            System.out.print("╠══════════════════════════════════════════════════════════════╣\n");
            System.out.print(String.format("║ Forwarded:          %12d                           ║\n", stats.forwarded.get()));
            System.out.print(String.format("║ Dropped:            %12d                           ║\n", stats.dropped.get()));
            System.out.print(String.format("║ Throttled:          %12d                           ║\n", stats.throttled.get()));
            System.out.print(String.format("║ Max added delay ms: %12d                           ║\n", stats.maxDelayUs.get() / 1000));

            // Thread stats
            System.out.print("╠══════════════════════════════════════════════════════════════╣\n");
            System.out.print("║ THREAD STATISTICS                                             ║\n");
            for (int i = 0; i < lbs.size(); i++) {
                System.out.print(String.format("║   LB%d dispatched:   %12d                           ║\n", i, lbs.get(i).dispatched()));
            }
            for (int i = 0; i < fps.size(); i++) {
                System.out.print(String.format("║   FP%d processed:    %12d                           ║\n", i, fps.get(i).processed()));
            }

            // App distribution
            System.out.print("╠══════════════════════════════════════════════════════════════╣\n");
            System.out.print("║                   APPLICATION BREAKDOWN                       ║\n");
            System.out.print("╠══════════════════════════════════════════════════════════════╣\n");

            synchronized (stats.appMutex) {
                List<Map.Entry<AppType, Long>> sortedApps = new ArrayList<>(stats.appCounts.entrySet());
                sortedApps.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));

                long total = stats.totalPackets.get();
                for (Map.Entry<AppType, Long> e : sortedApps) {
                    double pct = total > 0 ? (100.0 * e.getValue() / total) : 0;
                    String barStr = "#".repeat((int) (pct / 5));

                    System.out.print(String.format("║ %-15s%8d %5.1f%% %-20s  ║\n", e.getKey(), e.getValue(), pct, barStr));
                }

                System.out.print("╚══════════════════════════════════════════════════════════════╝\n");

                // Detected SNIs
                if (!stats.detectedSnis.isEmpty()) {
                    System.out.print("\n[Detected Domains/SNIs]\n");
                    for (Map.Entry<String, AppType> e : stats.detectedSnis.entrySet()) {
                        System.out.print("  - " + e.getKey() + " -> " + e.getValue() + "\n");
                    }
                }
            }
        }
    }

    static void join(Thread t) {
        if (t == null) return;
        try {
            t.join();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    static void sleep(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    // =========================================================================
    // Main
    // =========================================================================
    static void printUsage(String prog) {
        System.out.print("""

DPI Engine v2.0 - Multi-threaded Deep Packet Inspection
========================================================

Usage: %1$s <input.pcap> <output.pcap> [options]

Options:
  --block-ip <ip>        Block source IP
  --block-app <app>      Block application (YouTube, Facebook, etc.)
  --block-domain <dom>   Block domain (substring match)
  --throttle-app <app> <kbps>
                         Limit an app to <kbps> kilobits/s by delaying its
                         packets (rewrites output timestamps)
  --lbs <n>              Number of load balancer threads (default: 2)
  --fps <n>              FP threads per LB (default: 2)

Example:
  %1$s capture.pcap filtered.pcap --block-app YouTube --block-ip 192.168.1.50
""".formatted(prog));
    }

    public static void main(String[] args) {
        Locale.setDefault(Locale.ROOT);  // Same number formatting on every machine
        // Print the UTF-8 box characters correctly whatever the shell locale
        System.setOut(new PrintStream(new FileOutputStream(FileDescriptor.out), true, StandardCharsets.UTF_8));

        if (args.length < 2) {
            printUsage("java -cp out DpiMt");
            System.exit(1);
        }

        String input = args[0];
        String output = args[1];

        DPIEngine.Config cfg = new DPIEngine.Config();
        List<String> blockIps = new ArrayList<>(), blockApps = new ArrayList<>(), blockDomains = new ArrayList<>();
        Map<String, Long> throttleApps = new HashMap<>();

        for (int i = 2; i < args.length; i++) {
            String arg = args[i];
            if (arg.equals("--block-ip") && i + 1 < args.length) blockIps.add(args[++i]);
            else if (arg.equals("--block-app") && i + 1 < args.length) blockApps.add(args[++i]);
            else if (arg.equals("--block-domain") && i + 1 < args.length) blockDomains.add(args[++i]);
            else if (arg.equals("--throttle-app") && i + 2 < args.length) {
                String app = args[++i];
                long kbps;
                try {
                    kbps = Long.parseLong(args[++i]);
                } catch (NumberFormatException e) {
                    kbps = 0;
                }
                if (kbps <= 0) {
                    System.err.print("--throttle-app needs a positive kbps value, got: " + args[i] + "\n");
                    System.exit(1);
                }
                throttleApps.put(app, kbps);
            }
            else if (arg.equals("--lbs") && i + 1 < args.length) cfg.numLbs = Integer.parseInt(args[++i]);
            else if (arg.equals("--fps") && i + 1 < args.length) cfg.fpsPerLb = Integer.parseInt(args[++i]);
        }

        DPIEngine engine = new DPIEngine(cfg);

        for (String ip : blockIps) engine.blockIP(ip);
        for (String app : blockApps) engine.blockApp(app);
        for (String dom : blockDomains) engine.blockDomain(dom);
        throttleApps.forEach(engine::throttleApp);

        if (!engine.process(input, output)) {
            System.exit(1);
        }

        System.out.print("\nOutput written to: " + output + "\n");
    }
}

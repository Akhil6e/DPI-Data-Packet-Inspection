import java.io.BufferedOutputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.util.Optional;

// ============================================================================
// DPI Engine - Main orchestrator
// ============================================================================
//
// Architecture Overview:
//
//   +------------------+
//   |   PCAP Reader    |  (Reads packets from input file)
//   +--------+---------+
//            |
//            v (hash to select LB)
//   +--------+----------+
//   |   Load Balancers  |  (2 LB threads)
//   |   LB0      LB1    |
//   +----+--------+-----+
//        |        |
//        v        v (hash to select FP within LB's pool)
//   +----+--------+-----+
//   |  Fast Path Procs  |  (4 FP threads, 2 per LB)
//   |  FP0 FP1  FP2 FP3 |
//   +----+--------+-----+
//        |        |
//        v        v
//   +----+--------+-----+
//   |   Output Queue    |  (Packets to forward)
//   +----+--------+-----+
//        |
//        v
//   +----+--------+-----+
//   |   Output Writer   |  (Writes to output PCAP)
//   +-------------------+
//
// ============================================================================
public class DPIEngine {

    // Configuration
    public static class Config {
        public int numLoadBalancers = 2;
        public int fpsPerLb = 2;
        public int queueSize = 10000;
        public String rulesFile = "";
        public boolean verbose = false;
    }

    private final Config config;

    // Shared components
    private RuleManager ruleManager;
    private GlobalConnectionTable globalConnTable;

    // Thread pools
    private FPManager fpManager;
    private LBManager lbManager;

    // Output handling
    private final ThreadSafeQueue<PacketJob> outputQueue = new ThreadSafeQueue<>(10000);
    private Thread outputThread;
    private OutputStream outputFile;
    private final Object outputMutex = new Object();

    // Statistics
    private final DPIStats stats = new DPIStats();

    // Control
    private volatile boolean running = false;
    private volatile boolean processingComplete = false;

    // Reader thread (separate for PCAP input)
    private Thread readerThread;

    public DPIEngine(Config config) {
        this.config = config;

        System.out.print("\n");
        System.out.print("╔══════════════════════════════════════════════════════════════╗\n");
        System.out.print("║                    DPI ENGINE v1.0                            ║\n");
        System.out.print("║               Deep Packet Inspection System                   ║\n");
        System.out.print("╠══════════════════════════════════════════════════════════════╣\n");
        System.out.print("║ Configuration:                                                ║\n");
        System.out.print(String.format("║   Load Balancers:    %3d                                       ║\n", config.numLoadBalancers));
        System.out.print(String.format("║   FPs per LB:        %3d                                       ║\n", config.fpsPerLb));
        System.out.print(String.format("║   Total FP threads:  %3d                                       ║\n", config.numLoadBalancers * config.fpsPerLb));
        System.out.print("╚══════════════════════════════════════════════════════════════╝\n");
    }

    // Initialize the engine (create threads, queues)
    public boolean initialize() {
        // Create rule manager
        ruleManager = new RuleManager();

        // Load rules if specified
        if (!config.rulesFile.isEmpty()) {
            ruleManager.loadRules(config.rulesFile);
        }

        // Create FP manager (creates FP threads and their queues)
        int totalFps = config.numLoadBalancers * config.fpsPerLb;
        fpManager = new FPManager(totalFps, ruleManager, this::handleOutput);

        // Create LB manager (creates LB threads, connects to FP queues)
        lbManager = new LBManager(config.numLoadBalancers, config.fpsPerLb, fpManager.getQueuePtrs());

        // Create global connection table
        globalConnTable = new GlobalConnectionTable(totalFps);
        for (int i = 0; i < totalFps; i++) {
            globalConnTable.registerTracker(i, fpManager.getFP(i).getConnectionTracker());
        }

        System.out.println("[DPIEngine] Initialized successfully");
        return true;
    }

    // Start the engine (starts all threads)
    public void start() {
        if (running) return;

        running = true;
        processingComplete = false;

        // Start output thread
        outputThread = new Thread(this::outputThreadFunc);
        outputThread.start();

        // Start FP threads
        fpManager.startAll();

        // Start LB threads
        lbManager.startAll();

        System.out.println("[DPIEngine] All threads started");
    }

    // Stop the engine (stops all threads)
    public void stop() {
        if (!running) return;

        running = false;

        // Stop LB threads first (they feed FPs)
        if (lbManager != null) {
            lbManager.stopAll();
        }

        // Stop FP threads
        if (fpManager != null) {
            fpManager.stopAll();
        }

        // Stop output thread
        outputQueue.shutdown();
        join(outputThread);

        System.out.println("[DPIEngine] All threads stopped");
    }

    // Wait for processing to complete
    public void waitForCompletion() {
        // Wait for reader to finish
        join(readerThread);

        // Wait a bit for queues to drain
        sleep(500);

        // Signal completion
        processingComplete = true;
    }

    // Process a PCAP file
    // inputFile: Path to input PCAP (user traffic)
    // outputFile: Path to output PCAP (forwarded traffic)
    public boolean processFile(String inputFile, String outputFilePath) {
        System.out.print("\n[DPIEngine] Processing: " + inputFile + "\n");
        System.out.print("[DPIEngine] Output to:  " + outputFilePath + "\n\n");

        // Initialize if not already done
        if (ruleManager == null) {
            if (!initialize()) {
                return false;
            }
        }

        // Open output file
        try {
            outputFile = new BufferedOutputStream(new FileOutputStream(outputFilePath));
        } catch (IOException e) {
            System.err.println("[DPIEngine] Error: Cannot open output file");
            return false;
        }

        // Start processing threads
        start();

        // Start reader thread
        readerThread = new Thread(() -> readerThreadFunc(inputFile));
        readerThread.start();

        // Wait for completion
        waitForCompletion();

        // Give some time for final packets to process
        sleep(200);

        // Stop all threads
        stop();

        // Close output file
        synchronized (outputMutex) {
            if (outputFile != null) {
                try { outputFile.close(); } catch (IOException ignored) { }
                outputFile = null;
            }
        }

        // Print final report
        System.out.print(generateReport());
        System.out.print(fpManager.generateClassificationReport());

        return true;
    }

    // Reader function
    private void readerThreadFunc(String inputFile) {
        PcapReader reader = new PcapReader();

        if (!reader.open(inputFile)) {
            System.err.println("[Reader] Error: Cannot open input file");
            return;
        }

        // Write PCAP header to output
        writeOutputHeader(reader.getGlobalHeader());

        RawPacket raw;
        int packetId = 0;

        System.out.println("[Reader] Starting packet processing...");

        while ((raw = reader.readNextPacket()) != null) {
            // Parse the packet
            ParsedPacket parsed = PacketParser.parse(raw);
            if (parsed == null) {
                continue;  // Skip unparseable packets
            }

            // Only process IP packets with TCP/UDP
            if (!parsed.hasIp || (!parsed.hasTcp && !parsed.hasUdp)) {
                continue;
            }

            // Create packet job
            PacketJob job = createPacketJob(raw, parsed, packetId++);

            // Update global stats
            stats.totalPackets.incrementAndGet();
            stats.totalBytes.addAndGet(raw.data.length);

            if (parsed.hasTcp) {
                stats.tcpPackets.incrementAndGet();
            } else if (parsed.hasUdp) {
                stats.udpPackets.incrementAndGet();
            }

            // Send to appropriate LB based on hash
            LoadBalancer lb = lbManager.getLBForPacket(job.tuple);
            lb.getInputQueue().push(job);
        }

        System.out.println("[Reader] Finished reading " + packetId + " packets");
        reader.close();
    }

    // Convert ParsedPacket to PacketJob
    private PacketJob createPacketJob(RawPacket raw, ParsedPacket parsed, int packetId) {
        PacketJob job = new PacketJob();
        job.packetId = packetId;
        job.tsSec = raw.header.tsSec;
        job.tsUsec = raw.header.tsUsec;

        // Set five-tuple - parse IP addresses from string back to 32-bit
        job.tuple = new FiveTuple(
                RuleManager.parseIP(parsed.srcIp),
                RuleManager.parseIP(parsed.destIp),
                parsed.srcPort,
                parsed.destPort,
                parsed.protocol);

        // TCP flags
        job.tcpFlags = parsed.tcpFlags;

        // Packet data (raw is not reused, so no copy needed)
        job.data = raw.data;

        // Calculate offsets
        job.ethOffset = 0;
        job.ipOffset = 14;  // Ethernet header is 14 bytes

        // IP header length
        if (job.data.length > 14) {
            int ipIhl = job.data[14] & 0x0F;
            int ipHeaderLen = ipIhl * 4;
            job.transportOffset = 14 + ipHeaderLen;

            // Transport header length
            if (parsed.hasTcp && job.data.length > job.transportOffset) {
                int tcpDataOffset = ((job.data[job.transportOffset + 12] & 0xFF) >> 4) & 0x0F;
                int tcpHeaderLen = tcpDataOffset * 4;
                job.payloadOffset = job.transportOffset + tcpHeaderLen;
            } else if (parsed.hasUdp) {
                job.payloadOffset = job.transportOffset + 8;  // UDP header is 8 bytes
            }

            if (job.payloadOffset < job.data.length) {
                job.payloadLength = job.data.length - job.payloadOffset;
            }
        }

        return job;
    }

    // Output handling
    private void outputThreadFunc() {
        while (running || !outputQueue.empty()) {
            Optional<PacketJob> jobOpt = outputQueue.popWithTimeout(100);

            jobOpt.ifPresent(this::writeOutputPacket);
        }
    }

    private void handleOutput(PacketJob job, PacketAction action) {
        if (action == PacketAction.DROP) {
            stats.droppedPackets.incrementAndGet();
            return;
        }

        stats.forwardedPackets.incrementAndGet();
        outputQueue.push(job);
    }

    // Write PCAP header to output file
    private boolean writeOutputHeader(PcapGlobalHeader header) {
        synchronized (outputMutex) {
            if (outputFile == null) return false;

            try {
                outputFile.write(header.toBytes());
                return true;
            } catch (IOException e) {
                return false;
            }
        }
    }

    // Write a packet to output file
    private void writeOutputPacket(PacketJob job) {
        synchronized (outputMutex) {
            if (outputFile == null) return;

            // Write packet header
            PcapPacketHeader pktHeader = new PcapPacketHeader();
            pktHeader.tsSec = job.tsSec;
            pktHeader.tsUsec = job.tsUsec;
            pktHeader.inclLen = job.data.length;
            pktHeader.origLen = job.data.length;

            try {
                outputFile.write(pktHeader.toBytes());
                outputFile.write(job.data);
            } catch (IOException ignored) {
                // A failed write is not reported
            }
        }
    }

    // ========== Rule Management ==========

    // Block an IP address
    public void blockIP(String ip) {
        if (ruleManager != null) {
            ruleManager.blockIP(ip);
        }
    }

    // Unblock an IP address
    public void unblockIP(String ip) {
        if (ruleManager != null) {
            ruleManager.unblockIP(ip);
        }
    }

    // Block an application
    public void blockApp(AppType app) {
        if (ruleManager != null) {
            ruleManager.blockApp(app);
        }
    }

    public void blockApp(String appName) {
        for (AppType app : AppType.values()) {
            if (app.toString().equals(appName)) {
                blockApp(app);
                return;
            }
        }
        System.err.println("[DPIEngine] Unknown app: " + appName);
    }

    // Unblock an application
    public void unblockApp(AppType app) {
        if (ruleManager != null) {
            ruleManager.unblockApp(app);
        }
    }

    public void unblockApp(String appName) {
        for (AppType app : AppType.values()) {
            if (app.toString().equals(appName)) {
                unblockApp(app);
                return;
            }
        }
    }

    // Block a domain
    public void blockDomain(String domain) {
        if (ruleManager != null) {
            ruleManager.blockDomain(domain);
        }
    }

    // Unblock a domain
    public void unblockDomain(String domain) {
        if (ruleManager != null) {
            ruleManager.unblockDomain(domain);
        }
    }

    // Load rules from file
    public boolean loadRules(String filename) {
        if (ruleManager != null) {
            return ruleManager.loadRules(filename);
        }
        return false;
    }

    // Save rules to file
    public boolean saveRules(String filename) {
        if (ruleManager != null) {
            return ruleManager.saveRules(filename);
        }
        return false;
    }

    // ========== Reporting ==========

    // Generate full statistics report
    public String generateReport() {
        StringBuilder ss = new StringBuilder();

        ss.append("\n╔══════════════════════════════════════════════════════════════╗\n");
        ss.append("║                    DPI ENGINE STATISTICS                      ║\n");
        ss.append("╠══════════════════════════════════════════════════════════════╣\n");

        ss.append("║ PACKET STATISTICS                                             ║\n");
        ss.append(String.format("║   Total Packets:      %12d                        ║\n", stats.totalPackets.get()));
        ss.append(String.format("║   Total Bytes:        %12d                        ║\n", stats.totalBytes.get()));
        ss.append(String.format("║   TCP Packets:        %12d                        ║\n", stats.tcpPackets.get()));
        ss.append(String.format("║   UDP Packets:        %12d                        ║\n", stats.udpPackets.get()));

        ss.append("╠══════════════════════════════════════════════════════════════╣\n");
        ss.append("║ FILTERING STATISTICS                                          ║\n");
        ss.append(String.format("║   Forwarded:          %12d                        ║\n", stats.forwardedPackets.get()));
        ss.append(String.format("║   Dropped/Blocked:    %12d                        ║\n", stats.droppedPackets.get()));

        if (stats.totalPackets.get() > 0) {
            double dropRate = 100.0 * stats.droppedPackets.get() / stats.totalPackets.get();
            ss.append(String.format("║   Drop Rate:          %11.2f%%                        ║\n", dropRate));
        }

        if (lbManager != null) {
            LBManager.AggregatedStats lbStats = lbManager.getAggregatedStats();
            ss.append("╠══════════════════════════════════════════════════════════════╣\n");
            ss.append("║ LOAD BALANCER STATISTICS                                      ║\n");
            ss.append(String.format("║   LB Received:        %12d                        ║\n", lbStats.totalReceived()));
            ss.append(String.format("║   LB Dispatched:      %12d                        ║\n", lbStats.totalDispatched()));
        }

        if (fpManager != null) {
            FPManager.AggregatedStats fpStats = fpManager.getAggregatedStats();
            ss.append("╠══════════════════════════════════════════════════════════════╣\n");
            ss.append("║ FAST PATH STATISTICS                                          ║\n");
            ss.append(String.format("║   FP Processed:       %12d                        ║\n", fpStats.totalProcessed()));
            ss.append(String.format("║   FP Forwarded:       %12d                        ║\n", fpStats.totalForwarded()));
            ss.append(String.format("║   FP Dropped:         %12d                        ║\n", fpStats.totalDropped()));
            ss.append(String.format("║   Active Connections: %12d                        ║\n", fpStats.totalConnections()));
        }

        if (ruleManager != null) {
            RuleManager.RuleStats ruleStats = ruleManager.getStats();
            ss.append("╠══════════════════════════════════════════════════════════════╣\n");
            ss.append("║ BLOCKING RULES                                                ║\n");
            ss.append(String.format("║   Blocked IPs:        %12d                        ║\n", ruleStats.blockedIps()));
            ss.append(String.format("║   Blocked Apps:       %12d                        ║\n", ruleStats.blockedApps()));
            ss.append(String.format("║   Blocked Domains:    %12d                        ║\n", ruleStats.blockedDomains()));
            ss.append(String.format("║   Blocked Ports:      %12d                        ║\n", ruleStats.blockedPorts()));
        }

        ss.append("╚══════════════════════════════════════════════════════════════╝\n");

        return ss.toString();
    }

    // Generate classification report (app distribution)
    public String generateClassificationReport() {
        if (fpManager != null) {
            return fpManager.generateClassificationReport();
        }
        return "";
    }

    // Get real-time statistics
    public DPIStats getStats() {
        return stats;
    }

    // Print live status
    public void printStatus() {
        System.out.print("\n--- Live Status ---\n");
        System.out.print("Packets: " + stats.totalPackets.get()
                + " | Forwarded: " + stats.forwardedPackets.get()
                + " | Dropped: " + stats.droppedPackets.get() + "\n");

        if (fpManager != null) {
            System.out.print("Connections: " + fpManager.getAggregatedStats().totalConnections() + "\n");
        }
    }

    // ========== Accessors ==========

    public RuleManager getRuleManager() { return ruleManager; }
    public Config getConfig() { return config; }
    public boolean isRunning() { return running; }

    private static void join(Thread t) {
        if (t == null) return;
        try {
            t.join();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static void sleep(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;

// ============================================================================
// Load Balancer Thread
// ============================================================================
//
// Architecture:
//   Reader Thread -> LB Queues -> LB Threads -> FP Queues -> FP Threads
//
// Each LB thread:
// 1. Receives packets from its input queue (fed by reader)
// 2. Extracts five-tuple from packet
// 3. Hashes the tuple to determine target FP
// 4. Forwards packet to appropriate FP queue
//
// Load Balancing Strategy:
// - Consistent hashing ensures same flow always goes to same FP
// - This is critical for proper connection tracking and DPI
//
// Example with 2 LBs and 4 FPs:
//   LB0 handles FP0, FP1 (hash % 2 == 0 or 1)
//   LB1 handles FP2, FP3 (hash % 2 == 0 or 1, but offset by 2)
//
// ============================================================================
public class LoadBalancer {

    public record LBStats(long packetsReceived, long packetsDispatched,
                          long[] perFpPackets /* Packets sent to each FP */) { }

    private final int lbId;
    private final int fpStartId;
    private final int numFps;

    // Input queue from reader
    private final ThreadSafeQueue<PacketJob> inputQueue = new ThreadSafeQueue<>(10000);

    // Output queues to FP threads
    private final List<ThreadSafeQueue<PacketJob>> fpQueues;

    // Statistics
    private final AtomicLong packetsReceived = new AtomicLong();
    private final AtomicLong packetsDispatched = new AtomicLong();
    private final long[] perFpCounts;  // Written only by the LB thread

    // Thread control
    private volatile boolean running = false;
    private Thread thread;

    // lbId: ID of this load balancer (0, 1, ...)
    // fpQueues: FP input queues that this LB serves
    // fpStartId: Starting FP ID for this LB's pool
    public LoadBalancer(int lbId, List<ThreadSafeQueue<PacketJob>> fpQueues, int fpStartId) {
        this.lbId = lbId;
        this.fpStartId = fpStartId;
        this.numFps = fpQueues.size();
        this.fpQueues = new ArrayList<>(fpQueues);
        this.perFpCounts = new long[numFps];
    }

    // Start the LB thread
    public void start() {
        if (running) return;

        running = true;
        thread = new Thread(this::run);
        thread.start();

        System.out.println("[LB" + lbId + "] Started (serving FP"
                + fpStartId + "-FP" + (fpStartId + numFps - 1) + ")");
    }

    // Stop the LB thread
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

        System.out.println("[LB" + lbId + "] Stopped");
    }

    // Get input queue (for reader to push packets)
    public ThreadSafeQueue<PacketJob> getInputQueue() { return inputQueue; }

    // Get LB ID
    public int getId() { return lbId; }

    // Check if running
    public boolean isRunning() { return running; }

    // Main processing loop
    private void run() {
        while (running) {
            // Get packet from input queue (with timeout to check running flag)
            Optional<PacketJob> jobOpt = inputQueue.popWithTimeout(100);

            if (jobOpt.isEmpty()) {
                continue;  // Timeout or shutdown
            }

            packetsReceived.incrementAndGet();

            // Select target FP based on five-tuple hash
            int fpIndex = selectFP(jobOpt.get().tuple);

            // Push to selected FP's queue
            fpQueues.get(fpIndex).push(jobOpt.get());

            packetsDispatched.incrementAndGet();
            perFpCounts[fpIndex]++;
        }
    }

    // Determine target FP for a packet based on five-tuple hash
    private int selectFP(FiveTuple tuple) {
        // Hash the five-tuple and map to one of our FPs
        return (int) Long.remainderUnsigned(tuple.hash(), numFps);
    }

    // Get statistics
    public LBStats getStats() {
        return new LBStats(packetsReceived.get(), packetsDispatched.get(), perFpCounts.clone());
    }
}

import java.util.ArrayList;
import java.util.List;

// ============================================================================
// LB Manager - Creates and manages multiple LB threads
// ============================================================================
public class LBManager {

    public record AggregatedStats(long totalReceived, long totalDispatched) { }

    private final List<LoadBalancer> lbs = new ArrayList<>();
    private final int fpsPerLb;

    // numLbs: Number of load balancer threads
    // fpsPerLb: Number of FP threads per LB
    // fpQueues: FP input queues
    public LBManager(int numLbs, int fpsPerLb, List<ThreadSafeQueue<PacketJob>> fpQueues) {
        this.fpsPerLb = fpsPerLb;

        // Create load balancers, each handling a subset of FPs
        for (int lbId = 0; lbId < numLbs; lbId++) {
            int fpStart = lbId * fpsPerLb;
            List<ThreadSafeQueue<PacketJob>> lbFpQueues = new ArrayList<>(fpQueues.subList(fpStart, fpStart + fpsPerLb));

            lbs.add(new LoadBalancer(lbId, lbFpQueues, fpStart));
        }

        System.out.println("[LBManager] Created " + numLbs + " load balancers, " + fpsPerLb + " FPs each");
    }

    // Start all LB threads
    public void startAll() {
        for (LoadBalancer lb : lbs) {
            lb.start();
        }
    }

    // Stop all LB threads
    public void stopAll() {
        for (LoadBalancer lb : lbs) {
            lb.stop();
        }
    }

    // Get LB for a given packet (based on hash)
    public LoadBalancer getLBForPacket(FiveTuple tuple) {
        // First level of load balancing: select LB based on hash
        int lbIndex = (int) Long.remainderUnsigned(tuple.hash(), lbs.size());
        return lbs.get(lbIndex);
    }

    // Get specific LB
    public LoadBalancer getLB(int id) { return lbs.get(id); }

    // Get number of LBs
    public int getNumLBs() { return lbs.size(); }

    // Get aggregated stats
    public AggregatedStats getAggregatedStats() {
        long received = 0, dispatched = 0;

        for (LoadBalancer lb : lbs) {
            LoadBalancer.LBStats s = lb.getStats();
            received += s.packetsReceived();
            dispatched += s.packetsDispatched();
        }

        return new AggregatedStats(received, dispatched);
    }
}

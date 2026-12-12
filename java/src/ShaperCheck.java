// Self-check for DpiMt.Shaper and FiveTuple.canonical(). Run: java -cp out ShaperCheck
public class ShaperCheck {
    static void check(boolean ok, String what) {
        if (!ok) throw new AssertionError(what);
    }

    public static void main(String[] args) {
        DpiMt.Shaper s = new DpiMt.Shaper(8);  // 8 kbps = 1 byte per ms
        check(s.depart(0, 100) == 100_000, "100 bytes take 100 ms");
        check(s.depart(0, 100) == 200_000, "second packet waits behind the first");
        check(s.depart(1_000_000, 50) == 1_050_000, "idle link: no queueing delay");

        FiveTuple ab = new FiveTuple(1, 2, 54321, 443, 6);
        check(ab.canonical().equals(ab.reverse().canonical()), "both directions share one key");

        System.out.println("ShaperCheck OK");
    }
}

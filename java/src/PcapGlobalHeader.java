import java.nio.ByteBuffer;
import java.nio.ByteOrder;

// PCAP Global Header (24 bytes)
// This is at the very beginning of every .pcap file
public class PcapGlobalHeader {
    public long magicNumber;   // 0xa1b2c3d4 (or swapped for big-endian)
    public int  versionMajor;  // Usually 2
    public int  versionMinor;  // Usually 4
    public int  thiszone;      // GMT offset (usually 0)
    public long sigfigs;       // Accuracy of timestamps (usually 0)
    public long snaplen;       // Max length of captured packets
    public long network;       // Data link type (1 = Ethernet)

    // Header bytes in host byte order, the layout libpcap writes
    public byte[] toBytes() {
        return ByteBuffer.allocate(24).order(ByteOrder.nativeOrder())
                .putInt((int) magicNumber)
                .putShort((short) versionMajor)
                .putShort((short) versionMinor)
                .putInt(thiszone)
                .putInt((int) sigfigs)
                .putInt((int) snaplen)
                .putInt((int) network)
                .array();
    }
}

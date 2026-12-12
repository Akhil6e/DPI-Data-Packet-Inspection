import java.nio.ByteBuffer;
import java.nio.ByteOrder;

// PCAP Packet Header (16 bytes)
// Each packet in the file starts with this header
public class PcapPacketHeader {
    public long tsSec;     // Timestamp seconds
    public long tsUsec;    // Timestamp microseconds
    public long inclLen;   // Number of bytes saved in file
    public long origLen;   // Actual length of packet

    // Header bytes in host byte order, the layout libpcap writes
    public byte[] toBytes() {
        return ByteBuffer.allocate(16).order(ByteOrder.nativeOrder())
                .putInt((int) tsSec)
                .putInt((int) tsUsec)
                .putInt((int) inclLen)
                .putInt((int) origLen)
                .array();
    }
}

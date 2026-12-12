import java.io.BufferedInputStream;
import java.io.DataInputStream;
import java.io.FileInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

// Class to read PCAP files
public class PcapReader {
    // Magic numbers for PCAP files
    private static final long PCAP_MAGIC_NATIVE  = 0xa1b2c3d4L;  // Native byte order
    private static final long PCAP_MAGIC_SWAPPED = 0xd4c3b2a1L;  // Swapped byte order

    private DataInputStream file;
    private final PcapGlobalHeader globalHeader = new PcapGlobalHeader();
    private boolean needsByteSwap = false;

    // Open a pcap file for reading
    public boolean open(String filename) {
        // Close any previously opened file
        close();

        // Open in binary mode - this is crucial for reading raw bytes
        try {
            file = new DataInputStream(new BufferedInputStream(new FileInputStream(filename)));
        } catch (IOException e) {
            System.err.println("Error: Could not open file: " + filename);
            return false;
        }

        // Read the global header (first 24 bytes of the file)
        byte[] buf = new byte[24];
        if (!readFully(buf)) {
            System.err.println("Error: Could not read PCAP global header");
            close();
            return false;
        }
        ByteBuffer b = ByteBuffer.wrap(buf).order(ByteOrder.nativeOrder());
        globalHeader.magicNumber  = b.getInt(0) & 0xFFFFFFFFL;
        globalHeader.versionMajor = b.getShort(4) & 0xFFFF;
        globalHeader.versionMinor = b.getShort(6) & 0xFFFF;
        globalHeader.thiszone     = b.getInt(8);
        globalHeader.sigfigs      = b.getInt(12) & 0xFFFFFFFFL;
        globalHeader.snaplen      = b.getInt(16) & 0xFFFFFFFFL;
        globalHeader.network      = b.getInt(20) & 0xFFFFFFFFL;

        // Check the magic number to determine byte order
        if (globalHeader.magicNumber == PCAP_MAGIC_NATIVE) {
            needsByteSwap = false;
        } else if (globalHeader.magicNumber == PCAP_MAGIC_SWAPPED) {
            needsByteSwap = true;
            // Swap the header fields we've already read
            globalHeader.versionMajor = maybeSwap16(globalHeader.versionMajor);
            globalHeader.versionMinor = maybeSwap16(globalHeader.versionMinor);
            globalHeader.snaplen = maybeSwap32(globalHeader.snaplen);
            globalHeader.network = maybeSwap32(globalHeader.network);
        } else {
            System.err.println("Error: Invalid PCAP magic number: 0x"
                    + Long.toHexString(globalHeader.magicNumber));
            close();
            return false;
        }

        System.out.println("Opened PCAP file: " + filename);
        System.out.println("  Version: " + globalHeader.versionMajor + "." + globalHeader.versionMinor);
        System.out.println("  Snaplen: " + globalHeader.snaplen + " bytes");
        System.out.println("  Link type: " + globalHeader.network
                + (globalHeader.network == 1 ? " (Ethernet)" : ""));

        return true;
    }

    // Close the file
    public void close() {
        if (file != null) {
            try { file.close(); } catch (IOException ignored) { }
            file = null;
        }
        needsByteSwap = false;
    }

    // Read the next packet, returns null if no more packets
    public RawPacket readNextPacket() {
        if (file == null) {
            return null;
        }

        // Read the packet header (16 bytes)
        byte[] buf = new byte[16];
        if (!readFully(buf)) {
            // End of file or error
            return null;
        }
        ByteBuffer b = ByteBuffer.wrap(buf).order(ByteOrder.nativeOrder());
        RawPacket packet = new RawPacket();
        packet.header.tsSec   = b.getInt(0) & 0xFFFFFFFFL;
        packet.header.tsUsec  = b.getInt(4) & 0xFFFFFFFFL;
        packet.header.inclLen = b.getInt(8) & 0xFFFFFFFFL;
        packet.header.origLen = b.getInt(12) & 0xFFFFFFFFL;

        // Swap bytes if needed
        if (needsByteSwap) {
            packet.header.tsSec   = maybeSwap32(packet.header.tsSec);
            packet.header.tsUsec  = maybeSwap32(packet.header.tsUsec);
            packet.header.inclLen = maybeSwap32(packet.header.inclLen);
            packet.header.origLen = maybeSwap32(packet.header.origLen);
        }

        // Sanity check on packet length
        if (packet.header.inclLen > globalHeader.snaplen || packet.header.inclLen > 65535) {
            System.err.println("Error: Invalid packet length: " + packet.header.inclLen);
            return null;
        }

        // Read the packet data
        packet.data = new byte[(int) packet.header.inclLen];
        if (!readFully(packet.data)) {
            System.err.println("Error: Could not read packet data");
            return null;
        }

        return packet;
    }

    // Get the global header info
    public PcapGlobalHeader getGlobalHeader() { return globalHeader; }

    // Check if file is open
    public boolean isOpen() { return file != null; }

    // Check if we need to swap byte order
    public boolean needsByteSwap() { return needsByteSwap; }

    private boolean readFully(byte[] buf) {
        try {
            file.readFully(buf);
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    // Helper to swap bytes if needed
    private int maybeSwap16(int value) {
        if (!needsByteSwap) return value;
        return ((value & 0xFF00) >> 8) | ((value & 0x00FF) << 8);
    }

    private long maybeSwap32(long value) {
        if (!needsByteSwap) return value;
        return Integer.reverseBytes((int) value) & 0xFFFFFFFFL;
    }
}

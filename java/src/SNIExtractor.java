import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

// ============================================================================
// SNI Extractor - Parses TLS Client Hello to extract Server Name Indication
// ============================================================================
//
// TLS Client Hello Structure (simplified):
//
// Record Layer:
//   - Content Type (1 byte): 0x16 = Handshake
//   - Version (2 bytes): 0x0301 = TLS 1.0, 0x0303 = TLS 1.2
//   - Length (2 bytes)
//
// Handshake Layer:
//   - Handshake Type (1 byte): 0x01 = Client Hello
//   - Length (3 bytes)
//   - Client Version (2 bytes)
//   - Random (32 bytes)
//   - Session ID Length (1 byte)
//   - Session ID (variable)
//   - Cipher Suites Length (2 bytes)
//   - Cipher Suites (variable)
//   - Compression Methods Length (1 byte)
//   - Compression Methods (variable)
//   - Extensions Length (2 bytes)
//   - Extensions (variable)
//
// SNI Extension (type 0x0000):
//   - Extension Type (2 bytes): 0x0000
//   - Extension Length (2 bytes)
//   - SNI List Length (2 bytes)
//   - SNI Type (1 byte): 0x00 = hostname
//   - SNI Length (2 bytes)
//   - SNI Value (variable): The hostname!
//
// All methods take (buffer, offset, length): the payload is buf[off .. off+length).
// ============================================================================
public final class SNIExtractor {
    // TLS Constants
    private static final int CONTENT_TYPE_HANDSHAKE = 0x16;
    private static final int HANDSHAKE_CLIENT_HELLO = 0x01;
    private static final int EXTENSION_SNI = 0x0000;
    private static final int SNI_TYPE_HOSTNAME = 0x00;

    private SNIExtractor() { }

    // Helper to read big-endian values
    private static int readUint16BE(byte[] d, int i) {
        return ((d[i] & 0xFF) << 8) | (d[i + 1] & 0xFF);
    }

    private static int u8(byte[] d, int i) {
        return d[i] & 0xFF;
    }

    // Check if this looks like a TLS Client Hello
    public static boolean isTLSClientHello(byte[] payload, int off, int length) {
        // Minimum TLS record: 5 bytes header + 4 bytes handshake header
        if (length < 9) return false;

        // Check TLS record header
        // Byte 0: Content Type (should be 0x16 = Handshake)
        if (u8(payload, off) != CONTENT_TYPE_HANDSHAKE) return false;

        // Bytes 1-2: TLS Version (0x0301 = TLS 1.0, 0x0303 = TLS 1.2)
        // We accept 0x0300 (SSL 3.0) through 0x0304 (TLS 1.3)
        int version = readUint16BE(payload, off + 1);
        if (version < 0x0300 || version > 0x0304) return false;

        // Bytes 3-4: Record length
        int recordLength = readUint16BE(payload, off + 3);
        if (recordLength > length - 5) return false;

        // Check handshake header (starts at byte 5)
        // Byte 5: Handshake Type (should be 0x01 = Client Hello)
        if (u8(payload, off + 5) != HANDSHAKE_CLIENT_HELLO) return false;

        return true;
    }

    // Extract SNI from a TLS Client Hello packet
    // payload should point to the start of TCP payload (after TCP header)
    public static Optional<String> extract(byte[] payload, int off, int length) {
        if (!isTLSClientHello(payload, off, length)) {
            return Optional.empty();
        }

        // Skip TLS record header (5 bytes)
        int offset = 5;

        // Skip handshake header
        // Byte 0: Handshake type (already checked)
        // Bytes 1-3: Length
        offset += 4;

        // Client Hello body
        // Bytes 0-1: Client version
        offset += 2;

        // Bytes 2-33: Random (32 bytes)
        offset += 32;

        // Session ID
        if (offset >= length) return Optional.empty();
        int sessionIdLength = u8(payload, off + offset);
        offset += 1 + sessionIdLength;

        // Cipher suites
        if (offset + 2 > length) return Optional.empty();
        int cipherSuitesLength = readUint16BE(payload, off + offset);
        offset += 2 + cipherSuitesLength;

        // Compression methods
        if (offset >= length) return Optional.empty();
        int compressionMethodsLength = u8(payload, off + offset);
        offset += 1 + compressionMethodsLength;

        // Extensions
        if (offset + 2 > length) return Optional.empty();
        int extensionsLength = readUint16BE(payload, off + offset);
        offset += 2;

        int extensionsEnd = offset + extensionsLength;
        if (extensionsEnd > length) {
            extensionsEnd = length;  // Truncated, but try to parse anyway
        }

        // Parse extensions to find SNI
        while (offset + 4 <= extensionsEnd) {
            int extensionType = readUint16BE(payload, off + offset);
            int extensionLength = readUint16BE(payload, off + offset + 2);
            offset += 4;

            if (offset + extensionLength > extensionsEnd) break;

            if (extensionType == EXTENSION_SNI) {
                // SNI extension found
                // Structure:
                //   SNI List Length (2 bytes)
                //   SNI Type (1 byte) - 0x00 for hostname
                //   SNI Length (2 bytes)
                //   SNI Value (variable)

                if (extensionLength < 5) break;

                int sniListLength = readUint16BE(payload, off + offset);
                if (sniListLength < 3) break;

                int sniType = u8(payload, off + offset + 2);
                int sniLength = readUint16BE(payload, off + offset + 3);

                if (sniType != SNI_TYPE_HOSTNAME) break;
                if (sniLength > extensionLength - 5) break;

                // Extract the hostname (raw bytes, one char per byte)
                return Optional.of(new String(payload, off + offset + 5, sniLength, StandardCharsets.ISO_8859_1));
            }

            offset += extensionLength;
        }

        return Optional.empty();
    }

    // Extract all extensions (for debugging/logging)
    public static List<Map.Entry<Integer, String>> extractExtensions(byte[] payload, int off, int length) {
        List<Map.Entry<Integer, String>> extensions = new ArrayList<>();

        // Similar parsing logic as extract(), but collect all extensions
        // ... (abbreviated for brevity)

        return extensions;
    }
}

import java.nio.charset.StandardCharsets;
import java.util.Optional;

// ============================================================================
// DNS Query Extractor (to correlate domain names)
// ============================================================================
public final class DNSExtractor {
    private DNSExtractor() { }

    // Check if this is a DNS query (not response)
    public static boolean isDNSQuery(byte[] payload, int off, int length) {
        // Minimum DNS header is 12 bytes
        if (length < 12) return false;

        // Check QR bit (byte 2, bit 7) - should be 0 for query
        int flags = payload[off + 2] & 0xFF;
        if ((flags & 0x80) != 0) return false;  // This is a response, not a query

        // Check QDCOUNT (bytes 4-5) - should be > 0
        int qdcount = ((payload[off + 4] & 0xFF) << 8) | (payload[off + 5] & 0xFF);
        if (qdcount == 0) return false;

        return true;
    }

    // Extract queried domain from DNS request
    public static Optional<String> extractQuery(byte[] payload, int off, int length) {
        if (!isDNSQuery(payload, off, length)) {
            return Optional.empty();
        }

        // DNS query starts at byte 12
        int offset = 12;
        StringBuilder domain = new StringBuilder();

        while (offset < length) {
            int labelLength = payload[off + offset] & 0xFF;

            if (labelLength == 0) {
                // End of domain name
                break;
            }

            if (labelLength > 63) {
                // Compression pointer or invalid
                break;
            }

            offset++;
            if (offset + labelLength > length) break;

            if (domain.length() > 0) {
                domain.append('.');
            }
            domain.append(new String(payload, off + offset, labelLength, StandardCharsets.ISO_8859_1));
            offset += labelLength;
        }

        return domain.length() == 0 ? Optional.empty() : Optional.of(domain.toString());
    }
}

import java.util.Optional;

// ============================================================================
// QUIC SNI Extractor - For QUIC/HTTP3 traffic
// ============================================================================
public final class QUICSNIExtractor {
    private QUICSNIExtractor() { }

    // Check if this looks like a QUIC Initial packet
    public static boolean isQUICInitial(byte[] payload, int off, int length) {
        if (length < 5) return false;

        // QUIC long header starts with 1 bit set (form bit)
        // and the type should be Initial (0x00)
        int firstByte = payload[off] & 0xFF;

        // Long header form
        if ((firstByte & 0x80) == 0) return false;

        // Check for QUIC version (bytes 1-4)
        // Common versions: 0x00000001 (v1), 0xff000000+ (drafts)
        // We'll be lenient here

        return true;
    }

    // QUIC Initial packets also contain TLS Client Hello (in CRYPTO frames)
    // This is more complex as QUIC has its own framing
    public static Optional<String> extract(byte[] payload, int off, int length) {
        // QUIC Initial packets contain the TLS Client Hello inside CRYPTO frames
        // This is complex to parse properly due to QUIC framing
        // For now, we'll do a simplified search for the SNI extension pattern

        if (!isQUICInitial(payload, off, length)) {
            return Optional.empty();
        }

        // Search for TLS Client Hello pattern within the QUIC packet
        // Look for the handshake type byte followed by SNI extension
        for (int i = 0; i + 50 < length; i++) {
            if (payload[off + i] == 0x01) {  // Client Hello handshake type
                // Try to extract SNI starting from here
                Optional<String> result = SNIExtractor.extract(payload, off + i - 5, length - i + 5);
                if (result.isPresent()) return result;
            }
        }

        return Optional.empty();
    }
}

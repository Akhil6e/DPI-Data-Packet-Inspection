import java.nio.charset.StandardCharsets;
import java.util.Optional;

// ============================================================================
// HTTP Host Header Extractor (for unencrypted HTTP)
// ============================================================================
public final class HTTPHostExtractor {
    private static final String[] METHODS = {"GET ", "POST", "PUT ", "HEAD", "DELE", "PATC", "OPTI"};

    private HTTPHostExtractor() { }

    // Check if this looks like an HTTP request
    public static boolean isHTTPRequest(byte[] payload, int off, int length) {
        if (length < 4) return false;

        // Check for common HTTP methods
        for (String method : METHODS) {
            boolean match = true;
            for (int k = 0; k < 4; k++) {
                if (payload[off + k] != method.charAt(k)) { match = false; break; }
            }
            if (match) return true;
        }

        return false;
    }

    // Extract Host header from HTTP request
    public static Optional<String> extract(byte[] payload, int off, int length) {
        if (!isHTTPRequest(payload, off, length)) {
            return Optional.empty();
        }

        // Search for "Host: " header
        final int hostHeaderLen = 6;

        for (int i = 0; i + hostHeaderLen < length; i++) {
            int p = off + i;
            // Check for header (case-insensitive "host:")
            if ((payload[p] == 'H' || payload[p] == 'h') &&
                (payload[p + 1] == 'o' || payload[p + 1] == 'O') &&
                (payload[p + 2] == 's' || payload[p + 2] == 'S') &&
                (payload[p + 3] == 't' || payload[p + 3] == 'T') &&
                payload[p + 4] == ':') {

                // Skip "Host:" and any whitespace
                int start = i + 5;
                while (start < length && (payload[off + start] == ' ' || payload[off + start] == '\t')) {
                    start++;
                }

                // Find end of line
                int end = start;
                while (end < length && payload[off + end] != '\r' && payload[off + end] != '\n') {
                    end++;
                }

                if (end > start) {
                    String host = new String(payload, off + start, end - start, StandardCharsets.ISO_8859_1);

                    // Remove port if present
                    int colonPos = host.indexOf(':');
                    if (colonPos != -1) {
                        host = host.substring(0, colonPos);
                    }

                    return Optional.of(host);
                }
            }
        }

        return Optional.empty();
    }
}

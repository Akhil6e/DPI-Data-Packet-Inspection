import java.util.Locale;

// ============================================================================
// Application Classification
// ============================================================================
public enum AppType {
    UNKNOWN("Unknown"),
    HTTP("HTTP"),
    HTTPS("HTTPS"),
    DNS("DNS"),
    TLS("TLS"),
    QUIC("QUIC"),
    // Specific applications (detected via SNI)
    GOOGLE("Google"),
    FACEBOOK("Facebook"),
    YOUTUBE("YouTube"),
    TWITTER("Twitter/X"),
    INSTAGRAM("Instagram"),
    NETFLIX("Netflix"),
    AMAZON("Amazon"),
    MICROSOFT("Microsoft"),
    APPLE("Apple"),
    WHATSAPP("WhatsApp"),
    TELEGRAM("Telegram"),
    TIKTOK("TikTok"),
    SPOTIFY("Spotify"),
    ZOOM("Zoom"),
    DISCORD("Discord"),
    GITHUB("GitHub"),
    CLOUDFLARE("Cloudflare");
    // Add more as needed

    private final String displayName;

    AppType(String displayName) {
        this.displayName = displayName;
    }

    // appTypeToString
    @Override
    public String toString() {
        return displayName;
    }

    private static boolean containsAny(String s, String... patterns) {
        for (String p : patterns) {
            if (s.contains(p)) return true;
        }
        return false;
    }

    // Map SNI/domain to application type
    public static AppType sniToAppType(String sni) {
        if (sni.isEmpty()) return UNKNOWN;

        // Convert to lowercase for matching
        String s = sni.toLowerCase(Locale.ROOT);

        // Check for known patterns
        // Google (including YouTube, which is owned by Google)
        if (containsAny(s, "google", "gstatic", "googleapis", "ggpht", "gvt1")) return GOOGLE;

        // YouTube
        if (containsAny(s, "youtube", "ytimg", "youtu.be", "yt3.ggpht")) return YOUTUBE;

        // Facebook/Meta
        if (containsAny(s, "facebook", "fbcdn", "fb.com", "fbsbx", "meta.com")) return FACEBOOK;

        // Instagram (owned by Meta)
        if (containsAny(s, "instagram", "cdninstagram")) return INSTAGRAM;

        // WhatsApp (owned by Meta)
        if (containsAny(s, "whatsapp", "wa.me")) return WHATSAPP;

        // Twitter/X
        if (containsAny(s, "twitter", "twimg", "x.com", "t.co")) return TWITTER;

        // Netflix
        if (containsAny(s, "netflix", "nflxvideo", "nflximg")) return NETFLIX;

        // Amazon
        if (containsAny(s, "amazon", "amazonaws", "cloudfront", "aws")) return AMAZON;

        // Microsoft
        if (containsAny(s, "microsoft", "msn.com", "office", "azure", "live.com", "outlook", "bing")) return MICROSOFT;

        // Apple
        if (containsAny(s, "apple", "icloud", "mzstatic", "itunes")) return APPLE;

        // Telegram
        if (containsAny(s, "telegram", "t.me")) return TELEGRAM;

        // TikTok
        if (containsAny(s, "tiktok", "tiktokcdn", "musical.ly", "bytedance")) return TIKTOK;

        // Spotify
        if (containsAny(s, "spotify", "scdn.co")) return SPOTIFY;

        // Zoom
        if (containsAny(s, "zoom")) return ZOOM;

        // Discord
        if (containsAny(s, "discord", "discordapp")) return DISCORD;

        // GitHub
        if (containsAny(s, "github", "githubusercontent")) return GITHUB;

        // Cloudflare
        if (containsAny(s, "cloudflare", "cf-")) return CLOUDFLARE;

        // If SNI is present but not recognized, still mark as TLS/HTTPS
        return HTTPS;
    }
}

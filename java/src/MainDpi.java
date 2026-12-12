import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

// DPI Engine front end using the full DPIEngine
public class MainDpi {
    static void printUsage(String program) {
        System.out.print("""

╔══════════════════════════════════════════════════════════════╗
║                    DPI ENGINE v1.0                            ║
║               Deep Packet Inspection System                   ║
╚══════════════════════════════════════════════════════════════╝

Usage: %1$s <input.pcap> <output.pcap> [options]

Arguments:
  input.pcap     Input PCAP file (captured user traffic)
  output.pcap    Output PCAP file (filtered traffic to internet)

Options:
  --block-ip <ip>        Block packets from source IP
  --block-app <app>      Block application (e.g., YouTube, Facebook)
  --block-domain <dom>   Block domain (supports wildcards: *.facebook.com)
  --rules <file>         Load blocking rules from file
  --lbs <n>              Number of load balancer threads (default: 2)
  --fps <n>              FP threads per LB (default: 2)
  --verbose              Enable verbose output

Examples:
  %1$s capture.pcap filtered.pcap
  %1$s capture.pcap filtered.pcap --block-app YouTube
  %1$s capture.pcap filtered.pcap --block-ip 192.168.1.50 --block-domain *.tiktok.com
  %1$s capture.pcap filtered.pcap --rules blocking_rules.txt

Supported Apps for Blocking:
  Google, YouTube, Facebook, Instagram, Twitter/X, Netflix, Amazon,
  Microsoft, Apple, WhatsApp, Telegram, TikTok, Spotify, Zoom, Discord, GitHub

Architecture:
  ┌─────────────┐
  │ PCAP Reader │  Reads packets from input file
  └──────┬──────┘
         │ hash(5-tuple) %% num_lbs
         ▼
  ┌──────┴──────┐
  │ Load Balancer │  2 LB threads distribute to FPs
  │   LB0 │ LB1   │
  └──┬────┴────┬──┘
     │         │  hash(5-tuple) %% fps_per_lb
     ▼         ▼
  ┌──┴──┐   ┌──┴──┐
  │FP0-1│   │FP2-3│  4 FP threads: DPI, classification, blocking
  └──┬──┘   └──┬──┘
     │         │
     ▼         ▼
  ┌──┴─────────┴──┐
  │ Output Writer │  Writes forwarded packets to output
  └───────────────┘

""".formatted(program));
    }

    public static void main(String[] args) {
        Locale.setDefault(Locale.ROOT);  // Same number formatting on every machine
        // Print the UTF-8 box characters correctly whatever the shell locale
        System.setOut(new PrintStream(new FileOutputStream(FileDescriptor.out), true, StandardCharsets.UTF_8));
        final String program = "java -cp out MainDpi";

        if (args.length < 2) {
            printUsage(program);
            System.exit(1);
        }

        String inputFile = args[0];
        String outputFile = args[1];

        // Parse options
        DPIEngine.Config config = new DPIEngine.Config();
        config.numLoadBalancers = 2;
        config.fpsPerLb = 2;

        List<String> blockIps = new ArrayList<>();
        List<String> blockApps = new ArrayList<>();
        List<String> blockDomains = new ArrayList<>();
        String rulesFile = "";

        for (int i = 2; i < args.length; i++) {
            String arg = args[i];

            if (arg.equals("--block-ip") && i + 1 < args.length) {
                blockIps.add(args[++i]);
            } else if (arg.equals("--block-app") && i + 1 < args.length) {
                blockApps.add(args[++i]);
            } else if (arg.equals("--block-domain") && i + 1 < args.length) {
                blockDomains.add(args[++i]);
            } else if (arg.equals("--rules") && i + 1 < args.length) {
                rulesFile = args[++i];
            } else if (arg.equals("--lbs") && i + 1 < args.length) {
                config.numLoadBalancers = Integer.parseInt(args[++i]);
            } else if (arg.equals("--fps") && i + 1 < args.length) {
                config.fpsPerLb = Integer.parseInt(args[++i]);
            } else if (arg.equals("--verbose")) {
                config.verbose = true;
            } else if (arg.equals("--help") || arg.equals("-h")) {
                printUsage(program);
                return;
            }
        }

        // Create DPI engine
        DPIEngine engine = new DPIEngine(config);

        // Initialize
        if (!engine.initialize()) {
            System.err.print("Failed to initialize DPI engine\n");
            System.exit(1);
        }

        // Load rules from file if specified
        if (!rulesFile.isEmpty()) {
            engine.loadRules(rulesFile);
        }

        // Apply command-line blocking rules
        for (String ip : blockIps) {
            engine.blockIP(ip);
        }

        for (String app : blockApps) {
            engine.blockApp(app);
        }

        for (String domain : blockDomains) {
            engine.blockDomain(domain);
        }

        // Process the file
        if (!engine.processFile(inputFile, outputFile)) {
            System.err.print("Failed to process file\n");
            System.exit(1);
        }

        System.out.print("\nProcessing complete!\n");
        System.out.print("Output written to: " + outputFile + "\n");
    }
}

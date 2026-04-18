import java.util.Scanner;

/**
 * MAIN CLASS
 * ----------
 * Entry point of the Phishing URL Detection System.
 *
 * FLOW:
 *   1. User enters a URL
 *   2. URLParser breaks it into components
 *   3. Detector runs all 11 checks
 *   4. ScoreEngine calculates verdict
 *   5. Full report is printed
 *
 * DSA USED:
 *   - Trie       → trusted domain lookup
 *   - HashMap    → homoglyph map + score weights
 *   - LinkedList → reason tracking
 */
public class Main {

    public static void main(String[] args) {

        // -----------------------------------------------
        // WELCOME BANNER
        // -----------------------------------------------
        System.out.println("╔══════════════════════════════════════════════════╗");
        System.out.println("║       PHISHING URL DETECTION SYSTEM              ║");
        System.out.println("║       Built with Java + DSA Concepts             ║");
        System.out.println("║       Trie | HashMap | LinkedList                ║");
        System.out.println("╚══════════════════════════════════════════════════╝");
        System.out.println();
        System.out.println("  This system analyzes URLs and detects phishing");
        System.out.println("  attempts using 11 different detection rules.");
        System.out.println();

        // -----------------------------------------------
        // INITIALIZE SCANNER FOR USER INPUT
        // -----------------------------------------------
        Scanner scanner = new Scanner(System.in);

        // -----------------------------------------------
        // MAIN LOOP — user can test multiple URLs
        // -----------------------------------------------
        while (true) {

            // Separator between sessions
            System.out.println("──────────────────────────────────────────────────");
            System.out.println("  Enter a URL to analyze");
            System.out.println("  (or type 'exit' to quit, 'help' for examples)");
            System.out.print("  >> ");

            String input = scanner.nextLine().trim();

            // -----------------------------------------------
            // EXIT CONDITION
            // -----------------------------------------------
            if (input.equalsIgnoreCase("exit")) {
                System.out.println();
                System.out.println("  Goodbye! Stay safe online. 🔐");
                System.out.println("  Never enter passwords on suspicious websites.");
                break;
            }

            // -----------------------------------------------
            // HELP COMMAND — shows example URLs to test
            // -----------------------------------------------
            if (input.equalsIgnoreCase("help")) {
                printHelp();
                continue;
            }

            // -----------------------------------------------
            // EMPTY INPUT CHECK
            // -----------------------------------------------
            if (input.isEmpty()) {
                System.out.println("  ⚠️  Please enter a URL to analyze.");
                continue;
            }

            // -----------------------------------------------
            // STEP 1: PARSE THE URL
            // -----------------------------------------------
            System.out.println("\n  Analyzing: " + input);
            URLParser parser = new URLParser();
            parser.parse(input);
            parser.printComponents(); // show breakdown

            // -----------------------------------------------
            // STEP 2: RUN ALL DETECTION CHECKS
            // -----------------------------------------------
            Detector detector = new Detector();
            detector.runAllChecks(parser);

            // -----------------------------------------------
            // STEP 3: PRINT FINAL REPORT
            // -----------------------------------------------
            ScoreEngine.printReport(
                detector.totalScore,
                detector.reasons,
                input
            );

            // -----------------------------------------------
            // ASK IF USER WANTS TO TEST ANOTHER URL
            // -----------------------------------------------
            System.out.print("\n  Test another URL? (yes/no): ");
            String again = scanner.nextLine().trim();
            if (again.equalsIgnoreCase("no") || again.equalsIgnoreCase("n")) {
                System.out.println();
                System.out.println("  Goodbye! Stay safe online. 🔐");
                break;
            }
        }

        scanner.close();
    }

    /**
     * printHelp()
     * -----------
     * Shows example URLs the user can test.
     * Covers all major detection scenarios.
     */
    public static void printHelp() {
        System.out.println();
        System.out.println("╔══════════════════════════════════════════════════╗");
        System.out.println("║              EXAMPLE URLs TO TEST                ║");
        System.out.println("╚══════════════════════════════════════════════════╝");
        System.out.println();
        System.out.println("  ✅ SAFE (should score <= 0):");
        System.out.println("     https://google.com");
        System.out.println("     https://github.com");
        System.out.println("     https://sbi.co.in");
        System.out.println();
        System.out.println("  ⚠️  SUSPICIOUS (should score 1-5):");
        System.out.println("     http://google.com");
        System.out.println("     https://free-offers.biz");
        System.out.println();
        System.out.println("  🔴 HIGH RISK (should score 6-10):");
        System.out.println("     http://paypal-login.xyz/verify");
        System.out.println("     http://hdfc-secure.top/update");
        System.out.println();
        System.out.println("  🚨 VERY HIGH RISK (should score 11+):");
        System.out.println("     http://paypal-secure-login.xyz/verify/account");
        System.out.println("     http://192.168.1.1/login");
        System.out.println("     http://google.com.verify.login.fake.net/password");
        System.out.println();
    }
}
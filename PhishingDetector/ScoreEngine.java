import java.util.LinkedList;

/**
 * SCORE ENGINE CLASS
 * ------------------
 * Responsible for calculating the final verdict
 * based on the total risk score from Detector.java
 *
 * SCORING RULES:
 *   score <= 0   →  SAFE
 *   score 1-5    →  SUSPICIOUS
 *   score 6-10   →  HIGH RISK
 *   score 11+    →  VERY HIGH RISK
 */
public class ScoreEngine {

    /**
     * getVerdict()
     * ------------
     * Takes the final score and returns a verdict label.
     * Simple if-else ladder based on score ranges.
     */
    public static String getVerdict(int score) {
        if (score <= 0)       return "✅  SAFE";
        else if (score <= 5)  return "⚠️   SUSPICIOUS";
        else if (score <= 10) return "🔴  HIGH RISK";
        else                  return "🚨  VERY HIGH RISK";
    }

    /**
     * getVerdictDetail()
     * ------------------
     * Returns a helpful message explaining what the verdict means.
     * Good for user understanding and viva explanation.
     */
    public static String getVerdictDetail(int score) {
        if (score <= 0) {
            return "This URL appears to be legitimate and safe to visit.";
        } else if (score <= 5) {
            return "This URL has some suspicious traits. Proceed with caution.";
        } else if (score <= 10) {
            return "This URL shows strong signs of phishing. Avoid visiting it.";
        } else {
            return "This URL is almost certainly a phishing attempt. Do NOT visit!";
        }
    }

    /**
     * printReport()
     * -------------
     * Prints the complete final analysis report.
     * Uses the LinkedList of reasons from Detector.java
     *
     * @param score   - final risk score (int)
     * @param reasons - LinkedList of triggered detection messages
     * @param url     - the original URL that was analyzed
     */
    public static void printReport(int score, LinkedList<String> reasons, String url) {

        System.out.println("\n");
        System.out.println("╔══════════════════════════════════════════════╗");
        System.out.println("║         PHISHING DETECTION REPORT            ║");
        System.out.println("╚══════════════════════════════════════════════╝");

        // URL analyzed
        System.out.println("\n  URL Analyzed : " + url);

        // Score
        System.out.println("  Risk Score   : " + score);

        // Verdict
        System.out.println("  Status       : " + getVerdict(score));

        // Verdict explanation
        System.out.println("  Detail       : " + getVerdictDetail(score));

        // Reasons from LinkedList
        System.out.println("\n  ── Detection Breakdown (LinkedList) ──");
        if (reasons.isEmpty()) {
            System.out.println("  No specific risk factors were triggered.");
        } else {
            int i = 1;
            for (String reason : reasons) {
                System.out.println("  " + i + ". " + reason);
                i++;
            }
        }

        // Score bar visualization
        System.out.println("\n  ── Risk Meter ──");
        printScoreBar(score);

        System.out.println("\n══════════════════════════════════════════════════");
        System.out.println("  Stay safe online! Always verify URLs before");
        System.out.println("  entering passwords or personal information.");
        System.out.println("══════════════════════════════════════════════════\n");
    }

    /**
     * printScoreBar()
     * ---------------
     * Prints a simple visual bar showing how risky the score is.
     * Makes the output look more professional.
     *
     * Example for score 8:
     *   [████████░░░░░░░░░░░░] 8/20
     */
    public static void printScoreBar(int score) {
        int maxScore = 20;
        int filled = Math.min(score, maxScore); // cap at 20
        filled = Math.max(filled, 0);           // floor at 0

        System.out.print("  [");
        for (int i = 0; i < maxScore; i++) {
            if (i < filled) {
                System.out.print("█");
            } else {
                System.out.print("░");
            }
        }
        System.out.println("] " + score + "/20");
    }
}
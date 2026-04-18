import java.util.HashMap;
import java.util.LinkedList;

/**
 * DETECTOR CLASS
 * --------------
 * This is the CORE of the phishing detection system.
 * It runs 11 different checks on a URL and assigns a risk score.
 *
 * DATA STRUCTURES USED:
 * 1. Trie       → stores 60 trusted domains for fast lookup
 * 2. HashMap    → stores homoglyph mappings + score weights
 * 3. LinkedList → stores detection reasons dynamically
 */
public class Detector {

    // -------------------------------------------------------
    // DATA STRUCTURES
    // -------------------------------------------------------

    // Trie: stores all 60 trusted domains
    private Trie trustedDomainTrie;

    // HashMap A: maps lookalike Unicode characters to real ASCII
    private HashMap<Character, Character> homoglyphMap;

    // HashMap B: stores point values for each detection rule
    private HashMap<String, Integer> scoreWeights;

    // LinkedList: dynamically stores reasons for each triggered rule
    public LinkedList<String> reasons;
    // Flag: if true, verdict is forced to VERY HIGH RISK regardless of score
    public boolean isCriticalThreat = false;
    // Running total of risk score
    public int totalScore;

    // -------------------------------------------------------
    // CONSTRUCTOR
    // -------------------------------------------------------
    public Detector() {
        trustedDomainTrie = new Trie();
        homoglyphMap      = new HashMap<>();
        scoreWeights      = new HashMap<>();
        reasons           = new LinkedList<>();
        totalScore        = 0;

        initTrustedDomains();
        initHomoglyphMap();
        initScoreWeights();
    }

    // -------------------------------------------------------
    // INITIALIZATION: Load all 60 trusted domains into Trie
    // -------------------------------------------------------

    /**
     * initTrustedDomains()
     * --------------------
     * Inserts all 60 trusted domains into the Trie.
     * Organized into 8 real-world categories.
     */
    private void initTrustedDomains() {

        // --- Indian Banking & Finance (15) ---
        String[] indianBanking = {
            "sbi.co.in", "hdfcbank.com", "icicibank.com",
            "axisbank.com", "kotakbank.com", "pnbindia.in",
            "bankofbaroda.in", "canarabank.com", "unionbankofindia.co.in",
            "indusind.com", "yesbank.in", "paytm.com",
            "phonepe.com", "razorpay.com", "mobikwik.com"
        };

        // --- Global Finance (5) ---
        String[] globalFinance = {
            "paypal.com", "wise.com", "stripe.com",
            "mastercard.com", "visa.com"
        };

        // --- Tech Giants (13) ---
        String[] techGiants = {
            "google.com", "gmail.com", "youtube.com",
            "microsoft.com", "apple.com", "github.com",
            "stackoverflow.com", "linkedin.com", "zoom.us",
            "dropbox.com", "slack.com", "notion.so",
            "atlassian.com"
        };

        // --- Shopping (8) ---
        String[] shopping = {
            "amazon.com", "amazon.in", "flipkart.com",
            "myntra.com", "meesho.com", "snapdeal.com",
            "ebay.com", "shopify.com"
        };

        // --- Social Media (7) ---
        String[] socialMedia = {
            "facebook.com", "instagram.com", "twitter.com",
            "whatsapp.com", "reddit.com", "pinterest.com",
            "telegram.org"
        };

        // --- Streaming (5) ---
        String[] streaming = {
            "netflix.com", "hotstar.com", "spotify.com",
            "primevideo.com", "jiocinema.com"
        };

        // --- Education (5) ---
        String[] education = {
            "wikipedia.org", "khanacademy.org", "coursera.org",
            "udemy.com", "nptel.ac.in"
        };

        // --- Indian Government (7) ---
        String[] government = {
            "gov.in", "uidai.gov.in", "irctc.co.in",
            "incometax.gov.in", "mca.gov.in",
            "digitalindia.gov.in", "digilocker.gov.in"
        };

        // Insert all categories into the Trie
        for (String d : indianBanking)  trustedDomainTrie.insert(d);
        for (String d : globalFinance)  trustedDomainTrie.insert(d);
        for (String d : techGiants)     trustedDomainTrie.insert(d);
        for (String d : shopping)       trustedDomainTrie.insert(d);
        for (String d : socialMedia)    trustedDomainTrie.insert(d);
        for (String d : streaming)      trustedDomainTrie.insert(d);
        for (String d : education)      trustedDomainTrie.insert(d);
        for (String d : government)     trustedDomainTrie.insert(d);

        System.out.println("  [TRIE] " + trustedDomainTrie.countDomains() + " trusted domains loaded.");
    }

    // -------------------------------------------------------
    // INITIALIZATION: Homoglyph HashMap
    // -------------------------------------------------------

    /**
     * initHomoglyphMap()
     * ------------------
     * Maps visually similar Unicode characters to their ASCII equivalents.
     * Used to detect domains that LOOK real but use fake characters.
     *
     * Example: gооgle.com (Cyrillic о) looks like google.com but is FAKE
     */
    private void initHomoglyphMap() {
        // Cyrillic lookalikes
        homoglyphMap.put('а', 'a');  // Cyrillic а → a
        homoglyphMap.put('е', 'e');  // Cyrillic е → e
        homoglyphMap.put('о', 'o');  // Cyrillic о → o
        homoglyphMap.put('р', 'p');  // Cyrillic р → p
        homoglyphMap.put('с', 'c');  // Cyrillic с → c
        homoglyphMap.put('і', 'i');  // Cyrillic і → i
        homoglyphMap.put('ѕ', 's');  // Cyrillic ѕ → s
        homoglyphMap.put('ԁ', 'd');  // Cyrillic ԁ → d

        // Greek lookalikes
        homoglyphMap.put('ο', 'o');  // Greek omicron → o
        homoglyphMap.put('ϲ', 'c');  // Greek ϲ → c
        homoglyphMap.put('υ', 'u');  // Greek υ → u

        // Latin script lookalikes
        homoglyphMap.put('ⅼ', 'l');  // Roman numeral l → l
        homoglyphMap.put('ɡ', 'g');  // Latin script ɡ → g
        homoglyphMap.put('ı', 'i');  // Dotless i → i
        homoglyphMap.put('ƅ', 'b');  // Latin ƅ → b
        homoglyphMap.put('ʒ', 'z');  // Latin ʒ → z
    }

    // -------------------------------------------------------
    // INITIALIZATION: Score Weights HashMap
    // -------------------------------------------------------

    /**
     * initScoreWeights()
     * ------------------
     * Stores the point value for every detection rule.
     * Positive = risky, Negative = safe signal.
     */
    private void initScoreWeights() {
        scoreWeights.put("TrustedDomain",  -6);
        scoreWeights.put("HTTPS",          -2);
        scoreWeights.put("BrandMisuse",    +5);
        scoreWeights.put("Homoglyph",      +6);
        scoreWeights.put("Punycode",       +3);
        scoreWeights.put("Shortener",      +2);
        scoreWeights.put("SuspiciousTLD",  +3);
        scoreWeights.put("SubdomainAbuse", +3);
        scoreWeights.put("HyphenOveruse",  +2);
        scoreWeights.put("KeywordFound",   +3);
        scoreWeights.put("IPAddress",      +5);
    }

    // -------------------------------------------------------
    // HELPER: Add reason + update score
    // -------------------------------------------------------

    /**
     * addReason()
     * -----------
     * Called every time a rule is triggered.
     * Adds points to totalScore and logs reason into LinkedList.
     */
    private void addReason(String ruleName, String message) {
        int points = scoreWeights.getOrDefault(ruleName, 0);
        totalScore += points;
        String prefix = (points >= 0) ? "+" + points : "" + points;
        reasons.add(prefix + " " + message);
        System.out.println("  [HIT] " + prefix + " pts → " + message);
    }

    // -------------------------------------------------------
    // DETECTION RULE 1: Trusted Domain Check
    // -------------------------------------------------------

    /**
     * checkTrustedDomain()
     * --------------------
     * Uses the Trie to check if the full domain is a known safe site.
     * If found → subtract 6 points (strong safe signal)
     */
    public void checkTrustedDomain(URLParser url) {
        System.out.println("\n[CHECK 1] Trusted Domain Lookup (Trie)...");
        if (trustedDomainTrie.search(url.domain)) {
            addReason("TrustedDomain", "Domain is in trusted list → " + url.domain);
        } else {
            System.out.println("  → Not found in trusted domain Trie.");
        }
    }

    // -------------------------------------------------------
    // DETECTION RULE 2: HTTPS Check
    // -------------------------------------------------------

    /**
     * checkHTTPS()
     * ------------
     * HTTPS = encrypted connection = safer.
     * HTTP = unencrypted = more suspicious.
     * If HTTPS → subtract 2 points.
     */
    public void checkHTTPS(URLParser url) {
        System.out.println("\n[CHECK 2] HTTPS Protocol Check...");
        if (url.protocol.equals("https")) {
            addReason("HTTPS", "HTTPS protocol detected (safer connection)");
        } else {
            System.out.println("  → Protocol is: " + url.protocol + " (not HTTPS)");
        }
    }

    // -------------------------------------------------------
    // DETECTION RULE 3: Brand Misuse
    // -------------------------------------------------------

    /**
     * checkBrandMisuse()
     * ------------------
     * Checks if a well-known brand name appears in a non-official domain.
     *
     * Example:
     *   paypal-login.net     → contains "paypal" but NOT paypal.com → FAKE
     *   google-security.xyz  → contains "google" but NOT google.com → FAKE
     */
    public void checkBrandMisuse(URLParser url) {
        System.out.println("\n[CHECK 3] Brand Misuse Detection...");

        String[] brands = {
            "paypal", "google", "amazon", "apple", "microsoft",
            "facebook", "netflix", "linkedin", "twitter", "sbi",
            "hdfc", "icici", "axis", "kotak", "flipkart",
            "instagram", "whatsapp", "spotify", "youtube", "gmail",
            "paytm", "phonepe", "razorpay", "irctc", "uidai"
        };

        String fullDomain = url.domain;
        for (String brand : brands) {
            if (fullDomain.contains(brand) && !trustedDomainTrie.search(fullDomain)) {
                addReason("BrandMisuse", "Brand '" + brand + "' misused in non-official domain → " + fullDomain);
                return;
            }
        }
        System.out.println("  → No brand misuse detected.");
    }

    // -------------------------------------------------------
    // DETECTION RULE 4: Homoglyph Attack
    // -------------------------------------------------------

    /**
     * checkHomoglyph()
     * ----------------
     * Normalizes Unicode lookalike characters using HashMap.
     * If normalized domain matches a trusted domain → it's an impersonation!
     *
     * Example:
     *   gооgle.com (with Cyrillic о) → normalizes to google.com → FAKE!
     */
    public void checkHomoglyph(URLParser url) {
    System.out.println("\n[CHECK 4] Homoglyph Attack Detection...");

    StringBuilder normalized = new StringBuilder();
    for (char ch : url.domain.toCharArray()) {
        normalized.append(homoglyphMap.getOrDefault(ch, ch));
    }

    String normalizedDomain = normalized.toString();
    if (!url.domain.equals(normalizedDomain) && trustedDomainTrie.search(normalizedDomain)) {
    isCriticalThreat = true; // force VERY HIGH RISK
    addReason("Homoglyph",
        "Homoglyph attack detected! '" + url.domain 
        + "' is impersonating '" + normalizedDomain + "' — CRITICAL THREAT");
    } else {
    System.out.println("  → No homoglyph attack detected.");
    }
    if (!url.domain.equals(normalizedDomain) && trustedDomainTrie.search(normalizedDomain)) {
        // Homoglyph is extremely serious — override score to VERY HIGH RISK
        // Force total score to at least 11 (VERY HIGH RISK threshold)
        int currentScore = totalScore;
        int needed = Math.max(0, 11 - currentScore);
        totalScore += needed;

        // Still log it properly in LinkedList
        reasons.add("+" + needed + " Homoglyph attack detected! '"
            + url.domain + "' is impersonating '"
            + normalizedDomain + "' — CRITICAL THREAT");

        System.out.println("  [CRITICAL] Homoglyph attack → score forced to VERY HIGH RISK");
    } else {
        System.out.println("  → No homoglyph attack detected.");
    }
}

    // -------------------------------------------------------
    // DETECTION RULE 5: Punycode Detection
    // -------------------------------------------------------

    /**
     * checkPunycode()
     * ---------------
     * Punycode (xn--) is used to encode non-ASCII domain names.
     * Often used by attackers to create fake lookalike domains.
     *
     * Example: xn--googIe-com.com (looks like google but is fake)
     */
    public void checkPunycode(URLParser url) {
        System.out.println("\n[CHECK 5] Punycode Detection...");
        if (url.domain.startsWith("xn--") || url.domain.contains(".xn--")) {
            addReason("Punycode", "Punycode encoding (xn--) detected → possible IDN homograph attack");
        } else {
            System.out.println("  → No Punycode detected.");
        }
    }

    // -------------------------------------------------------
    // DETECTION RULE 6: URL Shortener Detection
    // -------------------------------------------------------

    /**
     * checkShortener()
     * ----------------
     * URL shorteners hide the real destination.
     * Phishers use them to disguise malicious links.
     */
    public void checkShortener(URLParser url) {
        System.out.println("\n[CHECK 6] URL Shortener Detection...");

        String[] shorteners = {
            "bit.ly", "tinyurl.com", "t.co", "lnkd.in",
            "goo.gl", "ow.ly", "is.gd", "buff.ly",
            "rebrand.ly", "cutt.ly", "short.io", "bl.ink"
        };

        for (String s : shorteners) {
            if (url.domain.equals(s)) {
                addReason("Shortener", "URL shortener detected → real destination is hidden: " + s);
                return;
            }
        }
        System.out.println("  → No URL shortener detected.");
    }

    // -------------------------------------------------------
    // DETECTION RULE 7: Suspicious TLD
    // -------------------------------------------------------

    /**
     * checkTLD()
     * ----------
     * Some TLDs are free or cheap and heavily used in phishing.
     * Examples: .xyz, .top, .click, .tk, .ml
     */
    public void checkTLD(URLParser url) {
        System.out.println("\n[CHECK 7] Suspicious TLD Detection...");

        String[] suspiciousTLDs = {
            ".xyz", ".top", ".click", ".biz", ".tk",
            ".ml", ".ga", ".cf", ".gq", ".pw",
            ".rest", ".zip", ".mov", ".fit", ".surf"
        };

        for (String t : suspiciousTLDs) {
            if (url.tld.equals(t)) {
                addReason("SuspiciousTLD", "High-risk TLD detected → " + t);
                return;
            }
        }
        System.out.println("  → TLD appears normal: " + url.tld);
    }

    // -------------------------------------------------------
    // DETECTION RULE 8: Subdomain Abuse
    // -------------------------------------------------------

    /**
     * checkSubdomain()
     * ----------------
     * Attackers add many subdomains to confuse users.
     *
     * Example: google.com.verify.login.fake.net
     * Looks like google.com at first glance but is completely fake.
     *
     * If more than 2 dots in domain → suspicious
     */
    public void checkSubdomain(URLParser url) {
        System.out.println("\n[CHECK 8] Subdomain Abuse Detection...");

        int dotCount = 0;
        for (char ch : url.domain.toCharArray()) {
            if (ch == '.') dotCount++;
        }

        if (dotCount > 2) {
            addReason("SubdomainAbuse",
                "Excessive subdomains detected (" + dotCount + " dots) → possible domain spoofing");
        } else {
            System.out.println("  → Subdomain depth is normal (" + dotCount + " dots).");
        }
    }

    // -------------------------------------------------------
    // DETECTION RULE 9: Hyphen Overuse
    // -------------------------------------------------------

    /**
     * checkHyphen()
     * -------------
     * Legitimate domains rarely have multiple hyphens.
     * Phishing domains often look like: paypal-secure-login-verify.com
     *
     * If 2 or more hyphens in domain → suspicious
     */
    public void checkHyphen(URLParser url) {
        System.out.println("\n[CHECK 9] Hyphen Overuse Detection...");

        int hyphenCount = 0;
        for (char ch : url.domain.toCharArray()) {
            if (ch == '-') hyphenCount++;
        }

        if (hyphenCount >= 2) {
            addReason("HyphenOveruse",
                "Multiple hyphens (" + hyphenCount + ") found in domain → common phishing pattern");
        } else {
            System.out.println("  → Hyphen count is normal (" + hyphenCount + ").");
        }
    }

    // -------------------------------------------------------
    // DETECTION RULE 10: Suspicious Keywords
    // -------------------------------------------------------

    /**
     * checkKeywords()
     * ---------------
     * Phishing URLs commonly contain action words to trick users
     * into thinking they need to do something urgent.
     *
     * Checks entire raw URL (domain + path) for risky keywords.
     */
    public void checkKeywords(URLParser url) {
        System.out.println("\n[CHECK 10] Suspicious Keyword Detection...");

        String[] keywords = {
            "login", "verify", "update", "secure", "password",
            "bank", "account", "signin", "confirm", "alert",
            "suspend", "urgent", "validate", "recover", "unlock",
            "billing", "checkout", "cardverify", "otp", "kyc"
        };

        String fullURL = url.rawInput.toLowerCase();
        for (String kw : keywords) {
            if (fullURL.contains(kw)) {
                addReason("KeywordFound", "Suspicious keyword found in URL → '" + kw + "'");
                return;
            }
        }
        System.out.println("  → No suspicious keywords found.");
    }

    // -------------------------------------------------------
    // DETECTION RULE 11: IP Address Detection
    // -------------------------------------------------------

    /**
     * checkIPAddress()
     * ----------------
     * Legitimate websites use domain names, not raw IP addresses.
     * If URL uses an IP directly → very suspicious.
     *
     * Example: http://192.168.1.1/login → SUSPICIOUS
     */
    public void checkIPAddress(URLParser url) {
        System.out.println("\n[CHECK 11] IP Address Detection...");

        // Regex pattern: four groups of digits separated by dots
        if (url.domain.matches("\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}")) {
            addReason("IPAddress",
                "Raw IP address used as domain → " + url.domain + " (legitimate sites use domain names)");
        } else {
            System.out.println("  → No raw IP address detected.");
        }
    }

    // -------------------------------------------------------
    // RUN ALL CHECKS
    // -------------------------------------------------------

    /**
     * runAllChecks()
     * --------------
     * Runs all 11 detection rules in sequence.
     * Called from Main.java after URL is parsed.
     */
    public void runAllChecks(URLParser url) {
        System.out.println("\n╔══════════════════════════════════════════╗");
        System.out.println("║        RUNNING DETECTION ENGINE          ║");
        System.out.println("╚══════════════════════════════════════════╝");

        checkTrustedDomain(url);
        checkHTTPS(url);
        checkBrandMisuse(url);
        checkHomoglyph(url);
        checkPunycode(url);
        checkShortener(url);
        checkTLD(url);
        checkSubdomain(url);
        checkHyphen(url);
        checkKeywords(url);
        checkIPAddress(url);

        System.out.println("\n══════════════════════════════════════════════");
        System.out.println("  All checks complete. Final Score: " + totalScore);
        System.out.println("══════════════════════════════════════════════");
    }
}
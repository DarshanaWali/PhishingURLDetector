/**
 * URL Parser Class
 * Manually parses a URL into its components using Java String operations.
 * No external libraries used.
 */
public class URLParser {

    // Fields to store parsed components
    public String protocol = "";    // http or https
    public String domain = "";      // full domain (e.g., paypal-login.net)
    public String subdomain = "";   // subdomain part (e.g., secure.login)
    public String rootDomain = "";  // root domain (e.g., paypal-login)
    public String tld = "";         // top-level domain (e.g., .net)
    public String path = "";        // path after domain (e.g., /verify/account)
    public String rawInput = "";    // original URL as entered

    /**
     * parse() - Breaks the URL into parts using split/substring
     * Example: "http://secure.paypal-login.net/verify"
     *   protocol  → http
     *   domain    → secure.paypal-login.net
     *   subdomain → secure
     *   rootDomain→ paypal-login
     *   tld       → .net
     *   path      → /verify
     */
    public void parse(String url) {
        this.rawInput = url;
        url = url.trim().toLowerCase();

        // -----------------------------------------------
        // STEP 1: Extract Protocol (http or https)
        // -----------------------------------------------
        if (url.startsWith("https://")) {
            protocol = "https";
            url = url.substring(8); // Remove "https://"
        } else if (url.startsWith("http://")) {
            protocol = "http";
            url = url.substring(7); // Remove "http://"
        } else if (url.startsWith("ftp://")) {
            protocol = "ftp";
            url = url.substring(6); // Remove "ftp://"
        } else {
            protocol = "unknown";
            // Try to process anyway even without protocol
        }

        // -----------------------------------------------
        // STEP 2: Remove any query parameters (?foo=bar)
        // -----------------------------------------------
        int queryIndex = url.indexOf("?");
        if (queryIndex != -1) {
            url = url.substring(0, queryIndex);
        }

        // -----------------------------------------------
        // STEP 3: Separate domain from path
        // Everything before first "/" is domain
        // -----------------------------------------------
        int slashIndex = url.indexOf("/");
        if (slashIndex != -1) {
            domain = url.substring(0, slashIndex);
            path = url.substring(slashIndex); // includes leading "/"
        } else {
            domain = url;
            path = "";
        }

        // -----------------------------------------------
        // STEP 4: Remove port number if present
        // Example: google.com:8080 → google.com
        // -----------------------------------------------
        int portIndex = domain.indexOf(":");
        if (portIndex != -1) {
            domain = domain.substring(0, portIndex);
        }

        // -----------------------------------------------
        // STEP 5: Extract TLD (last part after final dot)
        // -----------------------------------------------
        int lastDot = domain.lastIndexOf(".");
        if (lastDot != -1) {
            tld = domain.substring(lastDot);          // e.g., ".net"
            String withoutTLD = domain.substring(0, lastDot); // e.g., "secure.paypal-login"

            // -----------------------------------------------
            // STEP 6: Extract subdomain and rootDomain
            // -----------------------------------------------
            int lastDot2 = withoutTLD.lastIndexOf(".");
            if (lastDot2 != -1) {
                subdomain = withoutTLD.substring(0, lastDot2);    // everything before last dot
                rootDomain = withoutTLD.substring(lastDot2 + 1);  // last segment before TLD
            } else {
                subdomain = "";
                rootDomain = withoutTLD; // no subdomain, just root
            }
        } else {
            // No dot found — treat entire thing as domain
            tld = "";
            rootDomain = domain;
        }
    }

    /**
     * printComponents() - Displays all parsed URL components
     * Very useful for debugging and viva explanation
     */
    public void printComponents() {
        System.out.println("\n┌─────────────────────────────┐");
        System.out.println("│       URL BREAKDOWN          │");
        System.out.println("└─────────────────────────────┘");
        System.out.println("  Original  : " + rawInput);
        System.out.println("  Protocol  : " + (protocol.isEmpty() ? "(none)" : protocol));
        System.out.println("  Domain    : " + (domain.isEmpty() ? "(none)" : domain));
        System.out.println("  Subdomain : " + (subdomain.isEmpty() ? "(none)" : subdomain));
        System.out.println("  Root      : " + (rootDomain.isEmpty() ? "(none)" : rootDomain));
        System.out.println("  TLD       : " + (tld.isEmpty() ? "(none)" : tld));
        System.out.println("  Path      : " + (path.isEmpty() ? "(none)" : path));
        System.out.println("──────────────────────────────");
    }
}
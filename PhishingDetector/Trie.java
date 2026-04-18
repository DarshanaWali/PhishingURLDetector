/**
 * TRIE DATA STRUCTURE
 * -------------------
 * A Trie (pronounced "try") is a tree-like data structure
 * where each node stores one character of a string.
 *
 * WHY TRIE FOR THIS PROJECT?
 * - Searching a domain takes O(n) time where n = length of domain
 * - Much faster than searching a list one by one
 * - Perfect for prefix-based domain lookups
 *
 * TRUSTED DOMAINS STORED (60 total across 8 categories):
 *
 * Indian Banking & Finance (15):
 *   sbi.co.in, hdfcbank.com, icicibank.com, axisbank.com,
 *   kotakbank.com, pnbindia.in, bankofbaroda.in, canarabank.com,
 *   unionbankofindia.co.in, indusind.com, yesbank.in,
 *   paytm.com, phonepe.com, razorpay.com, mobikwik.com
 *
 * Global Finance (5):
 *   paypal.com, wise.com, stripe.com, mastercard.com, visa.com
 *
 * Tech Giants (13):
 *   google.com, gmail.com, youtube.com, microsoft.com, apple.com,
 *   github.com, stackoverflow.com, linkedin.com, zoom.us,
 *   dropbox.com, slack.com, notion.so, atlassian.com
 *
 * Shopping (8):
 *   amazon.com, amazon.in, flipkart.com, myntra.com,
 *   meesho.com, snapdeal.com, ebay.com, shopify.com
 *
 * Social Media (7):
 *   facebook.com, instagram.com, twitter.com, whatsapp.com,
 *   reddit.com, pinterest.com, telegram.org
 *
 * Streaming (5):
 *   netflix.com, hotstar.com, spotify.com, primevideo.com, jiocinema.com
 *
 * Education (5):
 *   wikipedia.org, khanacademy.org, coursera.org, udemy.com, nptel.ac.in
 *
 * Indian Government (7):
 *   gov.in, uidai.gov.in, irctc.co.in, incometax.gov.in,
 *   mca.gov.in, digitalindia.gov.in, digilocker.gov.in
 */
public class Trie {

    // -------------------------------------------------------
    // TRIE NODE (inner class)
    // Each node holds 128 possible children (one per ASCII char)
    // -------------------------------------------------------
    private static class TrieNode {
        TrieNode[] children = new TrieNode[128]; // for all ASCII characters
        boolean isEndOfWord = false;             // true = complete domain ends here
    }

    // Root node — starting point of the Trie
    private TrieNode root;

    /**
     * Constructor
     * Creates an empty Trie with just the root node
     */
    public Trie() {
        root = new TrieNode();
    }

    /**
     * insert(domain)
     * --------------
     * Adds a trusted domain into the Trie character by character.
     *
     * Example: insert("google.com")
     * Creates path: root → g → o → o → g → l → e → . → c → o → m [END]
     *
     * Time Complexity: O(n) where n = length of domain
     */
    public void insert(String domain) {
        TrieNode current = root;
        domain = domain.toLowerCase().trim(); // normalize

        for (char ch : domain.toCharArray()) {
            int index = (int) ch;

            // Only handle standard ASCII characters
            if (index < 0 || index >= 128) continue;

            // If path doesn't exist, create a new node
            if (current.children[index] == null) {
                current.children[index] = new TrieNode();
            }

            // Move to next node
            current = current.children[index];
        }

        // Mark the last node as end of a valid domain
        current.isEndOfWord = true;
    }

    /**
     * search(domain)
     * --------------
     * Checks if a domain exists in the Trie.
     * Returns true if the COMPLETE domain was inserted before.
     *
     * Example: search("google.com") → true
     *          search("google.org") → false
     *          search("goo")        → false (incomplete)
     *
     * Time Complexity: O(n) where n = length of domain
     */
    public boolean search(String domain) {
        TrieNode current = root;
        domain = domain.toLowerCase().trim(); // normalize

        for (char ch : domain.toCharArray()) {
            int index = (int) ch;

            // Character out of range or path missing → not found
            if (index < 0 || index >= 128) return false;
            if (current.children[index] == null) return false;

            // Move to next node
            current = current.children[index];
        }

        // Must be a complete domain (not just a prefix)
        return current.isEndOfWord;
    }

    /**
     * startsWith(prefix)
     * ------------------
     * Checks if any inserted domain starts with the given prefix.
     * Useful for partial domain matching.
     *
     * Example: startsWith("goo") → true (because google.com exists)
     */
    public boolean startsWith(String prefix) {
        TrieNode current = root;
        prefix = prefix.toLowerCase().trim();

        for (char ch : prefix.toCharArray()) {
            int index = (int) ch;
            if (index < 0 || index >= 128) return false;
            if (current.children[index] == null) return false;
            current = current.children[index];
        }

        return true; // prefix path exists
    }

    /**
     * countDomains()
     * --------------
     * Counts how many domains are stored in the Trie.
     * Uses recursive traversal (DFS).
     */
    public int countDomains() {
        return countHelper(root);
    }

    // Recursive helper for countDomains()
    private int countHelper(TrieNode node) {
        if (node == null) return 0;
        int count = node.isEndOfWord ? 1 : 0;
        for (TrieNode child : node.children) {
            count += countHelper(child);
        }
        return count;
    }
}
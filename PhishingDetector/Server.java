import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpExchange;

import java.io.*;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;

/**
 * SERVER CLASS
 * ------------
 * A simple built-in Java HTTP server.
 * No external libraries needed — uses com.sun.net.httpserver
 * which comes built into Java itself.
 *
 * ROUTES:
 *   GET  /          → serves index.html
 *   GET  /style.css → serves style.css
 *   GET  /analyze   → runs phishing detection on URL param
 */
public class Server {

    public static void main(String[] args) throws Exception {

        // Create HTTP server on port 8080
        HttpServer server = HttpServer.create(new InetSocketAddress(8080), 0);

        // Route: serve index.html at root
        server.createContext("/", new StaticFileHandler());

        // Route: analyze a URL
        server.createContext("/analyze", new AnalyzeHandler());

        // Start the server
        server.start();
        System.out.println("╔══════════════════════════════════════════╗");
        System.out.println("║   Phishing Detector Server Started!      ║");
        System.out.println("║   Open: http://localhost:8080            ║");
        System.out.println("╚══════════════════════════════════════════╝");
    }

    // -------------------------------------------------------
    // STATIC FILE HANDLER
    // Serves index.html and style.css to the browser
    // -------------------------------------------------------
    static class StaticFileHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {

            String requestedPath = exchange.getRequestURI().getPath();

            // Default to index.html
            if (requestedPath.equals("/")) {
                requestedPath = "/index.html";
            }

            // Remove leading slash to get filename
            String fileName = requestedPath.substring(1);
            File file = new File(fileName);

            if (file.exists()) {
                // Determine content type
                String contentType = "text/html";
                if (fileName.endsWith(".css")) contentType = "text/css";
                if (fileName.endsWith(".js"))  contentType = "application/javascript";

                // Read file and send response
                byte[] response = Files.readAllBytes(Paths.get(fileName));
                exchange.getResponseHeaders().set("Content-Type", contentType);
                exchange.sendResponseHeaders(200, response.length);
                OutputStream os = exchange.getResponseBody();
                os.write(response);
                os.close();
            } else {
                // File not found
                String response = "404 - File Not Found";
                exchange.sendResponseHeaders(404, response.length());
                OutputStream os = exchange.getResponseBody();
                os.write(response.getBytes());
                os.close();
            }
        }
    }

    // -------------------------------------------------------
    // ANALYZE HANDLER
    // Receives URL from frontend, runs detection, returns JSON
    // -------------------------------------------------------
    static class AnalyzeHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {

            // Allow cross-origin requests (needed for browser)
            exchange.getResponseHeaders().set("Access-Control-Allow-Origin", "*");
            exchange.getResponseHeaders().set("Content-Type", "application/json");

            // Get the query string from URL
            // Example: /analyze?url=http://paypal-login.xyz
            String query = exchange.getRequestURI().getQuery();

            if (query == null || !query.startsWith("url=")) {
                String error = "{\"error\": \"No URL provided\"}";
                exchange.sendResponseHeaders(400, error.length());
                OutputStream os = exchange.getResponseBody();
                os.write(error.getBytes());
                os.close();
                return;
            }

            // Extract and decode the URL parameter
            String targetURL = query.substring(4); // remove "url="
            targetURL = URLDecoder.decode(targetURL, StandardCharsets.UTF_8);

            // -----------------------------------------------
            // RUN DETECTION ENGINE
            // -----------------------------------------------
            URLParser parser = new URLParser();
            parser.parse(targetURL);

            Detector detector = new Detector();
            detector.runAllChecks(parser);

            int score = detector.totalScore;
            // If homoglyph attack detected, force VERY HIGH RISK regardless of score
            int finalScore = detector.isCriticalThreat ? Math.max(score, 11) : score;
            String verdict = ScoreEngine.getVerdict(finalScore);
            String detail  = ScoreEngine.getVerdictDetail(finalScore);

            // -----------------------------------------------
            // BUILD JSON RESPONSE
            // -----------------------------------------------
            StringBuilder reasonsJson = new StringBuilder("[");
            for (int i = 0; i < detector.reasons.size(); i++) {
                reasonsJson.append("\"")
                           .append(detector.reasons.get(i)
                           .replace("\"", "'")
                           .replace("\\", "/"))
                           .append("\"");
                if (i < detector.reasons.size() - 1) {
                    reasonsJson.append(",");
                }
            }
            reasonsJson.append("]");

            // Build URL components JSON
            String componentsJson = "{"
                + "\"protocol\":\"" + parser.protocol + "\","
                + "\"domain\":\"" + parser.domain + "\","
                + "\"subdomain\":\"" + parser.subdomain + "\","
                + "\"rootDomain\":\"" + parser.rootDomain + "\","
                + "\"tld\":\"" + parser.tld + "\","
                + "\"path\":\"" + parser.path + "\""
                + "}";

            // Final JSON response
            String json = "{"
                + "\"url\":\"" + targetURL.replace("\"", "'") + "\","
                + "\"score\":" + finalScore + ","
                + "\"verdict\":\"" + verdict.replaceAll("[^a-zA-Z0-9 ]", "") + "\","
                + "\"detail\":\"" + detail + "\","
                + "\"reasons\":" + reasonsJson + ","
                + "\"components\":" + componentsJson
                + "}";

            // Send response
            byte[] responseBytes = json.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, responseBytes.length);
            OutputStream os = exchange.getResponseBody();
            os.write(responseBytes);
            os.close();
        }
    }
}
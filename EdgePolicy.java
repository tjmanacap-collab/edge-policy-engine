import java.util.HashMap;
import java.util.Map;

public class EdgePolicy {

    private static final class TokenInfo {
        final String userId;
        final String role;

        TokenInfo(String userId, String role) {
            this.userId = userId;
            this.role = role;
        }
    }

    private static final class TokenBucket {
        double tokens;
        long lastMs;

        TokenBucket(double tokens, long lastMs) {
            this.tokens = tokens;
            this.lastMs = lastMs;
        }
    }

    private int bucketCapacity = 5;
    private double refillPerSec = 1.0;
    private final Map<String, TokenInfo> tokens = new HashMap<>();
    private final Map<String, TokenBucket> buckets = new HashMap<>();

    public void configureBucket(int capacity, double refillPerSec) {
        this.bucketCapacity = capacity;
        this.refillPerSec = refillPerSec;
    }

    public void registerToken(String token, String userId, String role) {
        tokens.put(token, new TokenInfo(userId, role));
    }

    /*
     * TODO (Stage 1): Per-IP token-bucket rate limiter.
     * - Look up 'ip' in 'buckets'. If absent, create a new TokenBucket starting
     *   full (tokens = bucketCapacity, lastMs = nowMs).
     * - Otherwise, compute elapsedSec = Math.max(0.0, (nowMs - lastMs) / 1000.0),
     *   refill tokens up to bucketCapacity, and update lastMs = nowMs.
     * - If tokens >= 1.0, consume 1.0 token and return true; else return false.
     */
    public boolean allowRateLimit(String ip, long nowMs) {
        TokenBucket b = buckets.get(ip);
        if (b == null) {

            b = new TokenBucket(bucketCapacity, nowMs);
            buckets.put(ip, b);
        } else {

            double elapsedSec = Math.max(0.0, (nowMs - b.lastMs) / 1000.0);
            b.tokens = Math.min(bucketCapacity, b.tokens + elapsedSec * refillPerSec);
            b.lastMs = nowMs;
        }
        if (b.tokens >= 1.0) {
            b.tokens -= 1.0;
            return true;
        }

        return false;
    }

    /*
     * TODO (Stage 2): Authentication and BOLA ownership check.
     * - Return "UNAUTHENTICATED" if token is null, "-", or not in 'tokens'.
     * - Parse path segments after leading '/'. Valid routes start with "users"
     *   or "orders" and have a non-empty second segment (<owner>). Otherwise
     *   return "UNKNOWN_ROUTE".
     * - Fail closed: return "BOLA_FORBIDDEN" unless info.role.equals("admin")
     *   or info.userId.equals(owner).
     * - Return "OK" when authorized.
     */
        public String checkAuthAndBola(String token, String path) {

            if (token == null || token.equals("-")) {
                return "UNAUTHENTICATED";
            }
            TokenInfo info = tokens.get(token);
            if (info == null) {
                return "UNAUTHENTICATED";
            }

            if (path == null || !path.startsWith("/")) {
                return "UNKNOWN_ROUTE";
            }
            String[] segs = path.substring(1).split("/", -1);
            if (segs.length < 2
                    || !(segs[0].equals("users") || segs[0].equals("orders"))
                    || segs[1].isEmpty()) {
                return "UNKNOWN_ROUTE";
            }

            if (info.role.equals("admin") || info.userId.equals(segs[1])) {
                return "OK";
            }
            return "BOLA_FORBIDDEN";
    }

    /*
     * TODO (Stage 3): Positive-allowlist schema validation.
     * - For GET: return true only if body is null, empty, or "-".
     * - For POST to "/orders/...": body must contain semicolon-separated
     *   key=value pairs with no duplicate keys and ONLY the keys "item" and
     *   "amount" (both required).
     *   - "item": 1..32 characters, only [A-Za-z0-9_-].
     *   - "amount": integer in [1, 10000].
     * - Any other method, route, or malformed body returns false.
     */
    public boolean validateSchema(String method, String path, String body) {
        if (method == null) {
            return false;
        }
        if (method.equals("GET")) {
            return body == null || body.isEmpty() || body.equals("-");
        }
        if (method.equals("POST") && path != null && path.startsWith("/orders/")) {
            if (body == null || body.isEmpty() || body.equals("-")) {
                return false;
            }
            java.util.Set<String> seen = new java.util.HashSet<>();
            String item = null;
            String amount = null;
            for (String pair : body.split(";", -1)) {
                int eq = pair.indexOf('=');

                if (eq <= 0 || eq >= pair.length() - 1) {
                    return false;
                }
                String key = pair.substring(0, eq);
                String val = pair.substring(eq + 1);
                if (!key.equals("item") && !key.equals("amount")) {
                    return false;
                }
                if (!seen.add(key)) {
                    return false;
                }
                if (key.equals("item")) {
                    item = val;
                } else {
                    amount = val;
                }
            }
            if (item == null || amount == null) {
                return false;
            }

            if (item.length() < 1 || item.length() > 32) {
                return false;
            }
            for (int i = 0; i < item.length(); i++) {
                char c = item.charAt(i);
                boolean ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                        || (c >= '0' && c <= '9') || c == '_' || c == '-';
                if (!ok) {
                    return false;
                }
            }

            for (int i = 0; i < amount.length(); i++) {
                char c = amount.charAt(i);
                if (c < '0' || c > '9') {
                    return false;
                }
            }
            try {
                int amt = Integer.parseInt(amount);
                return amt >= 1 && amt <= 10000;
            } catch (NumberFormatException e) {
                return false;
            }
        }

        return false;
    }

    /*
     * TODO (Stage 4): Evaluate the full defense-in-depth pipeline in order:
     * 1. allowRateLimit(req.ip, req.timestampMs) -> false => DENY 429 "RATE_LIMIT"
     * 2. checkAuthAndBola(req.token, req.path):
     *      "UNAUTHENTICATED" => DENY 401 "UNAUTHENTICATED"
     *      any non-"OK"      => DENY 403 <reason>
     * 3. validateSchema(req.method, req.path, req.body) -> false => DENY 400 "SCHEMA_INVALID"
     * 4. Otherwise => ALLOW 200 "OK" with the authenticated user's userId.
     */
    public Main.Decision evaluate(Main.Request req) {

        if (!allowRateLimit(req.ip, req.timestampMs)) {
            return new Main.Decision(false, 429, "RATE_LIMIT", "-");
        }

        String authResult = checkAuthAndBola(req.token, req.path);
        if (authResult.equals("UNAUTHENTICATED")) {
            return new Main.Decision(false, 401, "UNAUTHENTICATED", "-");
        }
        if (!authResult.equals("OK")) {
            return new Main.Decision(false, 403, authResult, "-");
        }

        if (!validateSchema(req.method, req.path, req.body)) {
            return new Main.Decision(false, 400, "SCHEMA_INVALID", "-");
        }

        return new Main.Decision(true, 200, "OK", tokens.get(req.token).userId);
    }
}

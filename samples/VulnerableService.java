// samples/VulnerableService.java
// -----------------------------------------------------------------------
// WARNING: This file is intentionally vulnerable for DEMO purposes only.
// -----------------------------------------------------------------------

import java.sql.*;
import java.io.*;
import java.lang.Runtime;

public class VulnerableService {

    // ── [1] Hardcoded Secrets ─────────────────────────────────────────────
    // DEMO: fields are intentionally unused — they represent leaked credentials
    @SuppressWarnings("unused")
    private static final String password = "hardcoded_db_password_123";
    @SuppressWarnings("unused")
    private static final String api_key  = "AIzaSyEXAMPLE-RealLookingKeyHere";
    @SuppressWarnings("unused")
    private static final String secret   = "jwt-secret-key-never-expose-this";

    // ── [2] SQL Injection Risk ────────────────────────────────────────────
    public ResultSet getUser(Connection conn, String userId) throws SQLException {
        // BAD: string concatenation in SQL
        String query = "SELECT * FROM users WHERE id=" + userId;
        Statement stmt = conn.createStatement();
        return stmt.executeQuery(query);
    }

    public void deleteOrder(Connection conn, String orderId) throws SQLException {
        // BAD: string concatenation in SQL
        String sql = "DELETE FROM orders WHERE order_id='" + orderId + "'";
        conn.createStatement().executeUpdate(sql);
    }

    // ── [3] Dangerous Functions ───────────────────────────────────────────
    public void runCommand(String userInput) throws IOException {
        // BAD: Runtime.exec with user-controlled input — OS command injection
        Runtime.getRuntime().exec(new String[]{"sh", "-c", userInput});
    }

    public void buildProcess(String cmd) throws IOException {
        // BAD: ProcessBuilder with untrusted argument
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.start();
    }

    public Object deserialize(byte[] data) throws IOException, ClassNotFoundException {
        // BAD: ObjectInputStream deserialization — known RCE vector
        ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(data));
        return ois.readObject();
    }
}

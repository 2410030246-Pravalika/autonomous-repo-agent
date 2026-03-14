// samples/vulnerable_app.js
// -----------------------------------------------------------------------
// WARNING: This file is intentionally vulnerable for DEMO purposes only.
// -----------------------------------------------------------------------

// ── [1] Hardcoded Secrets ───────────────────────────────────────────────
const api_key = "sk-prod-9tSrke72I7mpuQlxCurrnqEXAMPLEKEY";
const secret = "my-jwt-signing-secret-do-not-share";
const token = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.EXAMPLE";

// ── [2] SQL Injection Risk ───────────────────────────────────────────────
function getUser(userId) {
    // BAD: string concatenation in SQL query
    const query = "SELECT * FROM users WHERE id=" + userId;
    db.execute(query);
}

function searchProducts(keyword) {
    // BAD: template literal SQL (f-string equivalent)
    const sql = `SELECT * FROM products WHERE name LIKE '%${keyword}%'`;
    db.execute(sql);
}

// ── [3] Dangerous Functions ──────────────────────────────────────────────
function processUserInput(userCode) {
    // BAD: eval with user-controlled input
    const result = eval(userCode);
    return result;
}

function createDynamicFunction(body) {
    // BAD: Function constructor — equivalent to eval
    const fn = new Function("x", body);
    return fn(42);
}

function renderContent(htmlContent) {
    // BAD: innerHTML assignment allows XSS
    document.getElementById("output").innerHTML = htmlContent;
}

function legacyWrite(content) {
    // BAD: document.write susceptible to XSS
    document.write(content);
}

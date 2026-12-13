const express = require('express');
const cors = require('cors');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const dbConfig = require('./configdb');
const { DatabaseSync } = require('node:sqlite'); // FLAW 2 FIX: real DB for prepared statements

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Ensure upload folder exists inside public web root (Dangerous!)
const uploadDir = path.join(__dirname, 'public/uploads');
if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir, { recursive: true });

app.use('/uploads', express.static(uploadDir));
app.use(express.static('public'));

// FLAW 6 (Part A): Permissive CORS allowing any malicious website
app.use(cors({ origin: '*' }));

// FIX 6 (Part B): JWT verification middleware for external pharmacy API
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
  throw new Error('Missing required environment variable: JWT_SECRET');
}

function authenticateJwt(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Missing or malformed Authorization header' });
  }

  const token = authHeader.slice(7).trim();
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    return next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid or expired JWT token' });
  }
}

// Mock logged-in session middleware (simulates Patient ID 1002 logged in)
app.use((req, res, next) => {
  req.user = { id: '1002', role: 'patient' };
  // FLAW 3 FIX (Session): HttpOnly stops JavaScript reading the cookie, so even if
  // an XSS slipped through, document.cookie cannot steal it. SameSite=Strict stops
  // the cookie being sent on cross-site requests (CSRF protection).
  res.cookie('sessionId', 'demo-session-1002', { httpOnly: true, sameSite: 'strict' });
  next();
});

// Mock EHR Database Records
const patientsDB = {
  '1002': { id: '1002', name: 'Ahmad Zulkifli', diagnosis: 'Seasonal Allergies', ic: '990101-10-5511' },
  '1003': { id: '1003', name: 'Siti Aminah (VICTIM)', diagnosis: 'HIV Positive / Confidential Therapy', ic: '950512-08-6622' }
};

// =========================================================================
// FLAW 1: BOLA / IDOR (Member 1)
// Exploit: GET /api/v1/patients/1003/profile while logged in as 1002
// =========================================================================
// =========================================================================
// FLAW 1 FIXED: BOLA / IDOR Mitigated with Strict RBAC & Ownership Check
// =========================================================================
app.get('/api/v1/patients/:id/profile', (req, res) => {
  const requestedPatientId = req.params.id;

  // Enforce ownership: Only the patient themselves OR an authorized doctor can view
  if (req.user.role !== 'doctor' && req.user.id !== requestedPatientId) {
    return res.status(403).json({
      error: '403 Access Denied: You are not authorized to view another patient\'s medical record.'
    });
  }

  const record = patientsDB[requestedPatientId];
  if (!record) return res.status(404).json({ error: 'Patient not found' });
  res.json(record);
});

// =========================================================================
// FLAW 2 FIXED: SQL Injection Mitigated with Input Whitelisting
//               + Prepared Statements (Parameterized Queries)
// =========================================================================
// Real in-memory SQLite database (built into Node.js 22+, no install needed)
const db = new DatabaseSync(':memory:');
db.exec(`
  CREATE TABLE clinical_notes (
    id INTEGER PRIMARY KEY,
    patient_id TEXT NOT NULL,
    condition TEXT NOT NULL,
    notes TEXT NOT NULL
  );
  INSERT INTO clinical_notes (patient_id, condition, notes) VALUES
    ('1002', 'Seasonal Allergies', 'Prescribed antihistamine, review in 3 months'),
    ('1002', 'Mild Asthma', 'Use inhaler when needed'),
    ('1003', 'HIV Positive', 'Confidential therapy - restricted'),
    ('1003', 'Depression', 'Confidential counselling sessions');
`);

// Prepared once. The ? placeholders are bound as DATA, never parsed as SQL.
// The patient_id filter also stops one patient searching another's notes.
const searchNotesStmt = db.prepare(
  'SELECT condition, notes FROM clinical_notes WHERE patient_id = ? AND condition LIKE ?'
);

// Whitelist: letters, digits, spaces and hyphen only, max 50 characters
const SEARCH_WHITELIST = /^[A-Za-z0-9 \-]{0,50}$/;

app.get('/api/v1/clinical/search', (req, res, next) => {
  try {
    const keyword = String(req.query.q || '');

    // Trigger simulated DB error for Flaw 5A demo if user types 'ERROR'
    // (kept for Member 3's error-handling demo)
    if (keyword.toUpperCase() === 'ERROR') {
      throw new Error(`PostgreSQL Syntax Error near "${keyword}" at ${__filename} using DB user ${dbConfig.user}`);
    }

    // Layer 1: Input whitelisting - reject SQL metacharacters such as ' ; --
    if (!SEARCH_WHITELIST.test(keyword)) {
      return res.status(400).json({ error: 'Invalid search keyword. Only letters, numbers, spaces and hyphens are allowed.' });
    }

    // Layer 2: Prepared statement - keyword is passed as a bound parameter
    const results = searchNotesStmt.all(req.user.id, `%${keyword}%`);
    res.json({ results });
  } catch (err) {
    next(err);
  }
});

// =========================================================================
// FLAW 3 FIXED: Stored XSS Mitigated with Input Whitelisting,
//               Context-Aware Output Encoding, CSP and Secure Cookie Flags
// =========================================================================
let prescriptions = [{ id: 1, note: 'Take Paracetamol 500mg after meals.' }];

// Whitelist: letters, digits, spaces and common prescription punctuation.
// Angle brackets < > are NOT allowed, so HTML tags cannot be stored.
const NOTE_WHITELIST = /^[A-Za-z0-9 .,:;()\-\/%+'"]{1,500}$/;

// Output encoding for the HTML body context: turns special characters
// into harmless entities so the browser shows them as text, not code.
function escapeHtml(text) {
  return String(text)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

app.post('/api/v1/prescriptions/notes', (req, res) => {
  const note = req.body.note;

  // Layer 1: Input whitelisting
  if (typeof note !== 'string' || !NOTE_WHITELIST.test(note)) {
    return res.status(400).json({ error: 'Invalid note. HTML tags and special characters such as < > are not allowed (max 500 characters).' });
  }

  prescriptions.push({ id: prescriptions.length + 1, note: note });
  res.json({ status: 'Saved' });
});

app.get('/api/v1/prescriptions/view', (req, res) => {
  // Layer 2: Content Security Policy - browser refuses to run any inline script
  res.set('Content-Security-Policy', "default-src 'self'; script-src 'none'; object-src 'none'");

  // Layer 3: Output encoding - every note is escaped before it goes into HTML
  const html = prescriptions.map(p => `<li>${escapeHtml(p.note)}</li>`).join('');
  res.send(`<html><body><h2>Prescriptions</h2><ul>${html}</ul><a href="/">Back</a></body></html>`);
});

// =========================================================================
// FIX 4: Secure File Upload & Path Traversal Defense (Member 3 - Diniy)
// Controls: Memory buffer inspection, extension + MIME + PDF magic-byte
//           validation, UUID renaming, path canonicalization, private vault
// =========================================================================
const VAULT_DIR = path.resolve(__dirname, 'private_vault');
const LOG_DIR = path.resolve(__dirname, 'logs');

// Ensure secure private storage & audit log folders exist (outside public/)
fs.mkdirSync(VAULT_DIR, { recursive: true });
fs.mkdirSync(LOG_DIR, { recursive: true });

// Use memoryStorage so malicious files NEVER touch the disk before validation
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024 }, // 5 MB max limit (prevents DoS)
  fileFilter: (req, file, cb) => {
    // 1. Strip any directory traversal sequences (e.g. "../../shell.jsp")
    const baseName = path.basename(file.originalname);
    const ext = path.extname(baseName).toLowerCase();

    // 2. Reject if original name attempted path traversal
    if (file.originalname.includes('..') || file.originalname.includes('/') || file.originalname.includes('\\')) {
      return cb(new Error('INVALID_FILE: Path traversal characters detected in filename.'));
    }

    // 3. Enforce strict PDF extension and MIME type whitelist
    if (ext !== '.pdf' || file.mimetype !== 'application/pdf') {
      return cb(new Error('INVALID_FILE: Only valid PDF lab reports are allowed.'));
    }

    cb(null, true);
  }
});

app.post('/api/v1/lab-reports/upload', upload.single('report'), (req, res, next) => {
  try {
    if (!req.file) {
      return res.status(400).json({ error: 'No file uploaded.' });
    }

    // 4. Verify PDF Magic Bytes (%PDF- = hex 25 50 44 46 2D)
    // Blocks renamed scripts like shell.php disguised as fake.pdf
    const magicHeader = req.file.buffer.subarray(0, 5).toString('ascii');
    if (magicHeader !== '%PDF-') {
      return res.status(400).json({
        error: 'Blocked: File content does not match a valid PDF signature.'
      });
    }

    // 5. Generate unpredictable server-side UUID filename (never trust client name)
    const safeFileId = crypto.randomUUID();
    const safeFilename = `${safeFileId}.pdf`;

    // 6. Path Canonicalization check to guarantee file stays inside private_vault
    const destinationPath = path.resolve(VAULT_DIR, safeFilename);
    if (!destinationPath.startsWith(VAULT_DIR + path.sep)) {
      return res.status(403).json({ error: 'Blocked: Invalid storage path.' });
    }

    // 7. Write validated PDF outside the public web root
    fs.writeFileSync(destinationPath, req.file.buffer, { flag: 'wx' });

    // Return opaque file ID only (never expose server filesystem paths)
    res.status(201).json({
      message: 'Lab report securely validated and archived in private vault.',
      fileId: safeFileId
    });
  } catch (err) {
    next(err); // Forward unexpected errors to centralized error handler (Fix 5A)
  }
});

// =========================================================================
// FLAW 6 (Part B): Unauthenticated External Pharmacy API (Member 4)
// Exploit: Any external site can POST orders without a JWT token
// =========================================================================
app.post('/api/v1/external/pharmacy', authenticateJwt, (req, res) => {
  const { medication, patientId } = req.body;

  if (!medication || !patientId) {
    return res.status(400).json({ error: 'medication and patientId are required' });
  }

  return res.json({
    status: 'Order fulfilled with authentication',
    medication,
    patientId,
    requestedBy: req.user.sub || req.user.id || req.user.username,
  });
});

// =========================================================================
// FIX 5A: Centralized Error Handler & Audit Logging (Member 3 - Diniy)
// Controls: Suppresses raw stack traces/DB details; logs internally with ID
// =========================================================================
app.use((err, req, res, next) => {
  // Handle expected file upload validation errors cleanly (HTTP 400)
  if (err instanceof multer.MulterError) {
    return res.status(400).json({ error: 'Upload rejected: File exceeds size limit or invalid upload field.' });
  }
  if (err.message && err.message.startsWith('INVALID_FILE:')) {
    return res.status(400).json({ error: err.message.replace('INVALID_FILE: ', '') });
  }

  // Generate unique incident ID to correlate client report with server audit log
  const referenceId = crypto.randomUUID();
  const timestamp = new Date().toISOString();

  // Log full diagnostic details strictly on the server side (Audit Trail)
  const logEntry = `[${timestamp}] [ERROR_ID: ${referenceId}] ${req.method} ${req.originalUrl} - ${err.message}\n${err.stack}\n---\n`;
  console.error(`[ERROR_ID: ${referenceId}] Internal server error on ${req.method} ${req.originalUrl}`);
  fs.appendFile(path.join(LOG_DIR, 'error-audit.log'), logEntry, () => {});

  // Return ONLY a generic error message to the client (zero stack trace leak)
  res.status(500).json({
    error: 'An unexpected internal error occurred. Please contact support with your reference ID.',
    referenceId
  });
});

app.listen(3000, () => console.log('Secure HealthTech server running on http://localhost:3000'));

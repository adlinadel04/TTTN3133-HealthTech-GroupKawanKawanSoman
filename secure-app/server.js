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
// FLAW 4: Unrestricted File Upload & Path Traversal (Member 3)
// Exploit: Upload "shell.php" or filename "../../shell.jsp"
// =========================================================================
const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, 'public/uploads/'), // Public web root!
  filename: (req, file, cb) => cb(null, file.originalname) // Trusts client filename!
});
const upload = multer({ storage });

app.post('/api/v1/lab-reports/upload', upload.single('report'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file uploaded' });
  res.json({ message: 'File uploaded to public folder!', path: `/uploads/${req.file.originalname}` });
});

// =========================================================================
// FLAW 6 (Part B): Unauthenticated External Pharmacy API (Member 4)
// Exploit: Any external site can POST orders without a JWT token
// =========================================================================
app.post('/api/v1/external/pharmacy', (req, res) => {
  // No JWT verification!
  res.json({ status: 'Order fulfilled WITHOUT authentication', medication: req.body.medication, patientId: req.body.patientId });
});

// =========================================================================
// FLAW 5A: Stack Trace Leaks (Member 3)
// Exploit: Search "ERROR" in Clinical Search to dump raw stack trace
// =========================================================================
app.use((err, req, res, next) => {
  // Dumps full stack trace to the user!
  res.status(500).json({ error: err.message, stack: err.stack });
});

app.listen(3000, () => console.log('Vulnerable HealthTech server running on http://localhost:3000'));
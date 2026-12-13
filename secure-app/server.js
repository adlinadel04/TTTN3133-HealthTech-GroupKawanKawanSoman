const express = require('express');
const cors = require('cors');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const dbConfig = require('./configdb');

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
// FLAW 2: Dynamic SQL Injection (Member 2)
// Exploit: GET /api/v1/clinical/search?q=' OR '1'='1
// =========================================================================
app.get('/api/v1/clinical/search', (req, res, next) => {
  try {
    const keyword = req.query.q || '';
    // Simulated vulnerable dynamic SQL query string
    const query = "SELECT * FROM clinical_notes WHERE condition LIKE '%" + keyword + "%'";
    
    // Trigger simulated DB error for Flaw 5A demo if user types 'ERROR'
    if (keyword.toUpperCase() === 'ERROR') {
      throw new Error(`PostgreSQL Syntax Error near "${keyword}" at ${__filename} using DB user ${dbConfig.user}`);
    }

    // Simulated SQLi bypass
    if (keyword.includes("' OR '1'='1")) {
      return res.json({ executedQuery: query, leakedRecords: Object.values(patientsDB) });
    }
    res.json({ executedQuery: query, results: [{ condition: keyword, notes: 'Standard clinical note' }] });
  } catch (err) {
    next(err);
  }
});

// =========================================================================
// FLAW 3: Stored XSS (Member 2)
// Exploit: POST {"note": "<script>alert('XSS')</script>"}
// =========================================================================
let prescriptions = [{ id: 1, note: 'Take Paracetamol 500mg after meals.' }];
app.post('/api/v1/prescriptions/notes', (req, res) => {
  // No input sanitization or whitelisting
  prescriptions.push({ id: prescriptions.length + 1, note: req.body.note });
  res.json({ status: 'Saved', prescriptions });
});

app.get('/api/v1/prescriptions/view', (req, res) => {
  // Renders raw HTML without output encoding!
  const html = prescriptions.map(p => `<li>${p.note}</li>`).join('');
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
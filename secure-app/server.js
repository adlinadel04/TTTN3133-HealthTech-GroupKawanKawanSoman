const express = require('express');
const cors = require('cors');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const dbConfig = require('./configdb');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');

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
// FLAW 5A: Stack Trace Leaks (Member 3)
// Exploit: Search "ERROR" in Clinical Search to dump raw stack trace
// =========================================================================
app.use((err, req, res, next) => {
  // Dumps full stack trace to the user!
  res.status(500).json({ error: err.message, stack: err.stack });
});

app.listen(3000, () => console.log('Vulnerable HealthTech server running on http://localhost:3000'));

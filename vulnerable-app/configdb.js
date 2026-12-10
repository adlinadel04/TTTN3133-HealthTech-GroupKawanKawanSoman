// FLAW 5B: Hardcoded database credentials in source code
const dbConfig = {
  user: 'htg_admin',
  host: 'localhost',
  database: 'healthtech_ehr',
  password: 'SuperSecretAdminPassword2026!', // Hardcoded secret!
  port: 5432,
};

module.exports = dbConfig;

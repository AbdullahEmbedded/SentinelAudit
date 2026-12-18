// ============================================================
// SentinelAudit — Express Application Setup
// ============================================================

import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import rateLimit from 'express-rate-limit';
import { config } from './config/index.js';
import { initializeDatabase, ensureDatabaseReady, getDatabaseInitError } from './db/index.js';
import authRoutes from './routes/auth.js';
import auditRoutes from './routes/audit.js';
import configRoutes from './routes/config.js';
import uploadRoutes from './routes/upload.js';
import { errorHandler } from './middleware/error.js';

// Initialize database on import
initializeDatabase();

const app = express();

// --- Client IP / reverse proxy trust ---
// Default 0: X-Forwarded-For is NOT trusted; req.ip is the TCP peer address.
// Set TRUST_PROXY_HOPS only to the exact number of trusted proxies in front of the API.
app.set('trust proxy', config.auth.trustProxyHops);

// --- Security Middleware ---

// Helmet security headers
app.use(helmet());

// CORS — configurable origin with credentials support
app.use(
  cors({
    origin: config.cors.origin,
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'x-sentinel-csrf'],
  })
);

// Request body size limit
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: false, limit: '1mb' }));

// Rate limiting — general
const generalLimiter = rateLimit({
  windowMs: config.rateLimit.windowMs,
  max: process.env.NODE_ENV === 'test' ? 10000 : config.rateLimit.maxRequests,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many requests. Please try again later.' },
});
app.use('/api', generalLimiter);

// Rate limiting — uploads (stricter)
const uploadLimiter = rateLimit({
  windowMs: config.rateLimit.windowMs,
  max: process.env.NODE_ENV === 'test' ? 10000 : config.rateLimit.uploadMaxRequests,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many upload requests. Please try again later.' },
});
app.use(['/api/audits/upload', '/api/uploads'], uploadLimiter);

// --- Database readiness guard (fail closed if migrations failed) ---
app.use('/api', async (_req, res, next) => {
  if (getDatabaseInitError()) {
    res.status(503).json({ error: 'Database initialization failed. Service unavailable.' });
    return;
  }
  try {
    await ensureDatabaseReady();
    next();
  } catch {
    res.status(503).json({ error: 'Database initialization failed. Service unavailable.' });
  }
});

// --- Routes ---
app.use('/api', authRoutes);
app.use('/api', configRoutes);
app.use('/api/uploads', uploadRoutes);
app.use('/api', auditRoutes);

// --- Error Handler ---
app.use(errorHandler);

export default app;

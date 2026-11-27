// ============================================================
// SentinelAudit — Express Application Setup
// ============================================================

import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import rateLimit from 'express-rate-limit';
import { config } from './config/index.js';
import { initializeDatabase } from './db/index.js';
import auditRoutes from './routes/audit.js';
import { errorHandler } from './middleware/error.js';

// Initialize database on import
initializeDatabase();

const app = express();

// --- Security Middleware ---

// Helmet security headers
app.use(helmet());

// CORS — restrict to local frontend
app.use(
  cors({
    origin: config.cors.origin,
    methods: ['GET', 'POST'],
    allowedHeaders: ['Content-Type'],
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
app.use('/api/audits/upload', uploadLimiter);

// --- Routes ---
app.use('/api', auditRoutes);

// --- Error Handler ---
app.use(errorHandler);

export default app;

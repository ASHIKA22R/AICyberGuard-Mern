import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import mongoose from 'mongoose';
import rateLimit from 'express-rate-limit';
import authRoutes from './routes/auth.js';
import scanRoutes from './routes/scans.js';
import chatRoutes from './routes/chat.js';
const app = express();
const port = Number(process.env.PORT || 5000);
if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 24) { console.error('JWT_SECRET must be set to a random secret of at least 24 characters.'); process.exit(1); }
app.use(helmet());
app.use(cors({ origin: (process.env.CLIENT_ORIGIN || 'http://localhost:5173').split(',').map(x => x.trim()), methods: ['GET','POST','DELETE'], allowedHeaders: ['Content-Type','Authorization'] }));
app.disable('x-powered-by');
app.use(express.json({ limit: '20kb' }));
app.use('/api/', rateLimit({ windowMs: 15 * 60 * 1000, limit: 180, standardHeaders: 'draft-7', legacyHeaders: false }));
app.get('/api/health', (_req, res) => res.status(mongoose.connection.readyState === 1 ? 200 : 503).json({ status: mongoose.connection.readyState === 1 ? 'ok' : 'degraded', service: 'AI Cyber Guard API', database: mongoose.connection.readyState === 1 ? 'connected' : 'disconnected', ai: process.env.GROQ_API_KEY ? 'configured' : 'heuristic-only' }));
app.use('/api/auth', authRoutes); app.use('/api/scans', scanRoutes); app.use('/api/chat', chatRoutes);
app.use((err, _req, res, _next) => { console.error(err); if (err.name === 'ValidationError') return res.status(400).json({ message: 'Submitted data is invalid.' }); res.status(500).json({ message: 'Unexpected server error. Please try again.' }); });
try {
  await mongoose.connect(process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017/cyberguard');
  app.listen(port, () => console.log(`AI Cyber Guard API listening on http://localhost:${port}`));
} catch (e) { console.error('MongoDB connection failed. Check MONGODB_URI and make sure MongoDB is running.'); console.error(e.message); process.exit(1); }

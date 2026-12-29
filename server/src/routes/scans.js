import mongoose from 'mongoose';
import { Router } from 'express';
import { requireAuth } from '../middleware/auth.js';
import Scan from '../models/Scan.js';
import { analyze } from '../services/analyzer.js';
import { getAIFeedback } from '../services/groqAI.js';

const router = Router();
router.use(requireAuth);

router.post('/', async (req, res, next) => {
  try {
    const type = String(req.body.type || '').toUpperCase();
    const input = String(req.body.input || '').trim();
    const result = analyze(type, input);

    // Run Groq AI feedback in parallel — non-blocking, won't fail if key missing
    const aiFeedback = await getAIFeedback(type, input, result).catch(() => null);

    const scan = await Scan.create({ user: req.userId, type, input, ...result, aiFeedback });
    res.status(201).json({ scan });
  } catch (e) {
    if (e.message && (e.message.startsWith('Enter') || e.message.startsWith('Input') || e.message.startsWith('Unsupported'))) {
      return res.status(400).json({ message: e.message });
    }
    next(e);
  }
});

// Batch analysis: accepts up to 20 entries and stores each result in the signed-in user's history.
router.post('/bulk', async (req, res, next) => {
  try {
    const type = String(req.body.type || '').toUpperCase();
    const inputs = req.body.inputs;
    if (!['URL', 'MESSAGE', 'EMAIL'].includes(type)) return res.status(400).json({ message: 'Unsupported scan type.' });
    if (!Array.isArray(inputs) || inputs.length < 1 || inputs.length > 20) {
      return res.status(400).json({ message: 'Provide between 1 and 20 items for batch scanning.' });
    }
    const results = inputs.map(raw => {
      const input = String(raw || '').trim();
      try { return { input, ...analyze(type, input) }; }
      catch (error) { return { input, error: error.message }; }
    });
    const valid = results.filter(item => !item.error);
    const saved = valid.length ? await Scan.insertMany(valid.map(({ input, risk, score, findings, recommendation }) => ({
      user: req.userId, type, input, risk, score, findings, recommendation, aiFeedback: null
    }))) : [];
    res.status(201).json({ results, saved: saved.length, rejected: results.length - valid.length });
  } catch (e) { next(e); }
});

router.get('/', async (req, res, next) => {
  try {
    const filter = { user: req.userId };
    if (['SAFE', 'SUSPICIOUS', 'HIGH RISK'].includes(req.query.risk)) filter.risk = req.query.risk;
    if (['URL', 'MESSAGE', 'EMAIL'].includes(req.query.type)) filter.type = req.query.type;
    const limit = Math.min(Math.max(parseInt(req.query.limit || '100', 10) || 100, 1), 250);
    const scans = await Scan.find(filter).sort({ createdAt: -1 }).limit(limit).lean();
    res.json({ scans });
  } catch (e) { next(e); }
});

router.get('/stats', async (req, res, next) => {
  try {
    const userId = new mongoose.Types.ObjectId(req.userId);
    const [total, byRisk, recent, timeline, byType] = await Promise.all([
      Scan.countDocuments({ user: req.userId }),
      Scan.aggregate([
        { $match: { user: userId } },
        { $group: { _id: '$risk', count: { $sum: 1 } } }
      ]),
      Scan.find({ user: req.userId }).sort({ createdAt: -1 }).limit(5).lean(),
      // Group scans by day for the last 14 days
      Scan.aggregate([
        { $match: { user: userId, createdAt: { $gte: new Date(Date.now() - 14 * 24 * 60 * 60 * 1000) } } },
        { $group: {
          _id: { $dateToString: { format: '%Y-%m-%d', date: '$createdAt' } },
          count: { $sum: 1 },
          highRisk: { $sum: { $cond: [{ $eq: ['$risk', 'HIGH RISK'] }, 1, 0] } }
        }},
        { $sort: { _id: 1 } }
      ]),
      // Count by scan type
      Scan.aggregate([
        { $match: { user: userId } },
        { $group: { _id: '$type', count: { $sum: 1 } } }
      ])
    ]);

    const counts = { SAFE: 0, SUSPICIOUS: 0, 'HIGH RISK': 0 };
    byRisk.forEach(x => counts[x._id] = x.count);

    const typeCounts = { URL: 0, MESSAGE: 0, EMAIL: 0 };
    byType.forEach(x => typeCounts[x._id] = x.count);

    res.json({ total, counts, recent, timeline, typeCounts });
  } catch (e) { next(e); }
});

router.delete('/:id', async (req, res, next) => {
  try {
    const deleted = await Scan.findOneAndDelete({ _id: req.params.id, user: req.userId });
    if (!deleted) return res.status(404).json({ message: 'Scan not found.' });
    res.json({ message: 'Scan deleted.' });
  } catch (e) { next(e); }
});

router.delete('/', async (req, res, next) => {
  try {
    await Scan.deleteMany({ user: req.userId });
    res.json({ message: 'Scan history cleared.' });
  } catch (e) { next(e); }
});

export default router;

import { Router } from 'express';
import { requireAuth } from '../middleware/auth.js';
import { getChatResponse } from '../services/groqAI.js';

const router = Router();
router.use(requireAuth);

router.post('/', async (req, res, next) => {
  try {
    const messages = req.body.messages;
    if (Array.isArray(messages) && messages.length > 20) return res.status(400).json({ message: 'A maximum of 20 conversation messages is allowed.' });
    if (!Array.isArray(messages) || messages.length === 0) {
      return res.status(400).json({ message: 'Messages array is required.' });
    }
    // Validate message format
    for (const m of messages) {
      if (!m.role || !m.content || !['user', 'assistant'].includes(m.role)) {
        return res.status(400).json({ message: 'Invalid message format.' });
      }
      if (String(m.content).length > 2000) {
        return res.status(400).json({ message: 'Message too long (max 2000 chars).' });
      }
    }
    const reply = await getChatResponse(messages);
    res.json({ reply });
  } catch (e) {
    if (e.message && e.message.includes('GROQ_API_KEY')) {
      return res.status(503).json({ message: e.message });
    }
    next(e);
  }
});

export default router;

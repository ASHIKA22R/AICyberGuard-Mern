import { Router } from 'express';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import crypto from 'node:crypto';
import nodemailer from 'nodemailer';
import { OAuth2Client } from 'google-auth-library';
import User from '../models/User.js';
import { requireAuth } from '../middleware/auth.js';

const router = Router();
const googleClient = new OAuth2Client(process.env.GOOGLE_CLIENT_ID);

const safeUser = u => ({
  id: u._id,
  name: u.name,
  email: u.email,
  avatarUrl: u.avatarUrl || null,
  authProvider: u.authProvider || 'local'
});

function tokenFor(user) {
  return jwt.sign({ sub: user._id.toString() }, process.env.JWT_SECRET, { expiresIn: '7d' });
}

/* ─── Email / Password Register ─── */
router.post('/register', async (req, res, next) => {
  try {
    const name = String(req.body.name || '').trim();
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    if (name.length < 2 || name.length > 80) return res.status(400).json({ message: 'Name must be 2–80 characters.' });
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ message: 'Enter a valid email address.' });
    if (password.length < 8) return res.status(400).json({ message: 'Password must be at least 8 characters.' });
    if (await User.exists({ email })) return res.status(409).json({ message: 'An account with this email already exists.' });
    const user = await User.create({ name, email, passwordHash: await bcrypt.hash(password, 12), authProvider: 'local' });
    res.status(201).json({ token: tokenFor(user), user: safeUser(user) });
  } catch (e) {
    if (e.code === 11000) return res.status(409).json({ message: 'An account with this email already exists.' });
    next(e);
  }
});

/* ─── Email / Password Login ─── */
router.post('/login', async (req, res, next) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const user = await User.findOne({ email });
    if (!user || !user.passwordHash) return res.status(401).json({ message: 'Email or password is incorrect.' });
    if (!(await bcrypt.compare(password, user.passwordHash))) return res.status(401).json({ message: 'Email or password is incorrect.' });
    res.json({ token: tokenFor(user), user: safeUser(user) });
  } catch (e) { next(e); }
});

/* ─── Google OAuth ─── */
router.post('/google', async (req, res, next) => {
  try {
    if (!process.env.GOOGLE_CLIENT_ID) {
      return res.status(503).json({ message: 'Google login is not configured on this server.' });
    }
    const credential = String(req.body.credential || '');
    if (!credential) return res.status(400).json({ message: 'Google credential is required.' });

    // Verify the ID token with Google
    let ticket;
    try {
      ticket = await googleClient.verifyIdToken({
        idToken: credential,
        audience: process.env.GOOGLE_CLIENT_ID,
      });
    } catch {
      return res.status(401).json({ message: 'Invalid Google credential. Please try signing in again.' });
    }

    const payload = ticket.getPayload();
    const { sub: googleId, email, name, picture } = payload;

    if (!email || !googleId) {
      return res.status(400).json({ message: 'Google account did not provide required information.' });
    }

    // Find existing user by googleId or email, or create a new one
    let user = await User.findOne({ $or: [{ googleId }, { email: email.toLowerCase() }] });

    if (user) {
      // Link Google to existing email/password account if not yet linked
      if (!user.googleId) {
        user.googleId = googleId;
        user.authProvider = 'google';
        if (picture && !user.avatarUrl) user.avatarUrl = picture;
        await user.save();
      }
    } else {
      // Create new account via Google
      user = await User.create({
        name: name || email.split('@')[0],
        email: email.toLowerCase(),
        googleId,
        avatarUrl: picture || null,
        passwordHash: null,
        authProvider: 'google',
      });
    }

    res.json({ token: tokenFor(user), user: safeUser(user) });
  } catch (e) {
    if (e.code === 11000) {
      return res.status(409).json({ message: 'An account with this email already exists.' });
    }
    next(e);
  }
});


/* ─── Forgot password: send a single-use, time-limited reset link ─── */
router.post('/forgot-password', async (req, res, next) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    // Same response for known and unknown addresses prevents account enumeration.
    const generic = { message: 'If an account exists for that email, a password reset link will be sent.' };
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(200).json(generic);
    const user = await User.findOne({ email, passwordHash: { $ne: null } });
    if (!user) return res.status(200).json(generic);
    if (!process.env.SMTP_HOST || !process.env.SMTP_USER || !process.env.SMTP_PASS || !process.env.MAIL_FROM) {
      return res.status(503).json({ message: 'Password reset email is not configured. Set SMTP settings in server/.env.' });
    }
    const rawToken = crypto.randomBytes(32).toString('hex');
    user.passwordResetTokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
    user.passwordResetExpires = new Date(Date.now() + 15 * 60 * 1000);
    await user.save();
    const clientUrl = (process.env.CLIENT_ORIGIN || 'http://localhost:5173').split(',')[0].trim();
    const resetUrl = `${clientUrl}/?resetToken=${rawToken}`;
    const transporter = nodemailer.createTransport({
      host: process.env.SMTP_HOST,
      port: Number(process.env.SMTP_PORT || 587),
      secure: String(process.env.SMTP_SECURE || 'false') === 'true',
      auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
    });
    try {
      await transporter.sendMail({
        from: process.env.MAIL_FROM,
        to: user.email,
        subject: 'Reset your AI Cyber Guard password',
        text: `We received a request to reset your password. This link expires in 15 minutes: ${resetUrl}\n\nIf you did not request this, ignore this email.`,
        html: `<p>We received a request to reset your AI Cyber Guard password.</p><p><a href="${resetUrl}">Reset password</a></p><p>This link expires in 15 minutes. If you did not request this, ignore this email.</p>`
      });
    } catch (mailError) {
      user.passwordResetTokenHash = null; user.passwordResetExpires = null; await user.save();
      throw mailError;
    }
    res.json(generic);
  } catch (e) { next(e); }
});

/* ─── Reset password: token is single-use and expires after 15 minutes ─── */
router.post('/reset-password', async (req, res, next) => {
  try {
    const token = String(req.body.token || '');
    const password = String(req.body.password || '');
    if (!token || password.length < 8) return res.status(400).json({ message: 'A valid reset token and password of at least 8 characters are required.' });
    const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
    const user = await User.findOne({ passwordResetTokenHash: tokenHash, passwordResetExpires: { $gt: new Date() } });
    if (!user) return res.status(400).json({ message: 'This reset link is invalid or expired. Request a new one.' });
    user.passwordHash = await bcrypt.hash(password, 12);
    user.passwordResetTokenHash = null;
    user.passwordResetExpires = null;
    user.authProvider = user.googleId ? 'google' : 'local';
    await user.save();
    res.json({ message: 'Password updated successfully. You can now sign in.' });
  } catch (e) { next(e); }
});

/* ─── Get current user ─── */
router.get('/me', requireAuth, async (req, res, next) => {
  try {
    const user = await User.findById(req.userId);
    if (!user) return res.status(401).json({ message: 'Account no longer exists.' });
    res.json({ user: safeUser(user) });
  } catch (e) { next(e); }
});

export default router;

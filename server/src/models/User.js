import mongoose from 'mongoose';
const userSchema = new mongoose.Schema({
  name: { type: String, required: true, trim: true, maxlength: 80 },
  email: { type: String, required: true, unique: true, lowercase: true, trim: true },
  passwordHash: { type: String, default: null }, // null for OAuth-only accounts
  googleId: { type: String, default: null, sparse: true },
  avatarUrl: { type: String, default: null },
  authProvider: { type: String, enum: ['local', 'google'], default: 'local' },
  passwordResetTokenHash: { type: String, default: null },
  passwordResetExpires: { type: Date, default: null }
}, { timestamps: true });
export default mongoose.model('User', userSchema);

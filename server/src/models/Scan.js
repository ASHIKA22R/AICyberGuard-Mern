import mongoose from 'mongoose';
const scanSchema = new mongoose.Schema({
  user: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  type: { type: String, enum: ['URL', 'MESSAGE', 'EMAIL'], required: true },
  input: { type: String, required: true, maxlength: 5000 },
  risk: { type: String, enum: ['SAFE', 'SUSPICIOUS', 'HIGH RISK'], required: true },
  score: { type: Number, min: 0, max: 100, required: true },
  findings: [{ type: String }],
  recommendation: { type: String, required: true },
  aiFeedback: { type: String, default: null }
}, { timestamps: true });
export default mongoose.model('Scan', scanSchema);

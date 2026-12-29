import Groq from 'groq-sdk';

let groq = null;
function getClient() {
  if (!groq) {
    if (!process.env.GROQ_API_KEY) return null;
    groq = new Groq({ apiKey: process.env.GROQ_API_KEY });
  }
  return groq;
}

/**
 * Get AI-powered feedback from Groq for a given scan result.
 * Returns null if GROQ_API_KEY is not configured.
 */
export async function getAIFeedback(type, input, heuristicResult) {
  const client = getClient();
  if (!client) return null;

  const systemPrompt = `You are CyberGuard AI, an expert cybersecurity analyst. 
You analyze suspicious URLs and messages to help users stay safe online.
Be concise, practical, and clear. Use plain language. 
Always structure your response with:
1. A brief threat summary (2-3 sentences)
2. Key red flags found (bullet points)
3. What the attacker likely wants (1 sentence)
4. Specific action advice for this exact input (2-3 sentences)
Never be generic. Always reference specific parts of the ${type} provided.`;

  const userPrompt = `I ran a heuristic scan on this ${type === 'URL' ? 'URL' : 'message'} and need your expert AI analysis.

${type === 'URL' ? 'URL' : 'Message'}: "${input}"

Heuristic result:
- Risk level: ${heuristicResult.risk}
- Risk score: ${heuristicResult.score}/100
- Detected patterns: ${heuristicResult.findings.join(', ')}
- Recommendation: ${heuristicResult.recommendation}

Please provide your expert cybersecurity analysis of this specific ${type === 'URL' ? 'URL' : 'message'}.`;

  try {
    const completion = await client.chat.completions.create({
      model: process.env.GROQ_MODEL || 'openai/gpt-oss-120b',
      messages: [
        { role: 'system', content: systemPrompt },
        { role: 'user', content: userPrompt }
      ],
      max_tokens: 512,
      temperature: 0.3,
    });
    return completion.choices[0]?.message?.content || null;
  } catch (e) {
    console.error('Groq AI feedback error:', e.message);
    return null;
  }
}

/**
 * AI-powered cybersecurity chat assistant.
 */
export async function getChatResponse(messages) {
  const client = getClient();
  if (!client) throw new Error('AI assistant is not configured. Add GROQ_API_KEY to server/.env');

  const systemPrompt = `You are CyberGuard AI, a friendly and expert cybersecurity assistant embedded in a threat analysis dashboard.
Help users understand cybersecurity threats, phishing, scams, malware, and how to stay safe online.
Be concise, practical, and use simple language. Format responses with markdown when helpful.
Never provide information that could help someone create malicious content.
If asked about something outside cybersecurity, gently redirect back to your expertise.`;

  const completion = await client.chat.completions.create({
    model: process.env.GROQ_MODEL || 'openai/gpt-oss-120b',
    messages: [
      { role: 'system', content: systemPrompt },
      ...messages.slice(-10) // last 10 messages for context
    ],
    max_tokens: 600,
    temperature: 0.5,
  });

  return completion.choices[0]?.message?.content || 'I could not generate a response. Please try again.';
}

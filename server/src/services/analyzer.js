const urlRules = [
  [/https?:\/\/\d{1,3}(?:\.\d{1,3}){3}/i, 28, 'URL uses a raw IP address instead of a recognizable domain'],
  [/https?:\/\/(?:localhost|127\.0\.0\.1|0\.0\.0\.0|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)/i, 20, 'URL points to a local or private network address'],
  [/https?:\/\/[^/]*:[0-9]{2,5}(?:\/|$)/i, 12, 'URL uses a non-standard port that should be verified'],
  [/https?:\/\/(?:[^./]+\.){4,}[^./]+/i, 10, 'URL contains an unusually deep subdomain structure'],
  [/https?:\/\/[^/]*[\u0080-\uFFFF]/i, 18, 'URL contains non-ASCII hostname characters that may be used in lookalike domains'],
  [/@/, 25, 'URL contains an @ symbol that can obscure the actual destination'],
  [/xn--/i, 18, 'Domain contains punycode, which can be used for lookalike domains'],
  [/(login|verify|account|password|wallet|bank|urgent|secure|update|gift|prize|claim)/i, 12, 'URL contains words commonly used in phishing lures'],
  [/https?:\/\/[^/]{35,}/i, 12, 'Unusually long host name'],
  [/%[0-9a-f]{2}/i, 5, 'URL contains encoded characters'],
  [/bit\.ly|tinyurl\.com|t\.co|rb\.gy|is\.gd/i, 10, 'URL uses a link-shortening service; destination is not obvious'],
  [/^http:\/\//i, 12, 'Connection does not use HTTPS'],
  [/\.(xyz|top|tk|ml|ga|cf|gq|icu|pw|cc|su|work|click|live|online|site|website|space)(\/|$)/i, 15, 'URL uses a high-risk or free TLD commonly abused by phishers'],
  [/(\d{1,3}-){3}\d{1,3}/i, 10, 'Domain segment looks like an encoded IP address'],
  [/(paypal|amazon|apple|microsoft|google|netflix|facebook|instagram|whatsapp)/i, 14, 'Brand name in URL may indicate brand impersonation']
];

const messageRules = [
  [/(urgent|immediately|act now|within 24 hours|account suspended|final warning)/i, 18, 'Urgency or pressure language detected'],
  [/(password|otp|one.time.password|pin|cvv|bank details|social security)/i, 24, 'Message asks for sensitive credentials or financial information'],
  [/(click here|verify your account|confirm your identity|login now)/i, 16, 'Message urges the recipient to verify or sign in'],
  [/(prize|winner|free gift|claim your reward|lottery|you have won)/i, 18, 'Unexpected prize or reward language detected'],
  [/(send money|wire transfer|gift card|crypto payment|pay a fee)/i, 22, 'Potentially risky payment request detected'],
  [/(https?:\/\/|www\.)/i, 10, 'Message includes a link that should be verified independently'],
  [/(government|police|tax department|delivery failed|parcel held)/i, 8, 'Message impersonation theme may be present'],
  [/(dear customer|dear user|valued member)/i, 8, 'Generic salutation typical of bulk phishing messages'],
  [/(your account will be (closed|suspended|terminated|deleted))/i, 16, 'Account termination threat — classic phishing pressure tactic'],
  [/(kindly|please revert|do the needful)/i, 5, 'Phrasing associated with low-quality mass phishing campaigns'],
  [/\b(bitcoin|btc|eth|usdt|crypto)\b/i, 18, 'Cryptocurrency payment request detected']
];

const emailHeaderRules = [
  [/spf=fail/i, 28, 'SPF check failed — sender domain did not authorize this mail server'],
  [/dkim=fail/i, 26, 'DKIM signature is invalid — email content may have been tampered with'],
  [/dmarc=fail/i, 24, 'DMARC policy failed — email failed both SPF and DKIM alignment'],
  [/spf=softfail/i, 14, 'SPF soft-fail — sending server is not explicitly authorized'],
  [/x-spam-status: yes/i, 30, 'Mail server tagged this email as spam'],
  [/x-spam-score:\s*[5-9]\d*|x-spam-score:\s*[1-9]\d{1,}/i, 20, 'High spam score assigned by receiving mail server'],
  [/received:.*\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}.*\nreceived:/i, 10, 'Multiple relay hops detected — may indicate obfuscated routing'],
  [/reply-to:(?!.*from:)/i, 15, 'Reply-To address differs from From address — possible misdirection'],
  [/(from|return-path):.*@(gmail|yahoo|hotmail|outlook)\.com.*\nto:.*@(?!gmail|yahoo|hotmail|outlook)/i, 12, 'Free email provider used to contact corporate address — suspicious'],
  [/x-mailer:.*(mass.?mail|bulk|campaign)/i, 18, 'Mass-mailing software identified in headers'],
  [/authentication-results:.*(spf=none|dkim=none|dmarc=none)/i, 10, 'Email authentication is missing or not established'],
  [/return-path:.*@(?!.*from:)/i, 8, 'Return-Path should be compared with the visible sender address']
];

function scoreText(input, rules) {
  const findings = []; let score = 4;
  for (const [pattern, points, finding] of rules) if (pattern.test(input)) { score += points; findings.push(finding); }
  score = Math.min(100, score);
  const risk = score >= 55 ? 'HIGH RISK' : score >= 25 ? 'SUSPICIOUS' : 'SAFE';
  if (!findings.length) findings.push('No common heuristic warning patterns were detected');
  const recommendation = risk === 'HIGH RISK'
    ? 'Do not open the link or share information. Verify the sender using an official contact method.'
    : risk === 'SUSPICIOUS'
      ? 'Treat this as untrusted. Check the destination and sender independently before taking action.'
      : 'No strong warning patterns were detected, but this is not proof of safety. Verify important requests independently.';
  return { risk, score, findings, recommendation };
}

export function analyze(type, input) {
  const value = String(input || '').trim();
  if (!value) throw new Error('Enter a URL, message, or email headers to analyze.');
  if (value.length > 5000) throw new Error('Input must be 5,000 characters or fewer.');
  if (type === 'URL') {
    if (!/^https?:\/\//i.test(value)) throw new Error('Enter a full URL beginning with http:// or https://.');
    return scoreText(value, urlRules);
  }
  if (type === 'MESSAGE') return scoreText(value, messageRules);
  if (type === 'EMAIL') return scoreText(value, emailHeaderRules);
  throw new Error('Unsupported scan type.');
}

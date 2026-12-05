import crypto from 'node:crypto';
import path from 'node:path';
import dotenv from 'dotenv';
import express, { type NextFunction, type Request, type Response } from 'express';
import { ThinkingLevel } from '@google/genai';
import { createServer as createViteServer } from 'vite';
import { z } from 'zod';
import { redactSensitiveData } from './src/engine/riskScoring';
import type { SupportedLanguage } from './src/types/sentinel';
import { runMultiAgentPipeline } from './server/agents/orchestrator';
import {
  authenticateUser,
  clearUserHistory,
  createUserAccount,
  deleteAnalysisRecord,
  DEMO_WORKSPACE_USER_ID,
  getUserById,
  getUserSettings,
  listAnalysisRecords,
  listThreatAlerts,
  markAlertRead,
  markAllAlertsRead,
  saveAnalysisRecord,
  saveFeedback,
  upsertUserSettings,
} from './server/db';
import { getGeminiClient, isGeminiConfigured } from './server/geminiClient';

dotenv.config();

const SESSION_SECRET =
  process.env.SESSION_SECRET?.trim() || crypto.randomBytes(32).toString('hex');

interface AuthenticatedRequest extends Request {
  userId?: string;
}

function signSessionToken(userId: string): string {
  const payload = Buffer.from(
    JSON.stringify({ uid: userId, exp: Date.now() + 1000 * 60 * 60 * 24 * 7 }),
  ).toString('base64url');
  const sig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(payload)
    .digest('base64url');
  return `${payload}.${sig}`;
}

function verifySessionToken(token: string): string | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(payload)
    .digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as {
      uid: string;
      exp: number;
    };
    if (Date.now() > parsed.exp) return null;
    return parsed.uid;
  } catch {
    return null;
  }
}

function resolveUserMiddleware(req: AuthenticatedRequest, _res: Response, next: NextFunction) {
  const authHeader = req.headers.authorization;
  if (authHeader?.startsWith('Bearer ')) {
    const token = authHeader.slice(7).trim();
    const uid = verifySessionToken(token);
    if (uid) {
      req.userId = uid;
      return next();
    }
  }
  req.userId = DEMO_WORKSPACE_USER_ID;
  next();
}

// In-memory sliding window rate limiter
const rateBuckets = new Map<string, number[]>();
function rateLimit(maxRequests: number, windowMs: number) {
  return (req: Request, res: Response, next: NextFunction) => {
    const key = `${req.ip || 'local'}:${req.path}`;
    const now = Date.now();
    const history = (rateBuckets.get(key) ?? []).filter((ts) => now - ts < windowMs);
    if (history.length >= maxRequests) {
      res.status(429).json({
        error: 'Rate limit exceeded. Please wait a few seconds before sending more requests.',
      });
      return;
    }
    history.push(now);
    rateBuckets.set(key, history);
    next();
  };
}

const AnalyzeSchema = z.object({
  text: z.string().max(12000).optional().default(''),
  url: z.string().max(2048).optional(),
  channel: z.enum(['universal', 'message', 'email', 'url', 'call', 'voice', 'offer']),
  targetLanguage: z.enum(['en', 'hi', 'kn']).optional().default('en'),
  sender: z.string().max(320).optional(),
  subject: z.string().max(400).optional(),
  isDemo: z.boolean().optional().default(false),
});

const AssistantSchema = z.object({
  message: z.string().min(1).max(4000),
  language: z.enum(['en', 'hi', 'kn']).optional().default('en'),
  history: z
    .array(
      z.object({
        role: z.enum(['user', 'assistant']),
        content: z.string().max(4000),
      }),
    )
    .max(12)
    .optional()
    .default([]),
});

const RegisterSchema = z.object({
  email: z.string().email(),
  displayName: z.string().min(2).max(60),
  password: z.string().min(8).max(128),
  preferredLanguage: z.enum(['en', 'hi', 'kn']).optional().default('en'),
});

const LoginSchema = z.object({
  email: z.string().email(),
  password: z.string().min(1).max(128),
});

const SyncOfflineSchema = z.object({
  records: z
    .array(
      z.object({
        id: z.string(),
        createdAt: z.string(),
        channel: z.enum(['universal', 'message', 'email', 'url', 'call', 'voice', 'offer']),
        languageDetected: z.string(),
        targetLanguage: z.enum(['en', 'hi', 'kn']),
        originalText: z.string(),
        riskScore: z.number().min(0).max(100),
        classification: z.enum(['LOW RISK', 'CAUTION', 'SUSPICIOUS', 'HIGH RISK', 'CRITICAL']),
        scamCategory: z.string(),
        confidence: z.enum(['Low', 'Medium', 'High']),
        evidence: z.array(z.string()),
        suspiciousPhrases: z.array(z.string()),
        psychologicalIndicators: z.array(z.string()),
        technicalIndicators: z.array(z.string()),
        recommendedActions: z.array(z.string()),
        localizedExplanation: z.string(),
        signals: z.array(z.any()),
        agentTrace: z.array(z.any()),
        engineMode: z.enum(['hybrid-ai', 'deterministic-fallback', 'local-offline']),
      }),
    )
    .max(50),
});

async function startServer() {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '10mb' }));
  app.use(resolveUserMiddleware);

  // Health & capability status
  app.get('/api/health', (_req, res) => {
    res.json({
      ok: true,
      geminiConfigured: isGeminiConfigured(),
      safeBrowsingConfigured: Boolean(process.env.SAFE_BROWSING_API_KEY?.trim()),
      timestamp: new Date().toISOString(),
    });
  });

  // Download clean project archive (no secrets, node_modules, or local DBs)
  app.get('/api/download-zip', (_req, res) => {
    const zipPath = path.resolve(process.cwd(), 'sentinel-ai.zip');
    res.download(zipPath, 'sentinel-ai.zip', (err) => {
      if (err && !res.headersSent) {
        res.status(404).json({ error: 'Project archive not found.' });
      }
    });
  });

  // Authentication endpoints
  app.post('/api/auth/register', rateLimit(10, 60_000), (req, res) => {
    const parsed = RegisterSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid registration details (password min 8 chars).' });
      return;
    }
    try {
      const user = createUserAccount(parsed.data);
      const token = signSessionToken(user.id);
      res.status(201).json({ user, token });
    } catch {
      res.status(409).json({ error: 'An account with this email already exists.' });
    }
  });

  app.post('/api/auth/login', rateLimit(15, 60_000), (req, res) => {
    const parsed = LoginSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid email or password format.' });
      return;
    }
    const user = authenticateUser(parsed.data.email, parsed.data.password);
    if (!user) {
      res.status(401).json({ error: 'Invalid email or password.' });
      return;
    }
    const token = signSessionToken(user.id);
    res.json({ user, token });
  });

  app.get('/api/auth/me', (req: AuthenticatedRequest, res) => {
    const user = getUserById(req.userId || DEMO_WORKSPACE_USER_ID);
    res.json({
      user,
      isAuthenticatedAccount: req.userId !== DEMO_WORKSPACE_USER_ID,
    });
  });

  // Primary multi-agent fraud analysis endpoint
  app.post('/api/analyze', rateLimit(30, 60_000), async (req: AuthenticatedRequest, res) => {
    const parsed = AnalyzeSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid analysis request payload.' });
      return;
    }
    const { text, url, channel, targetLanguage, sender, subject, isDemo } = parsed.data;
    if (!text.trim() && !url?.trim()) {
      res.status(400).json({ error: 'Please provide text, transcript, email, or a URL to analyze.' });
      return;
    }

    try {
      const result = await runMultiAgentPipeline({
        text,
        url,
        channel,
        targetLanguage,
        sender,
        subject,
        isDemo,
      });

      const userId = req.userId || DEMO_WORKSPACE_USER_ID;
      saveAnalysisRecord(userId, result);
      res.json(result);
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Analysis pipeline error.',
      });
    }
  });

  // Audio transcription + voice fraud analysis endpoint
  app.post('/api/voice/analyze', rateLimit(12, 60_000), async (req: AuthenticatedRequest, res) => {
    const schema = z.object({
      audioBase64: z.string().min(16).max(9_000_000).optional(),
      mimeType: z.string().max(80).optional(),
      transcriptFallback: z.string().max(12000).optional(),
      targetLanguage: z.enum(['en', 'hi', 'kn']).optional().default('en'),
    });

    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid audio upload payload (max ~6.5MB audio).' });
      return;
    }

    const { audioBase64, mimeType, transcriptFallback, targetLanguage } = parsed.data;
    let transcript = transcriptFallback?.trim() || '';
    let transcriptionEngine = 'Submitted Transcript';

    if (audioBase64 && mimeType) {
      const allowedMimes = ['audio/mp3', 'audio/mpeg', 'audio/wav', 'audio/webm', 'audio/ogg', 'audio/mp4', 'audio/m4a'];
      if (!allowedMimes.some((m) => mimeType.toLowerCase().startsWith(m))) {
        res.status(400).json({ error: 'Unsupported audio MIME type. Use MP3, WAV, WebM, OGG, or M4A.' });
        return;
      }

      const ai = getGeminiClient();
      if (!ai) {
        if (!transcript) {
          res.status(503).json({
            error: 'Speech transcription requires GEMINI_API_KEY in Settings > Secrets. You can paste a call transcript instead.',
          });
          return;
        }
      } else {
        try {
          const tRes = await ai.models.generateContent({
            model: 'gemini-3.5-transcribe',
            contents: {
              parts: [
                {
                  inlineData: {
                    mimeType,
                    data: audioBase64,
                  },
                },
                {
                  text: 'Transcribe this audio accurately in its original language without adding commentary.',
                },
              ],
            },
          });
          transcript = (tRes.text ?? '').trim();
          transcriptionEngine = 'Gemini Speech Transcription (gemini-3.5-transcribe)';
        } catch (err) {
          if (!transcript) {
            res.status(502).json({
              error: `Audio transcription failed (${err instanceof Error ? err.message : 'upstream error'}).`,
            });
            return;
          }
        }
      }
    }

    if (!transcript) {
      res.status(400).json({ error: 'No speech transcript could be extracted from the submission.' });
      return;
    }

    const result = await runMultiAgentPipeline({
      text: transcript,
      channel: 'voice',
      targetLanguage,
      voiceTranscript: transcript,
      transcriptionEngine,
    });

    const userId = req.userId || DEMO_WORKSPACE_USER_ID;
    saveAnalysisRecord(userId, result);
    res.json(result);
  });

  // Sync offline queued scans back to server DB
  app.post('/api/history/sync', (req: AuthenticatedRequest, res) => {
    const parsed = SyncOfflineSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid offline sync payload.' });
      return;
    }
    const userId = req.userId || DEMO_WORKSPACE_USER_ID;
    let syncedCount = 0;
    for (const rec of parsed.data.records) {
      saveAnalysisRecord(userId, {
        ...rec,
        originalText: redactSensitiveData(rec.originalText),
        synced: true,
      });
      syncedCount++;
    }
    res.json({ syncedCount });
  });

  // History & reports
  app.get('/api/history', (req: AuthenticatedRequest, res) => {
    const userId = req.userId || DEMO_WORKSPACE_USER_ID;
    const records = listAnalysisRecords(userId, {
      search: typeof req.query.search === 'string' ? req.query.search : undefined,
      channel: typeof req.query.channel === 'string' ? req.query.channel : undefined,
      classification:
        typeof req.query.classification === 'string' ? req.query.classification : undefined,
    });
    res.json({ records });
  });

  app.delete('/api/history/:id', (req: AuthenticatedRequest, res) => {
    const userId = req.userId || DEMO_WORKSPACE_USER_ID;
    const deleted = deleteAnalysisRecord(userId, req.params.id);
    if (!deleted) {
      res.status(404).json({ error: 'Record not found.' });
      return;
    }
    res.json({ deleted: true });
  });

  app.delete('/api/history', (req: AuthenticatedRequest, res) => {
    const userId = req.userId || DEMO_WORKSPACE_USER_ID;
    clearUserHistory(userId);
    res.json({ cleared: true });
  });

  // Alerts
  app.get('/api/alerts', (req: AuthenticatedRequest, res) => {
    const userId = req.userId || DEMO_WORKSPACE_USER_ID;
    res.json({ alerts: listThreatAlerts(userId) });
  });

  app.post('/api/alerts/:id/read', (req: AuthenticatedRequest, res) => {
    const userId = req.userId || DEMO_WORKSPACE_USER_ID;
    markAlertRead(userId, req.params.id);
    res.json({ ok: true });
  });

  app.post('/api/alerts/read-all', (req: AuthenticatedRequest, res) => {
    const userId = req.userId || DEMO_WORKSPACE_USER_ID;
    markAllAlertsRead(userId);
    res.json({ ok: true });
  });

  // Settings
  app.get('/api/settings', (req: AuthenticatedRequest, res) => {
    const userId = req.userId || DEMO_WORKSPACE_USER_ID;
    res.json({ settings: getUserSettings(userId) });
  });

  app.put('/api/settings', (req: AuthenticatedRequest, res) => {
    const schema = z.object({
      preferredLanguage: z.enum(['en', 'hi', 'kn']),
      browserNotifications: z.boolean(),
      simulateOffline: z.boolean().optional().default(false),
      autoRedactSensitive: z.boolean(),
      retainHistoryDays: z.number().min(1).max(365),
      highRiskAlertThreshold: z.number().min(20).max(95),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid settings payload.' });
      return;
    }
    const userId = req.userId || DEMO_WORKSPACE_USER_ID;
    upsertUserSettings(userId, parsed.data);
    res.json({ settings: parsed.data });
  });

  // User feedback on false positives / accuracy
  app.post('/api/feedback', (req: AuthenticatedRequest, res) => {
    const schema = z.object({
      analysisId: z.string().min(1),
      verdict: z.enum(['accurate', 'false_positive', 'missed_threat']),
      notes: z.string().max(500).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid feedback payload.' });
      return;
    }
    const userId = req.userId || DEMO_WORKSPACE_USER_ID;
    saveFeedback(userId, parsed.data.analysisId, parsed.data.verdict, parsed.data.notes);
    res.json({ saved: true });
  });

  // AI Security Assistant
  app.post('/api/assistant', rateLimit(20, 60_000), async (req, res) => {
    const parsed = AssistantSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid assistant message.' });
      return;
    }

    const { message, language, history } = parsed.data;
    const emergencyDetected =
      /\b(?:shared otp|gave otp|sent money|transferred|clicked link|scammed|lost money|installed anydesk|teamviewer)\b/i.test(
        message,
      );

    const ai = getGeminiClient();
    if (!ai) {
      // Honest deterministic support fallback if Gemini key is unavailable
      const fallbackReply = buildAssistantFallback(message, language, emergencyDetected);
      res.json({
        reply: fallbackReply,
        emergencyDetected,
        engineMode: 'deterministic-fallback',
      });
      return;
    }

    try {
      const langName: Record<SupportedLanguage, string> = {
        en: 'simple, clear English',
        hi: 'clear Hindi (Devanagari)',
        kn: 'clear Kannada',
      };

      const systemInstruction = [
        'You are the SENTINEL AI Security Assistant, helping everyday people stay safe from digital fraud.',
        'TONE: Calm, supportive, empathetic, practical, and non-judgmental. NEVER blame victims.',
        'SAFETY BOUNDARY: Do not make legal guarantees or promise that reporting a scam will automatically recover lost money.',
        'REPORTING GUIDANCE: For Indian users who may have lost money or shared OTPs, mention contacting their bank immediately to freeze accounts/cards, changing passwords, preserving transaction IDs/screenshots, and verifying official cybercrime reporting via https://cybercrime.gov.in or helpline 1930.',
        `Respond in ${langName[language]}. Keep answers structured with short actionable steps.`,
      ].join('\n');

      const transcript = history
        .slice(-6)
        .map((h) => `${h.role === 'user' ? 'User' : 'Assistant'}: ${h.content}`)
        .join('\n');

      const response = await ai.models.generateContent({
        model: 'gemini-4-hydrogen',
        contents: `${transcript ? `Prior conversation:\n${transcript}\n\n` : ''}User question:\n${message}`,
        config: {
          systemInstruction,
          thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
        },
      });

      res.json({
        reply: (response.text ?? '').trim() || buildAssistantFallback(message, language, emergencyDetected),
        emergencyDetected,
        engineMode: 'hybrid-ai',
      });
    } catch {
      res.json({
        reply: buildAssistantFallback(message, language, emergencyDetected),
        emergencyDetected,
        engineMode: 'deterministic-fallback',
      });
    }
  });

  // Vite middleware in dev, static dist in production
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  const PORT = Number(process.env.PORT || 3000);
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`SENTINEL AI server listening on http://0.0.0.0:${PORT}`);
  });
}

function buildAssistantFallback(
  message: string,
  language: SupportedLanguage,
  emergency: boolean,
): string {
  if (language === 'hi') {
    if (emergency) {
      return 'घबराएं नहीं — आप तुरंत नुकसान को कम करने के लिए कदम उठा सकते हैं:\n1. तुरंत अपने बैंक के आधिकारिक नंबर पर कॉल करें और कार्ड/UPI/खाता फ्रीज करने का अनुरोध करें।\n2. यदि कोई रिमोट ऐप (AnyDesk/TeamViewer) इंस्टॉल किया गया है तो तुरंत अनइंस्टॉल करें और इंटरनेट बंद करें।\n3. बैंकिंग पासवर्ड और UPI PIN बदलें।\n4. लेनदेन के स्क्रीनशॉट सुरक्षित रखें और cybercrime.gov.in या हेल्पलाइन 1930 पर रिपोर्ट करें।';
    }
    return 'संदिग्ध संदेश या लिंक की सुरक्षा जांच के लिए:\n1. कभी भी किसी को OTP, PIN या CVV न बताएं।\n2. अनपेक्षित KYC, कूरियर शुल्क या "डिजिटल अरेस्ट" धमकियों पर भरोसा न करें।\n3. हमेशा कंपनी के आधिकारिक ऐप या वेबसाइट पर जाकर पुष्टि करें।';
  }

  if (language === 'kn') {
    if (emergency) {
      return 'ದಯವಿಟ್ಟು ಗಾಬರಿಯಾಗಬೇಡಿ — ಹೆಚ್ಚಿನ ನಷ್ಟವನ್ನು ತಡೆಯಲು ತಕ್ಷಣ ಈ ಕ್ರಮಗಳನ್ನು ತೆಗೆದುಕೊಳ್ಳಿ:\n1. ತಕ್ಷಣ ನಿಮ್ಮ ಬ್ಯಾಂಕ್ ಅಧಿಕೃತ ಸಹಾಯವಾಣಿಗೆ ಕರೆ ಮಾಡಿ ಖಾತೆ/ಕಾರ್ಡ್/UPI ಸ್ಥಗಿತಗೊಳಿಸಲು ಕೇಳಿ.\n2. AnyDesk/TeamViewer ನಂತಹ ಆ್ಯಪ್‌ಗಳನ್ನು ಇನ್‌ಸ್ಟಾಲ್ ಮಾಡಿದ್ದರೆ ತಕ್ಷಣ ಅಳಿಸಿ.\n3. ಬ್ಯಾಂಕ್ ಪಾಸ್‌ವರ್ಡ್ ಮತ್ತು UPI PIN ಬದಲಾಯಿಸಿ.\n4. ವಹಿವಾಟಿನ ವಿವರಗಳನ್ನು ಉಳಿಸಿ cybercrime.gov.in ಅಥವಾ 1930 ಸಹಾಯವಾಣಿಗೆ ವರದಿ ಮಾಡಿ.';
    }
    return 'ಅನುಮಾನಾಸ್ಪದ ಸಂದೇಶ ಅಥವಾ ಕರೆಯನ್ನು ಪರಿಶೀಲಿಸಲು:\n1. OTP, PIN ಅಥವಾ CVV ಅನ್ನು ಯಾರೊಂದಿಗೂ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ.\n2. "ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್" ಅಥವಾ ತುರ್ತು KYC ಬೆದರಿಕೆಗಳನ್ನು ನಂಬಬೇಡಿ.\n3. ಅಧಿಕೃತ ಆ್ಯಪ್ ಅಥವಾ ವೆಬ್‌ಸೈಟ್ ಮೂಲಕ ಮಾತ್ರ ದೃಢೀಕರಿಸಿ.';
  }

  if (emergency) {
    return [
      'Please stay calm — acting quickly helps protect your remaining funds and accounts:',
      '1. Call your bank or payment provider immediately using the official number on your card or official app and ask them to freeze or block the affected account, card, or UPI ID.',
      '2. If you installed any screen-sharing app (like AnyDesk or TeamViewer) or clicked a link, disconnect from Wi-Fi/mobile data, uninstall the app, and revoke unknown sessions.',
      '3. Change your banking, email, and UPI passwords/PINs from a safe device.',
      '4. Save all screenshots, transaction reference IDs (UTR), phone numbers, and URLs.',
      '5. File a report promptly through official cybercrime channels (in India: https://cybercrime.gov.in or helpline 1930). Note that while reporting helps investigation, recovery cannot be guaranteed.',
    ].join('\n');
  }

  if (/digital arrest|police|cbi/i.test(message)) {
    return 'Real police, CBI, customs, or court officers NEVER conduct "digital arrests" over WhatsApp or Skype video calls, and never ask you to transfer money for "verification" or stay isolated on a call. Hang up immediately and block the caller.';
  }

  return [
    'Here are safe steps you can follow right now:',
    '1. Never share an OTP, UPI PIN, or password — legitimate banks and government agencies never ask for them.',
    '2. Do not click links inside unexpected KYC, parcel, or refund messages; open the official app directly instead.',
    '3. Paste the suspicious message or link into the SENTINEL AI Scanner to inspect exact evidence and risk indicators.',
  ].join('\n');
}

startServer();

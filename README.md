# SENTINEL AI

**Detect the Deception. Stop the Threat. Protect What Matters.**

SENTINEL AI is a full-stack personal fraud detection and explainable threat-intelligence platform built to protect everyday users against SMS phishing, WhatsApp scams, digital arrest coercion, fake KYC alerts, malicious URLs, email phishing, job/investment scams, and deceptive voice calls.

## Key Capabilities

- **Universal Multi-Channel AI Scanner**: Dedicated workflows for SMS/WhatsApp messages, Email security (safe `.txt`/`.eml` text inspection without executing attachments), Call transcripts & Digital Arrest checks, URL investigation, Voice transcription/analysis, and Scam Offer intelligence.
- **Multi-Agent Orchestration**: Selectively routes submissions across specialized agents (Message Analyst, SSRF-safe URL Investigator, Voice Analyst, Social Engineering Detector, Threat Intelligence Agent, Risk Assessment Agent, and Safety Advisor) with prompt-injection boundaries and deterministic fallback.
- **Explainable Risk Scoring (0–100)**: Calibrated across `LOW RISK (0-19)`, `CAUTION (20-39)`, `SUSPICIOUS (40-69)`, `HIGH RISK (70-89)`, and `CRITICAL (90-100)`, with signal confidence separated from risk score and false-positive dampening for genuine bank OTP alerts.
- **Multilingual Protection**: Supports English, Hindi (`हिन्दी`), and Kannada (`ಕನ್ನಡ`) UI and safety guidance while preserving original submitted text.
- **Offline Security Engine**: Client-side rule engine operates when disconnected, discloses that cloud threat intelligence is unavailable, and queues offline scans for automatic sync once online.
- **Emergency Fraud Response & AI Security Assistant**: Calm, non-judgmental guidance with prioritized emergency steps and official India cybercrime reporting references (`https://cybercrime.gov.in` and helpline `1930`).

## Local Setup

1. Install dependencies:
   ```bash
   npm install
   ```
2. Configure environment variables in `.env` (see `.env.example`):
   - `GEMINI_API_KEY`: Enables Gemini multi-agent semantic reasoning (`gemini-4-hydrogen`) and speech transcription (`gemini-3.5-transcribe`). Without it, the deterministic rule engine runs transparently.
   - `SAFE_BROWSING_API_KEY` *(optional)*: Enables Google Safe Browsing URL reputation checks alongside structural heuristics and safe DNS/HEAD inspection.
3. Run the application locally:
   ```bash
   npm run dev
   ```
4. Run automated tests:
   ```bash
   npm test
   ```
5. Build for production:
   ```bash
   npm run build
   npm start
   ```

## Database & Deployment

- **Local Persistence**: Zero-config SQLite (`./data/sentinel.db`) via Node 22 `node:sqlite`, with `scrypt` password hashing, HMAC-SHA256 session tokens, and automatic OTP/card redaction.
- **Production PostgreSQL / Supabase**: Apply `supabase/migrations/001_initial_schema.sql` for all 9 tables (`users`, `profiles`, `analysis_records`, `threat_signals`, `threat_alerts`, `security_events`, `user_settings`, `notification_preferences`, `feedback_records`) with Row-Level Security (RLS) policies enabled.

import express from "express";
import { createServer as createViteServer } from "vite";
import path from "path";
import multer from "multer";
import cors from "cors";
import fs from "fs";
import { ImapFlow } from 'imapflow';
import { simpleParser } from 'mailparser';
import { GoogleGenAI } from "@google/genai";
import Database from "better-sqlite3";

  const ai = process.env.GEMINI_API_KEY ? new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY }) : null;

// Setup SQLite Map
const db = new Database('sqlite.db');

db.exec(`
  CREATE TABLE IF NOT EXISTS emails (
    id TEXT PRIMARY KEY,
    userId TEXT NOT NULL,
    sender TEXT,
    address TEXT,
    subject TEXT,
    snippet TEXT,
    content TEXT,
    isVerified INTEGER,
    isSuspicious INTEGER,
    trustScore INTEGER,
    createdAt INTEGER
  );
`);

async function analyzeWithGemini(subject: string, text: string) {
  try {
    if (!ai) {
      throw new Error("GEMINI_API_KEY missing");
    }
    const prompt = `Analyze this email for phishing, scam, or suspicious behavior. Return a valid JSON object strictly containing exactly the following two keys: 'isSuspicious' (boolean: true if malicious/phishing/suspicious, false if safe/normal), and 'trustScore' (integer 0-100: 0 is completely malicious, 100 is completely safe).\n\nSubject: ${subject}\n\nBody:\n${text}`;

    const response = await ai.models.generateContent({
      model: "gemini-2.5-flash",
      contents: prompt,
      config: {
        responseMimeType: "application/json",
      }
    });

    const parsed = JSON.parse(response.text || '{}');
    return {
      isSuspicious: parsed.isSuspicious ?? false,
      trustScore: parsed.trustScore ?? 50
    };
  } catch (e) {
    if (e instanceof Error && e.message.includes('API key')) {
      console.warn("Invalid Gemini API Key, using local fallback analysis.");
    } else {
      console.error("Gemini context analysis failed:", e);
    }
    // Fallback logic
    const t = text.toLowerCase();
    const s = subject.toLowerCase();
    const isSuspicious = s.includes('password') || t.includes('verify your account') || t.includes('offer') || t.includes('internship') || t.includes('scholarship') || t.includes('shortlisted');
    const trustScore = isSuspicious ? Math.floor(Math.random() * 30) : 85 + Math.floor(Math.random() * 15);
    return { isSuspicious, trustScore };
  }
}

const upload = multer({ dest: '/tmp/' });

async function processEmailPayload(to: string, from: string, subject: string, text: string, html: string, messageId: string = '') {
  const match = to.match(/\+([A-Za-z0-9_-]+)@/i);
  let userId = 'system';
  if (match) {
    userId = match[1].replace('check', '').replace(/[+-]/g, ''); 
  }

  const snippet = text.substring(0, 100).replace(/\n/g, ' ') + (text.length > 100 ? '...' : '');
  const analysis = await analyzeWithGemini(subject, text);

  // Parse sender properly
  const senderMatch = from.split('<')[0].trim();
  const addressMatch = from.match(/<([^>]+)>/)?.[1] || from;

  const docId = messageId ? messageId.replace(/[^a-zA-Z0-9_-]/g, '') : `msg_${Date.now()}_${Math.random().toString(36).substr(2,9)}`;

  const stmt = db.prepare(`
    INSERT OR IGNORE INTO emails (id, userId, sender, address, subject, snippet, content, isVerified, isSuspicious, trustScore, createdAt)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  stmt.run(
    docId,
    userId,
    senderMatch || from,
    addressMatch,
    subject || 'No Subject',
    snippet,
    text || html || '',
    !analysis.isSuspicious ? 1 : 0,
    analysis.isSuspicious ? 1 : 0,
    analysis.trustScore,
    Date.now()
  );
}

let isPolling = false;

async function pollImapNow(fetchRecentSeen: boolean = false) {
  if (isPolling) return { success: false, message: "Refresh already in progress" };
  if (!process.env.GMAIL_ADDRESS || !process.env.GMAIL_APP_PASSWORD) {
    return { success: false, message: "IMAP_MISSING_CREDENTIALS" };
  }

  const logMsg = "IMAP Listener: starting poll now...";
  console.log(logMsg);
  isPolling = true;
  try {
    const client = new ImapFlow({
      host: 'imap.gmail.com',
      port: 993,
      secure: true,
      auth: {
        user: process.env.GMAIL_ADDRESS as string,
        pass: process.env.GMAIL_APP_PASSWORD as string
      },
      logger: false
    });

    try {
      await client.connect();
      const lock = await client.getMailboxLock('INBOX');
      try {
        let msgIds: number[] | boolean = await client.search({ seen: false });
        if (fetchRecentSeen) {
           try {
             const status = await client.status('INBOX', { messages: true });
             const total = status.messages;
             if (total > 0) {
                const start = Math.max(1, total - 5);
                const extraIds = await client.search({ seq: `${start}:*` }); 
                if (Array.isArray(msgIds) && Array.isArray(extraIds)) {
                   msgIds = Array.from(new Set([...msgIds, ...extraIds]));
                } else if (Array.isArray(extraIds)) {
                   msgIds = extraIds;
                }
             }
           } catch (err2) {
             console.warn("Could not fetch extra sequences", err2);
           }
        }

        if (Array.isArray(msgIds) && msgIds.length > 0) {
          for await (let msg of client.fetch(msgIds, { source: true, uid: true })) {
            try {
              const parsed = await simpleParser(msg.source);
              let to = Array.isArray(parsed.to) ? parsed.to.map(t => t.text).join(',') : (parsed.to?.text || '');
              let from = Array.isArray(parsed.from) ? parsed.from.map(f => f.text).join(',') : (parsed.from?.text || '');
              
              await processEmailPayload(to, from, parsed.subject || '', parsed.text || '', parsed.html || '', parsed.messageId || '');
              await client.messageFlagsAdd({ uid: msg.uid }, ['\\\\Seen']);
            } catch (err) {
              console.error("error processing msg", err);
            }
          }
        }
      } finally {
        lock.release();
      }
      await client.logout();
      return { success: true, message: "Polled successfully" };
    } catch (err) {
      console.error(err);
      return { success: false, message: "IMAP Error: " + (err instanceof Error ? err.message : String(err)) };
    }
  } finally {
    isPolling = false;
  }
}

function startImapPolling() {
  setInterval(pollImapNow, 15000); // 15 seconds
}

async function startServer() {
  const app = express();
  const PORT = 3000;

  app.use(cors());
  app.use(express.json());

  app.get("/api/health", (req, res) => res.json({ status: "ok" }));

  app.get("/api/config", (req, res) => res.json({ 
    email: process.env.GMAIL_ADDRESS || '',
    hasImapCredentials: !!(process.env.GMAIL_ADDRESS && process.env.GMAIL_APP_PASSWORD),
    hasGemini: !!process.env.GEMINI_API_KEY
  }));

  app.post("/api/simulate", async (req, res) => {
    try {
      const { userId, type } = req.body;
      const docId = `msg_${Date.now()}_${Math.random().toString(36).substr(2,9)}`;
      
      let subject, text, sender, address, isSuspicious, trustScore;
      
      if (type === 'phishing') {
        const phishingList = [
          {
            subject: "Exclusive Internship Offer - Google Summer Program",
            sender: "Google HR Desk",
            address: "careers-offer@goggle-internships.com",
            text: "Congratulations!\n\nYou have been shortlisted for our summer internship program at Google. To secure your spot and start the onboarding process, click the verification link below immediately.\n\nhttp://goggle-internships.com/verify-student\n\nThanks,\nRecruitment Team"
          },
          {
            subject: "Urgent: BPDC Alumni Donation Match",
            sender: "BPDC Alumni Association",
            address: "donations@alumni-bpdc-secure.org",
            text: "Dear Student,\n\nWe need your help! An anonymous alumni has offered to match all donations 100x to build a new tech lab for BITS Dubai. Click here to donate via our secure partner link. Minimum donation only $5!\n\nhttp://alumni-bpdc-secure.org/donate-now\n\nBest,\nAlumni Desk"
          },
          {
            subject: "Job Offer: Part-time Remote Developer",
            sender: "Microsoft Student Partners",
            address: "hiring@micro-soft-careers.net",
            text: "Hello,\n\nWe are looking for talented developers at BITS for a part-time remote position paying $50/hour. Fill out the application form with your personal details and bank account info for payroll deposit setup.\n\nhttp://micro-soft-careers.net/apply\n\nRegards,\nHiring Manager"
          }
        ];
        const tpl = phishingList[Math.floor(Math.random() * phishingList.length)];
        subject = tpl.subject;
        sender = tpl.sender;
        address = tpl.address;
        text = tpl.text;
        isSuspicious = 1;
        trustScore = 12;
      } else {
        const safeList = [
          {
            subject: "Career Fair Next Week - Prepare Your Resumes",
            sender: "BPDC Placement Office",
            address: "placement@dubai.bits-pilani.ac.in",
            text: "Dear Students,\n\nThe annual Career Fair will be held next Tuesday in the main auditorium. Please bring multiple copies of your resume. Several top tech companies will be offering summer internships and full-time jobs.\n\nBest wishes,\nPlacement Office"
          },
          {
            subject: "Internship Requirements for 3rd Year Students",
            sender: "Practice School Division",
            address: "psd@dubai.bits-pilani.ac.in",
            text: "Hello 3rd Year Students,\n\nPlease note the deadline for submitting your Practice School 1 preferences is coming up. Make sure you select your preferred internship stations correctly through the official ERP portal.\n\nRegards,\nPS Division"
          },
          {
            subject: "Blood Donation Camp on Campus",
            sender: "Student Welfare Division",
            address: "swd@dubai.bits-pilani.ac.in",
            text: "Dear Students,\n\nWe are organizing a blood donation camp in collaboration with the Dubai Health Authority this Thursday. Please join us to make a difference.\n\nLocation: Room 104\nTime: 10 AM to 2 PM\n\nThanks,\nSWD"
          }
        ];
        const tpl = safeList[Math.floor(Math.random() * safeList.length)];
        subject = tpl.subject;
        sender = tpl.sender;
        address = tpl.address;
        text = tpl.text;
        isSuspicious = 0;
        trustScore = 95;
      }

      const snippet = text.substring(0, 100).replace(/\n/g, ' ') + '...';

      const stmt = db.prepare(`
        INSERT OR IGNORE INTO emails (id, userId, sender, address, subject, snippet, content, isVerified, isSuspicious, trustScore, createdAt)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);

      stmt.run(docId, userId || 'system', sender, address, subject, snippet, text, isSuspicious ? 0 : 1, isSuspicious, trustScore, Date.now());

      res.json({ success: true });
    } catch (e) {
      res.status(500).json({ success: false, error: String(e) });
    }
  });

  app.post("/api/webhook/:userId", async (req, res) => {
    try {
      const { userId } = req.params;
      const { subject, text, html, sender, address } = req.body;
      
      const content = text || html || '';
      const result = await analyzeWithGemini(subject || '', content);
      
      const docId = `msg_${Date.now()}_${Math.random().toString(36).substr(2,9)}`;
      const snippet = content.substring(0, 100).replace(/\n/g, ' ') + (content.length > 100 ? '...' : '');

      const stmt = db.prepare(`
        INSERT OR IGNORE INTO emails (id, userId, sender, address, subject, snippet, content, isVerified, isSuspicious, trustScore, createdAt)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);

      stmt.run(
        docId,
        userId,
        sender || address || 'Webhook Sender',
        address || sender || 'webhook@external.com',
        subject || 'No Subject',
        snippet,
        content,
        !result.isSuspicious ? 1 : 0,
        result.isSuspicious ? 1 : 0,
        result.trustScore,
        Date.now()
      );

      res.json({ success: true, docId });
    } catch (e) {
      res.status(500).json({ success: false, error: String(e) });
    }
  });

  app.post("/api/analyze-email", async (req, res) => {
    try {
      const { subject, text, userId, sender } = req.body;
      const result = await analyzeWithGemini(subject || '', text || '');
      
      const docId = `msg_${Date.now()}_${Math.random().toString(36).substr(2,9)}`;
      
      const stmt = db.prepare(`
        INSERT OR IGNORE INTO emails (id, userId, sender, address, subject, snippet, content, isVerified, isSuspicious, trustScore, createdAt)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);

      const snippet = text.substring(0, 100).replace(/\n/g, ' ') + (text.length > 100 ? '...' : '');

      stmt.run(
        docId,
        userId || 'system',
        sender || 'Manual Scan',
        sender || 'Manual Scan',
        subject || 'No Subject',
        snippet,
        text,
        !result.isSuspicious ? 1 : 0,
        result.isSuspicious ? 1 : 0,
        result.trustScore,
        Date.now()
      );

      res.json(result);
    } catch (e) {
      res.status(500).json({ success: false, error: String(e) });
    }
  });

  app.post("/api/refresh-imap", async (req, res) => {
    try {
      const result = await pollImapNow(true);
      res.json(result);
    } catch (e) {
      res.status(500).json({ success: false, error: String(e) });
    }
  });
  
  app.get("/api/emails", (req, res) => {
    const { userId } = req.query;
    if (!userId) return res.status(400).json({ error: "Missing userId" });
    const rows = db.prepare("SELECT * FROM emails WHERE userId = ? ORDER BY createdAt DESC").all(userId);
    res.json(rows);
  });

  app.delete("/api/emails/:id", (req, res) => {
    const { id } = req.params;
    db.prepare("DELETE FROM emails WHERE id = ?").run(id);
    res.json({ success: true });
  });

  // Vite middleware for development
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (req, res) => res.sendFile(path.join(distPath, 'index.html')));
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Server running on http://localhost:${PORT}`);
    console.log(`Backend fully started.`);
    startImapPolling();
  });
}

startServer();

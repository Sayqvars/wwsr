import express from "express";
import fetch from "node-fetch";
import crypto from "crypto";
import dotenv from "dotenv";

dotenv.config();

const app = express();

// Raw body yakalamak için verify kullanıyoruz (signature doğrulama için gerekli)
app.use(express.json({
  verify: (req, res, buf) => {
    req.rawBody = buf;
  }
}));

const VERIFY_TOKEN = process.env.VERIFY_TOKEN;
const PAGE_TOKEN = process.env.PAGE_ACCESS_TOKEN;
const APP_SECRET = process.env.APP_SECRET; // Facebook App Secret (X-Hub-Signature-256 doğrulaması için)
const PORT = process.env.PORT || 3000;

if (!VERIFY_TOKEN || !PAGE_TOKEN) {
  console.warn("UYARI: VERIFY_TOKEN veya PAGE_ACCESS_TOKEN ortam değişkenleri tanımlı değil.");
}

// Verify (Meta setup)
app.get("/webhook", (req, res) => {
  const mode = req.query["hub.mode"];
  const token = req.query["hub.verify_token"];
  const challenge = req.query["hub.challenge"];

  if (mode === "subscribe" && token === VERIFY_TOKEN) {
    return res.status(200).send(challenge);
  }
  return res.sendStatus(403);
});

// Helper: zaman güvenli karşılaştırma
function safeCompareSignature(headerSig, expectedSig) {
  try {
    if (!headerSig || !expectedSig) return false;
    const a = Buffer.from(headerSig);
    const b = Buffer.from(expectedSig);
    if (a.length !== b.length) return false;
    return crypto.timingSafeEqual(a, b);
  } catch (err) {
    return false;
  }
}

// Receive messages
app.post("/webhook", async (req, res) => {
  // Signature doğrulama (isteğe bağlı ama güçlü şekilde tavsiye edilir)
  if (APP_SECRET) {
    const sigHeader = req.get("x-hub-signature-256") || "";
    const expected = "sha256=" + crypto.createHmac("sha256", APP_SECRET).update(req.rawBody).digest("hex");
    if (!safeCompareSignature(sigHeader, expected)) {
      console.error("Hatalı imza, isteği reddediyorum.");
      return res.sendStatus(403);
    }
  }

  const body = req.body;
  const entries = body?.entry || [];

  try {
    for (const e of entries) {
      // Bazı payload'larda messaging yerine changes da olabilir; burada messaging ile çalışıyoruz
      const messages = e.messaging || [];
      for (const m of messages) {
        const from = m.sender?.id;
        const text = m.message?.text?.trim().toLowerCase();
        if (!from || !text) continue;

        // Basit yönlendirme
        let reply = "Merhaba! Aşağıdan seçim yap:\n1) Ürün & Bilgi Araştırması\n2) Özet & Sunum\n3) Tasarım & Reels\n4) İsteğe göre maç analizi (bilgi amaçlı)";
        if (text.includes("sunum")) reply = "Sunum taslağı için konuyu ve hedef sayfa/slayt sayısını yaz.";
        if (text.includes("araştırma")) reply = "Bütçe + konu + teslim formatı (PDF/Word) bilgilerini yaz.";

        await sendIG(from, reply);
      }
    }
    // Facebook/Meta tarafına 200 dönmeliyiz; iş mantığında hata olursa logladık ama yine 200 dönülebilir
    res.sendStatus(200);
  } catch (err) {
    console.error("Webhook işleme hatası:", err);
    // Hata varsa 500 dönebiliriz — ancak bazı entegrasyonlarda FB'ye 200 dönmek tercih edilir.
    res.sendStatus(500);
  }
});

async function sendIG(recipientId, text) {
  if (!PAGE_TOKEN) {
    console.error("PAGE_ACCESS_TOKEN yok; mesaj gönderilemiyor.");
    return;
  }

  try {
    const res = await fetch(`https://graph.facebook.com/v18.0/me/messages?access_token=${PAGE_TOKEN}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        recipient: { id: recipientId },
        messaging_type: "RESPONSE",
        message: { text }
      })
    });

    const data = await res.json().catch(() => null);
    if (!res.ok) {
      console.error("sendIG başarısız:", res.status, data);
    } else {
      console.log("Mesaj gönderildi:", data);
    }
    return data;
  } catch (err) {
    console.error("sendIG hatası:", err);
  }
}

app.listen(PORT, () => console.log(`Webhook up :${PORT}`));

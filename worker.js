// Dhanvika.AI Secure Edge Proxy (claus-ai-proxy) — v28.1.0 Edition (Jan 2027)
// Keeps ZERO API keys or OAuth secrets inside the compiled Android APK.
// Routes:
//   GET  /health                  -> live status & provider flags (never exposes secrets)
//   GET  /models/:file            -> model mirror proxy (R2 / HuggingFace Range support)
//   POST /v1/chat/completions     -> Text AI, Quiz, Storyboard, Web Read, Audio scripts (multi-model failover)
//   POST /v1/images/generations   -> Cloudflare Workers AI Flux-1 Schnell + optional key failover
//   POST /v1/audio/speech         -> Cloudflare Workers AI Deepgram Aura-2 TTS
//   POST /v1/media/resolve        -> Media URL metadata & download link resolver (YouTube/IG/FB/MeWe/direct)
//   GET  /auth/google             -> Starts Google OAuth 2.0 (basic openid email profile scopes)
//   GET  /auth/google/callback    -> Exchanges code with GOOGLE_CLIENT_SECRET & deep-links back to app
//   POST /auth/send-otp           -> Sends real 6-digit OTP via Brevo API + stateless HMAC token
//   POST /auth/verify-otp         -> Verifies 6-digit OTP against HMAC token (10-min expiry)

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, Range, X-Claus-Client',
  'Access-Control-Expose-Headers': 'Content-Length, Content-Range, Accept-Ranges, X-Claus-Provider',
};

const DEFAULT_GOOGLE_CLIENT_ID =
  '41139230300-hln014vvmgb961ffad40gh4ntuibmtpe.apps.googleusercontent.com';
const DEFAULT_OTP_FROM_EMAIL = 'jaydip.bairagee@gmail.com';
const OTP_TTL_MS = 10 * 60 * 1000;

const MODEL_MIRRORS = {
  'Qwen3-0.6B-Q4_0.gguf':
    'https://huggingface.co/ggml-org/Qwen3-0.6B-GGUF/resolve/main/Qwen3-0.6B-Q4_0.gguf',
};

const WORKERS_AI_CHAT_MODELS = [
  '@cf/meta/llama-3.1-8b-instruct-fast',
  '@cf/meta/llama-3.3-70b-instruct-fp8-fast',
  '@cf/google/gemma-4-26b-a4b-it',
];

const PROVIDER_COOLDOWN_MS = 60 * 60 * 1000;
const providerCooldownUntil = new Map();

function isCoolingDown(name) {
  const until = providerCooldownUntil.get(name) || 0;
  return Date.now() < until;
}

function markCooldown(name, status) {
  if (status === 401 || status === 402 || status === 403) {
    providerCooldownUntil.set(name, Date.now() + PROVIDER_COOLDOWN_MS);
  }
}

function jsonResponse(payload, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      ...CORS_HEADERS,
      'Content-Type': 'application/json',
      ...extraHeaders,
    },
  });
}

function bytesToBase64(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

function toHex(buffer) {
  return Array.from(new Uint8Array(buffer))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function hmacSha256Hex(secret, message) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(message));
  return toHex(sig);
}

function escapeHtml(raw) {
  return String(raw || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function htmlResponse(html, status = 200) {
  return new Response(html, {
    status,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
    },
  });
}

// ---------------------------------------------------------------------------
// 1. REAL EMAIL OTP (Brevo REST API + Stateless HMAC Token)
// ---------------------------------------------------------------------------
async function handleSendOtp(request, env) {
  let body = {};
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ error: 'Invalid JSON body' }, 400);
  }

  const email = String(body.email || '').trim().toLowerCase();
  const name = String(body.name || 'Dhanvika.AI User').trim().slice(0, 60);
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return jsonResponse({ error: 'Please enter a valid email address.' }, 400);
  }

  const brevoKey = env.BREVO_API_KEY;
  if (!brevoKey) {
    return jsonResponse(
      { error: 'Email OTP service is not configured (missing BREVO_API_KEY secret).' },
      503
    );
  }

  // Cryptographically random 6-digit OTP
  const arr = new Uint32Array(1);
  crypto.getRandomValues(arr);
  const otp = String(100000 + (arr[0] % 900000));
  const exp = Date.now() + OTP_TTL_MS;
  const signingSecret = env.OTP_SIGNING_SECRET || env.BREVO_API_KEY || env.GOOGLE_CLIENT_SECRET;
  const sig = await hmacSha256Hex(signingSecret, `${email}:${otp}:${exp}`);
  const otpToken = btoa(JSON.stringify({ email, exp, sig }));

  const fromEmail = String(env.OTP_FROM_EMAIL || DEFAULT_OTP_FROM_EMAIL).trim();
  const emailPayload = {
    sender: { name: 'Dhanvika.AI', email: fromEmail },
    to: [{ email, name }],
    subject: `${otp} is your Dhanvika.AI verification code`,
    htmlContent: `<div style="font-family:system-ui,Segoe UI,Roboto,sans-serif;background:#081224;color:#e2e8f0;padding:28px;border-radius:16px;max-width:460px;margin:0 auto">
      <h2 style="margin:0 0 8px;color:#38bdf8">Dhanvika.AI Verification</h2>
      <p style="margin:0 0 18px;color:#cbd5e1;font-size:14px">Hi ${escapeHtml(name)}, use this 6-digit code to verify your account:</p>
      <div style="font-size:32px;font-weight:800;letter-spacing:8px;text-align:center;background:#0f2242;color:#ffffff;padding:16px;border-radius:12px;border:1px solid #38bdf8">${otp}</div>
      <p style="margin:18px 0 0;color:#94a3b8;font-size:12px">This code expires in 10 minutes. If you didn't request this, you can safely ignore this email.</p>
    </div>`,
    textContent: `Hi ${name},\n\nYour Dhanvika.AI verification code is: ${otp}\n\nThis code expires in 10 minutes.`,
  };

  try {
    const res = await fetch('https://api.brevo.com/v3/smtp/email', {
      method: 'POST',
      headers: {
        'api-key': brevoKey,
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify(emailPayload),
    });

    if (!res.ok) {
      const errText = await res.text().catch(() => '');
      let hint = `Brevo HTTP ${res.status}`;
      if (res.status === 401 && /ip/i.test(errText)) {
        hint = 'Brevo blocked Cloudflare IP. Disable Authorized IPs in Brevo → Security → Authorized IPs.';
      } else if (res.status === 400 && /sender/i.test(errText)) {
        hint = `Sender email "${fromEmail}" is not verified in Brevo.`;
      }
      return jsonResponse({ error: hint, status: res.status }, 502);
    }

    return jsonResponse({
      ok: true,
      email,
      otpToken,
      expiresAt: exp,
      message: `Verification code sent to ${email}`,
    });
  } catch (err) {
    return jsonResponse({ error: `Failed to reach Brevo: ${err?.message || 'network error'}` }, 502);
  }
}

async function handleVerifyOtp(request, env) {
  let body = {};
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ error: 'Invalid JSON body' }, 400);
  }

  const email = String(body.email || '').trim().toLowerCase();
  const code = String(body.code || '').replace(/\D/g, '').slice(0, 6);
  const otpToken = String(body.otpToken || '').trim();

  if (!email || code.length !== 6 || !otpToken) {
    return jsonResponse({ verified: false, error: 'Missing email, 6-digit code, or token.' }, 400);
  }

  let parsed = null;
  try {
    parsed = JSON.parse(atob(otpToken));
  } catch {
    return jsonResponse({ verified: false, error: 'Invalid OTP session token.' }, 400);
  }

  if (!parsed || parsed.email !== email) {
    return jsonResponse({ verified: false, error: 'Email does not match OTP request.' }, 400);
  }
  if (Date.now() > Number(parsed.exp || 0)) {
    return jsonResponse({ verified: false, error: 'OTP expired. Please request a new code.' }, 400);
  }

  const signingSecret = env.OTP_SIGNING_SECRET || env.BREVO_API_KEY || env.GOOGLE_CLIENT_SECRET;
  const expected = await hmacSha256Hex(signingSecret, `${email}:${code}:${parsed.exp}`);
  if (expected !== parsed.sig) {
    return jsonResponse({ verified: false, error: 'Incorrect 6-digit OTP code.' }, 400);
  }

  return jsonResponse({ verified: true, email });
}

// ---------------------------------------------------------------------------
// 2. GOOGLE OAUTH 2.0 (Basic non-sensitive scopes: openid email profile)
// ---------------------------------------------------------------------------
function handleGoogleAuthStart(request, env) {
  const url = new URL(request.url);
  const clientId = String(env.GOOGLE_CLIENT_ID || DEFAULT_GOOGLE_CLIENT_ID).trim();
  const redirectUri = `${url.origin}/auth/google/callback`;
  const mode = url.searchParams.get('mode') || 'app';
  const state = btoa(JSON.stringify({ mode, ts: Date.now() }));

  const params = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    response_type: 'code',
    scope: 'openid email profile',
    access_type: 'online',
    prompt: 'select_account',
    state,
  });

  return Response.redirect(`https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`, 302);
}

async function handleGoogleAuthCallback(request, env) {
  const url = new URL(request.url);
  const code = url.searchParams.get('code');
  const errParam = url.searchParams.get('error');

  if (errParam || !code) {
    return htmlResponse(`<!doctype html><html><body style="background:#081224;color:#f8fafc;font-family:system-ui;padding:32px;text-align:center">
      <h2 style="color:#f87171">Google Sign-In Cancelled</h2>
      <p>${escapeHtml(errParam || 'No authorization code received.')}</p>
      <a href="dhanvika://auth/google?status=cancelled" style="display:inline-block;margin-top:16px;padding:12px 22px;background:#38bdf8;color:#081224;border-radius:999px;text-decoration:none;font-weight:700">Return to Dhanvika.AI</a>
    </body></html>`, 400);
  }

  const clientId = String(env.GOOGLE_CLIENT_ID || DEFAULT_GOOGLE_CLIENT_ID).trim();
  const clientSecret = env.GOOGLE_CLIENT_SECRET;
  const redirectUri = `${url.origin}/auth/google/callback`;

  if (!clientSecret) {
    return htmlResponse(`<!doctype html><html><body style="background:#081224;color:#f8fafc;font-family:system-ui;padding:32px;text-align:center">
      <h2 style="color:#f87171">Server Configuration Missing</h2>
      <p>GOOGLE_CLIENT_SECRET is not set on claus-ai-proxy.</p>
    </body></html>`, 503);
  }

  try {
    const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        code,
        client_id: clientId,
        client_secret: clientSecret,
        redirect_uri: redirectUri,
        grant_type: 'authorization_code',
      }).toString(),
    });

    const tokenData = await tokenRes.json().catch(() => ({}));
    if (!tokenRes.ok || !tokenData.access_token) {
      return htmlResponse(`<!doctype html><html><body style="background:#081224;color:#f8fafc;font-family:system-ui;padding:32px;text-align:center">
        <h2 style="color:#f87171">Token Exchange Failed</h2>
        <p>${escapeHtml(tokenData.error_description || tokenData.error || `HTTP ${tokenRes.status}`)}</p>
        <p style="color:#94a3b8;font-size:13px">Verify GOOGLE_CLIENT_SECRET in Cloudflare matches the GOCSPX- secret from Dhanvika.AI Worker.</p>
        <a href="dhanvika://auth/google?status=error" style="display:inline-block;margin-top:16px;padding:12px 22px;background:#38bdf8;color:#081224;border-radius:999px;text-decoration:none;font-weight:700">Return to Dhanvika.AI</a>
      </body></html>`, 400);
    }

    const userRes = await fetch('https://www.googleapis.com/oauth2/v3/userinfo', {
      headers: { Authorization: `Bearer ${tokenData.access_token}` },
    });
    const profile = await userRes.json().catch(() => ({}));
    const email = String(profile.email || '');
    const name = String(profile.name || email.split('@')[0] || 'Google User');
    const picture = String(profile.picture || '');

    const deepParams = new URLSearchParams({
      status: 'ok',
      email,
      name,
      picture,
      verified: String(Boolean(profile.email_verified)),
    });
    const deepLink = `dhanvika://auth/google?${deepParams.toString()}`;

    return htmlResponse(`<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><title>Dhanvika.AI — Signed In</title><link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'%3E%3Crect x='2' y='2' width='96' height='96' rx='22' fill='%230b1220' stroke='%2322d3ee' stroke-width='3'/%3E%3Ccircle cx='32' cy='24' r='7' fill='%23fff'/%3E%3Ccircle cx='32' cy='41.3' r='7' fill='%2322d3ee'/%3E%3Ccircle cx='32' cy='58.6' r='7' fill='%23fff'/%3E%3Ccircle cx='32' cy='76' r='7' fill='%2322d3ee'/%3E%3Ccircle cx='51' cy='24' r='7' fill='%2322d3ee'/%3E%3Ccircle cx='66' cy='34' r='7' fill='%23fff'/%3E%3Ccircle cx='72' cy='45' r='7' fill='%2322d3ee'/%3E%3Ccircle cx='72' cy='55' r='7' fill='%23fff'/%3E%3Ccircle cx='66' cy='66' r='7' fill='%2322d3ee'/%3E%3Ccircle cx='51' cy='76' r='7' fill='%23fff'/%3E%3C/svg%3E"></head>
      <body style="background:#081224;color:#f8fafc;font-family:system-ui;padding:36px 20px;text-align:center">
        <div style="max-width:380px;margin:0 auto;background:#0f2040;border:1px solid #38bdf8;border-radius:20px;padding:26px">
          <h2 style="margin:0 0 8px;color:#38bdf8">Signed in to Dhanvika.AI</h2>
          <p style="margin:0 0 6px;font-weight:700">${escapeHtml(name)}</p>
          <p style="margin:0 0 18px;color:#94a3b8;font-size:13px">${escapeHtml(email)}</p>
          <a id="ret" href="${escapeHtml(deepLink)}" style="display:inline-block;padding:12px 24px;background:#38bdf8;color:#081224;border-radius:999px;text-decoration:none;font-weight:800">Open Dhanvika.AI</a>
        </div>
        <script>
          try {
            if (window.opener) {
              window.opener.postMessage({ type: 'dhanvika-google-auth', status: 'ok', email: ${JSON.stringify(email)}, name: ${JSON.stringify(name)}, picture: ${JSON.stringify(picture)} }, '*');
              setTimeout(function(){ window.close(); }, 600);
            } else {
              window.location.href = ${JSON.stringify(deepLink)};
            }
          } catch (e) {}
        </script>
      </body></html>`);
  } catch (err) {
    return htmlResponse(`<!doctype html><html><body style="background:#081224;color:#f8fafc;font-family:system-ui;padding:32px;text-align:center">
      <h2 style="color:#f87171">OAuth Error</h2>
      <p>${escapeHtml(err?.message || 'Unexpected error')}</p>
    </body></html>`, 500);
  }
}

// ---------------------------------------------------------------------------
// 3. UNIVERSAL MEDIA RESOLVER (yt-dlp style metadata + direct stream links)
// ---------------------------------------------------------------------------
function detectPlatform(urlStr) {
  const h = urlStr.toLowerCase();
  if (h.includes('youtube.com') || h.includes('youtu.be')) return 'YouTube';
  if (h.includes('instagram.com') || h.includes('instagr.am')) return 'Instagram';
  if (h.includes('facebook.com') || h.includes('fb.watch') || h.includes('fb.com')) return 'Facebook';
  if (h.includes('mewe.com')) return 'MeWe';
  if (h.includes('tiktok.com')) return 'TikTok';
  if (h.includes('twitter.com') || h.includes('x.com')) return 'X / Twitter';
  if (h.includes('reddit.com')) return 'Reddit';
  if (h.includes('pinterest.com') || h.includes('pin.it')) return 'Pinterest';
  return 'Web Media';
}

function extractMetaTag(html, property) {
  const re1 = new RegExp(`<meta[^>]+(?:property|name)=["']${property}["'][^>]+content=["']([^"']+)["']`, 'i');
  const m1 = html.match(re1);
  if (m1?.[1]) return m1[1].replace(/&amp;/g, '&');
  const re2 = new RegExp(`<meta[^>]+content=["']([^"']+)["'][^>]+(?:property|name)=["']${property}["']`, 'i');
  const m2 = html.match(re2);
  return m2?.[1] ? m2[1].replace(/&amp;/g, '&') : '';
}

async function handleMediaResolve(request) {
  let body = {};
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ error: 'Invalid JSON body' }, 400);
  }

  const rawUrl = String(body.url || '').trim();
  if (!rawUrl) return jsonResponse({ error: 'Please paste a media URL.' }, 400);

  let parsedUrl;
  try {
    parsedUrl = new URL(/^https?:\/\//i.test(rawUrl) ? rawUrl : `https://${rawUrl}`);
  } catch {
    return jsonResponse({ error: 'Invalid URL format.' }, 400);
  }

  const targetUrl = parsedUrl.toString();
  const platform = detectPlatform(targetUrl);
  const directMediaExt = /\.(mp4|webm|mov|m4v|mp3|m4a|wav|ogg|jpg|jpeg|png|gif|webp|pdf|zip)(\?|$)/i;

  if (directMediaExt.test(parsedUrl.pathname)) {
    const fileName = parsedUrl.pathname.split('/').pop() || 'media-file';
    const isAudio = /\.(mp3|m4a|wav|ogg)$/i.test(fileName);
    const isImage = /\.(jpg|jpeg|png|gif|webp)$/i.test(fileName);
    return jsonResponse({
      ok: true,
      platform: 'Direct File',
      url: targetUrl,
      title: decodeURIComponent(fileName),
      author: parsedUrl.hostname,
      thumbnail: isImage ? targetUrl : '',
      directUrl: targetUrl,
      mediaType: isAudio ? 'audio' : isImage ? 'image' : 'video',
      formats: [
        { label: `Direct ${isAudio ? 'Audio' : isImage ? 'Image' : 'File'}`, url: targetUrl, quality: 'Original', direct: true },
      ],
    });
  }

  let title = '';
  let author = '';
  let thumbnail = '';
  let videoUrl = '';
  let description = '';

  // 1) Try YouTube / NoEmbed public oEmbed (zero API keys)
  try {
    const oembedUrl =
      platform === 'YouTube'
        ? `https://www.youtube.com/oembed?url=${encodeURIComponent(targetUrl)}&format=json`
        : `https://noembed.com/embed?url=${encodeURIComponent(targetUrl)}`;
    const oRes = await fetch(oembedUrl, { headers: { Accept: 'application/json' } });
    if (oRes.ok) {
      const oData = await oRes.json();
      if (oData && !oData.error) {
        title = oData.title || '';
        author = oData.author_name || '';
        thumbnail = oData.thumbnail_url || '';
      }
    }
  } catch { /* continue to OpenGraph */ }

  // 2) OpenGraph scrape fallback (Facebook, Instagram, MeWe, general pages)
  try {
    const pRes = await fetch(targetUrl, {
      redirect: 'follow',
      headers: {
        'User-Agent': 'Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Mobile Safari/537.36',
        Accept: 'text/html,application/xhtml+xml',
      },
    });
    if (pRes.ok) {
      const ct = pRes.headers.get('content-type') || '';
      if (ct.includes('video/') || ct.includes('audio/') || ct.includes('image/')) {
        return jsonResponse({
          ok: true,
          platform: 'Direct Stream',
          url: targetUrl,
          title: parsedUrl.pathname.split('/').pop() || 'Media Stream',
          author: parsedUrl.hostname,
          thumbnail: ct.includes('image/') ? targetUrl : '',
          directUrl: targetUrl,
          mediaType: ct.includes('audio/') ? 'audio' : ct.includes('image/') ? 'image' : 'video',
          formats: [{ label: `Download (${ct.split(';')[0]})`, url: targetUrl, quality: 'Original', direct: true }],
        });
      }
      const html = (await pRes.text()).slice(0, 120000);
      title = title || extractMetaTag(html, 'og:title') || (html.match(/<title[^>]*>([^<]+)<\/title>/i)?.[1] || '').trim();
      description = extractMetaTag(html, 'og:description');
      thumbnail = thumbnail || extractMetaTag(html, 'og:image');
      videoUrl =
        extractMetaTag(html, 'og:video:secure_url') ||
        extractMetaTag(html, 'og:video:url') ||
        extractMetaTag(html, 'og:video');
      author = author || extractMetaTag(html, 'og:site_name') || parsedUrl.hostname;
    }
  } catch { /* continue cleanly */ }

  const formats = [];
  if (videoUrl) {
    formats.push({ label: 'Direct Video Stream', url: videoUrl, quality: 'Source HD', direct: true });
  }
  if (thumbnail) {
    formats.push({ label: 'Save Thumbnail / Cover', url: thumbnail, quality: 'Image', direct: true });
  }
  formats.push({
    label: 'Open Source Page',
    url: targetUrl,
    quality: platform,
    direct: false,
  });

  return jsonResponse({
    ok: true,
    platform,
    url: targetUrl,
    title: title || `${platform} Media Link`,
    author: author || parsedUrl.hostname,
    description: description.slice(0, 180),
    thumbnail,
    directUrl: videoUrl || thumbnail || '',
    mediaType: videoUrl ? 'video' : thumbnail ? 'image' : 'link',
    note: videoUrl
      ? 'Direct public stream extracted and ready to save.'
      : `${platform} protects direct video streams behind platform DRM/session tokens; metadata & thumbnail were extracted cleanly.`,
    formats,
  });
}

// ---------------------------------------------------------------------------
// 4. EXISTING AI PROXY ROUTES (Image, Audio TTS, Chat with Circuit Breaker)
// ---------------------------------------------------------------------------
async function handleImageGeneration(request, env) {
  let body = {};
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ error: 'Invalid JSON body' }, 400);
  }

  const prompt = String(body.prompt || '').trim();
  if (!prompt) return jsonResponse({ error: 'Missing required field: prompt' }, 400);

  const errors = [];

  if (env.AI && typeof env.AI.run === 'function') {
    const models = [env.CF_IMAGE_MODEL, '@cf/black-forest-labs/flux-1-schnell'].filter(Boolean);
    for (const model of models) {
      try {
        const result = await env.AI.run(model, { prompt, steps: 4 });
        let b64 = null;
        if (result && typeof result.image === 'string') {
          b64 = result.image;
        } else if (result instanceof ReadableStream || result instanceof ArrayBuffer || ArrayBuffer.isView(result)) {
          const bytes = result instanceof ReadableStream
            ? new Uint8Array(await new Response(result).arrayBuffer())
            : result instanceof ArrayBuffer
              ? new Uint8Array(result)
              : new Uint8Array(result.buffer, result.byteOffset, result.byteLength);
          b64 = bytesToBase64(bytes);
        }
        if (b64) {
          return jsonResponse(
            { created: Math.floor(Date.now() / 1000), model, data: [{ b64_json: b64 }] },
            200,
            { 'X-Claus-Provider': `cloudflare-workers-ai:${model}` }
          );
        }
        errors.push(`workers-ai(${model}): empty payload`);
      } catch (err) {
        errors.push(`workers-ai(${model}): ${err?.message || 'failed'}`);
      }
    }
  }

  const customImageKey = env.IMAGE_API_KEY || env.OPENAI_API_KEY;
  if (customImageKey) {
    try {
      const imageUrl = env.IMAGE_API_URL || 'https://api.openai.com/v1/images/generations';
      const imageModel = env.IMAGE_MODEL || body.model || 'gpt-image-1';
      const res = await fetch(imageUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${customImageKey}` },
        body: JSON.stringify({ model: imageModel, prompt, size: body.size || '1024x1024', n: 1 }),
      });
      if (res.ok) {
        const data = await res.json();
        return jsonResponse({ ...data, _prismara_provider: 'image-api' }, 200, { 'X-Claus-Provider': 'image-api' });
      }
      errors.push(`image-api: HTTP ${res.status}`);
    } catch (err) {
      errors.push(`image-api: ${err?.message || 'network error'}`);
    }
  }

  if (env.TOGETHER_API_KEY) {
    try {
      const res = await fetch('https://api.together.xyz/v1/images/generations', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${env.TOGETHER_API_KEY}` },
        body: JSON.stringify({
          model: env.TOGETHER_IMAGE_MODEL || 'black-forest-labs/FLUX.1-schnell-Free',
          prompt,
          width: 1024,
          height: 1024,
          steps: 4,
          n: 1,
          response_format: 'b64_json',
        }),
      });
      if (res.ok) {
        const data = await res.json();
        return jsonResponse({ ...data, _prismara_provider: 'together-flux' }, 200, { 'X-Claus-Provider': 'together-flux' });
      }
      errors.push(`together: HTTP ${res.status}`);
    } catch (err) {
      errors.push(`together: ${err?.message || 'network error'}`);
    }
  }

  return jsonResponse({ error: 'All image providers unavailable.', diagnostics: errors }, 503);
}

async function handleAudioSpeech(request, env) {
  let body = {};
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ error: 'Invalid JSON body' }, 400);
  }
  const text = String(body.input || body.text || '').trim().slice(0, 1500);
  if (!text) return jsonResponse({ error: 'Missing required field: input (text)' }, 400);

  if (env.AI && typeof env.AI.run === 'function') {
    try {
      const ttsModel = env.CF_TTS_MODEL || '@cf/deepgram/aura-2-en';
      const result = await env.AI.run(ttsModel, { text });
      const bytes = result instanceof ReadableStream
        ? new Uint8Array(await new Response(result).arrayBuffer())
        : result instanceof ArrayBuffer
          ? new Uint8Array(result)
          : ArrayBuffer.isView(result)
            ? new Uint8Array(result.buffer, result.byteOffset, result.byteLength)
            : null;
      if (bytes && bytes.length > 0) {
        if (body.format === 'json') {
          return jsonResponse(
            { model: ttsModel, mimeType: 'audio/mpeg', b64_audio: bytesToBase64(bytes) },
            200,
            { 'X-Claus-Provider': 'cloudflare-deepgram-aura2' }
          );
        }
        return new Response(bytes, {
          status: 200,
          headers: {
            ...CORS_HEADERS,
            'Content-Type': 'audio/mpeg',
            'X-Claus-Provider': 'cloudflare-deepgram-aura2',
          },
        });
      }
    } catch (err) {
      return jsonResponse({ error: `TTS failed: ${err?.message || 'unknown'}` }, 503);
    }
  }

  return jsonResponse({ error: 'Workers AI binding "AI" not configured for TTS.' }, 503);
}


// ============================================================================
// v28.1.0: Real-Time Web Grounding (Zero-Key Default) + Task-Mode Router
// ============================================================================
function detectTaskMode(messages, explicitMode) {
  if (explicitMode && ['coding', 'reasoning', 'voice', 'general'].includes(String(explicitMode).toLowerCase())) {
    return String(explicitMode).toLowerCase();
  }
  const lastUser = [...messages].reverse().find((m) => m && m.role === 'user');
  const text = String(lastUser?.content || '').toLowerCase();
  if (!text) return 'general';
  if (/\b(code|bug|debug|refactor|typescript|javascript|python|java|kotlin|react|vite|gradle|sql|regex|api|function|class|compile|error|stacktrace|dockerfile|html|css|component|endpoint|algorithm)\b/.test(text) || /```/.test(text)) {
    return 'coding';
  }
  if (/\b(compare|trade-?off|analyze|analyse|strategy|plan|prove|derive|evaluate|why does|step[- ]by[- ]step|pros and cons|architecture|decision|calculate|forecast)\b/.test(text) || text.length > 260) {
    return 'reasoning';
  }
  return 'general';
}

function shouldGroundQuery(text, body) {
  if (body?.web_grounding === false || body?.grounding === false) return false;
  if (body?.voice === true || String(body?.mode || '').toLowerCase() === 'voice') {
    return Boolean(body?.web_grounding === true);
  }
  const q = String(text || '').trim();
  if (q.length < 8) return false;
  if (/^(hi|hello|hey|thanks|thank you|ok|okay|yes|no|bye|good (morning|evening|night))\b[.!?\s]*$/i.test(q)) {
    return false;
  }
  return true;
}

async function fetchLiveWebContext(rawQuery, env) {
  const q = String(rawQuery || '').trim().slice(0, 220);
  if (!q) return { sources: [], contextBlock: '' };
  const sources = [];
  const timeoutCtrl = () => {
    const c = new AbortController();
    const t = setTimeout(() => c.abort(), 3500);
    return { signal: c.signal, done: () => clearTimeout(t) };
  };

  // Optional premium Tavily search when Admin configures TAVILY_API_KEY
  if (env.TAVILY_API_KEY) {
    const tc = timeoutCtrl();
    try {
      const r = await fetch('https://api.tavily.com/search', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ api_key: env.TAVILY_API_KEY, query: q, max_results: 4, search_depth: 'basic' }),
        signal: tc.signal,
      });
      if (r.ok) {
        const d = await r.json();
        for (const it of (d?.results || []).slice(0, 4)) {
          if (it?.url && it?.content) {
            sources.push({ title: String(it.title || it.url), url: String(it.url), snippet: String(it.content).slice(0, 280), provider: 'tavily' });
          }
        }
      }
    } catch { /* fallback to zero-key sources */ } finally { tc.done(); }
  }

  // Zero-key parallel grounding: DuckDuckGo Instant Answer + Wikipedia Search
  if (sources.length < 3) {
    const ddgPromise = (async () => {
      const tc = timeoutCtrl();
      try {
        const u = `https://api.duckduckgo.com/?q=${encodeURIComponent(q)}&format=json&no_html=1&skip_disambig=1`;
        const r = await fetch(u, { signal: tc.signal, headers: { 'User-Agent': 'DhanvikaAI-Proxy/28.1' } });
        if (!r.ok) return [];
        const d = await r.json();
        const out = [];
        if (d?.AbstractText && d?.AbstractURL) {
          out.push({ title: String(d.Heading || q), url: String(d.AbstractURL), snippet: String(d.AbstractText).slice(0, 280), provider: 'ddg' });
        }
        for (const rel of (d?.RelatedTopics || []).slice(0, 3)) {
          if (rel?.Text && rel?.FirstURL) {
            out.push({ title: String(rel.Text).slice(0, 72), url: String(rel.FirstURL), snippet: String(rel.Text).slice(0, 240), provider: 'ddg' });
          }
        }
        return out;
      } catch { return []; } finally { tc.done(); }
    })();

    const wikiPromise = (async () => {
      const tc = timeoutCtrl();
      try {
        const u = `https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch=${encodeURIComponent(q)}&utf8=1&format=json&srlimit=3`;
        const r = await fetch(u, { signal: tc.signal, headers: { 'User-Agent': 'DhanvikaAI-Proxy/28.1' } });
        if (!r.ok) return [];
        const d = await r.json();
        return (d?.query?.search || []).slice(0, 3).map((it) => ({
          title: String(it.title || ''),
          url: `https://en.wikipedia.org/wiki/${encodeURIComponent(String(it.title || '').replace(/\s+/g, '_'))}`,
          snippet: String(it.snippet || '').replace(/<[^>]+>/g, '').slice(0, 260),
          provider: 'wikipedia',
        }));
      } catch { return []; } finally { tc.done(); }
    })();

    const [ddg, wiki] = await Promise.all([ddgPromise, wikiPromise]);
    const seen = new Set(sources.map((s) => s.url));
    for (const s of [...ddg, ...wiki]) {
      if (s.url && !seen.has(s.url) && sources.length < 4) {
        seen.add(s.url);
        sources.push(s);
      }
    }
  }

  if (sources.length === 0) return { sources: [], contextBlock: '' };
  const lines = sources.map((s, i) => `[${i + 1}] ${s.title} (${s.url}): ${s.snippet}`);
  return {
    sources,
    contextBlock: `Live web grounding snippets (cite inline as [1], [2], etc. when relevant; do not invent URLs):\n${lines.join('\n')}`,
  };
}

function buildModeSystemPrompt(mode, groundingBlock) {
  const modePrompt =
    mode === 'coding'
      ? 'You are in long-horizon coding mode. Plan architecture cleanly before writing code, cover edge cases, avoid placeholders, and return complete runnable code with brief verification steps.'
      : mode === 'reasoning'
        ? 'You are in deep multi-step reasoning mode. Break complex problems into clear logical steps, verify assumptions and calculations, weigh key trade-offs, and conclude with a concise grounded recommendation.'
        : mode === 'voice'
          ? 'You are in real-time voice conversation mode. Reply naturally in 2 to 4 crisp spoken sentences with zero markdown tables, zero code blocks, and no URLs.'
          : 'Answer accurately, concisely, and directly.';
  return groundingBlock ? `${modePrompt}\n\n${groundingBlock}` : modePrompt;
}

async function handleChatCompletions(request, env) {
  let body = {};
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ error: 'Invalid JSON body' }, 400);
  }

  const rawMessages = Array.isArray(body.messages) ? body.messages : [];
  const taskMode = detectTaskMode(rawMessages, body.mode || (body.voice ? 'voice' : undefined));
  const lastUserMsg = [...rawMessages].reverse().find((m) => m && m.role === 'user');
  const grounding = shouldGroundQuery(lastUserMsg?.content, body)
    ? await fetchLiveWebContext(lastUserMsg?.content, env)
    : { sources: [], contextBlock: '' };
  const systemAddon = buildModeSystemPrompt(taskMode, grounding.contextBlock);
  const messages = [{ role: 'system', content: systemAddon }, ...rawMessages];
  const maxTokens = body.max_tokens || (taskMode === 'coding' ? 4096 : taskMode === 'reasoning' ? 3072 : taskMode === 'voice' ? 280 : 1800);
  const providerGroups = [
    env.GROQ_API_KEY && {
      name: 'groq',
      url: 'https://api.groq.com/openai/v1/chat/completions',
      key: env.GROQ_API_KEY,
      models: [body.model, ...(taskMode === 'coding' || taskMode === 'reasoning' ? ['openai/gpt-oss-120b', 'openai/gpt-oss-20b'] : ['openai/gpt-oss-20b', 'openai/gpt-oss-120b']), 'llama-3.1-8b-instant'].filter(Boolean),
    },
    env.GEMINI_API_KEY && {
      name: 'gemini',
      url: 'https://generativelanguage.googleapis.com/v1beta/openai/chat/completions',
      key: env.GEMINI_API_KEY,
      models: [body.model, 'gemini-4-hydrogen', 'gemini-3.5-flash-lite', 'gemini-3.8-flash'].filter(Boolean),
    },
    env.OPENROUTER_API_KEY && {
      name: 'openrouter',
      url: 'https://openrouter.ai/api/v1/chat/completions',
      key: env.OPENROUTER_API_KEY,
      models: [body.model, 'meta-llama/llama-3.3-70b-instruct:free'].filter(Boolean),
    },
    env.CEREBRAS_API_KEY && {
      name: 'cerebras',
      url: 'https://api.cerebras.ai/v1/chat/completions',
      key: env.CEREBRAS_API_KEY,
      models: [body.model, 'llama3.1-8b'].filter(Boolean),
    },
    env.MISTRAL_API_KEY && {
      name: 'mistral',
      url: 'https://api.mistral.ai/v1/chat/completions',
      key: env.MISTRAL_API_KEY,
      models: [body.model, 'mistral-small-latest'].filter(Boolean),
    },
  ].filter(Boolean);

  const errors = [];

  for (const p of providerGroups) {
    if (isCoolingDown(p.name)) continue;
    const tried = new Set();
    for (const model of p.models) {
      if (tried.has(model)) continue;
      tried.add(model);
      try {
        const res = await fetch(p.url, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${p.key}` },
          body: JSON.stringify({ model, messages, max_tokens: maxTokens }),
        });
        if (res.ok) {
          const data = await res.json();
          if (data?.choices?.[0]?.message?.content) {
            return jsonResponse(
              { ...data, _prismara_provider: p.name, _prismara_mode: taskMode, grounding: { enabled: grounding.sources.length > 0, sources: grounding.sources } },
              200,
              { 'X-Claus-Provider': `${p.name}:${model}`, 'X-Claus-Mode': taskMode, 'X-Claus-Grounding': String(grounding.sources.length) }
            );
          }
          errors.push(`${p.name}(${model}): empty content`);
          continue;
        }
        errors.push(`${p.name}(${model}): HTTP ${res.status}`);
        if (res.status === 401 || res.status === 402 || res.status === 403) {
          markCooldown(p.name, res.status);
          break;
        }
      } catch (err) {
        errors.push(`${p.name}(${model}): ${err?.message || 'network error'}`);
        break;
      }
    }
  }

  if (env.AI && typeof env.AI.run === 'function') {
    const cfModels = [env.CF_CHAT_MODEL, ...WORKERS_AI_CHAT_MODELS].filter(Boolean);
    for (const cfModel of cfModels) {
      try {
        const cfRes = await env.AI.run(cfModel, { messages });
        const text =
          cfRes?.response ||
          cfRes?.choices?.[0]?.message?.content ||
          (typeof cfRes === 'string' ? cfRes : '');
        if (text && String(text).trim()) {
          return jsonResponse(
            {
              model: cfModel,
              _prismara_provider: 'cloudflare-workers-ai', _prismara_mode: taskMode, grounding: { enabled: grounding.sources.length > 0, sources: grounding.sources },
              choices: [{ index: 0, message: { role: 'assistant', content: String(text).trim() } }],
            },
            200,
            { 'X-Claus-Provider': `cloudflare-workers-ai:${cfModel}` }
          );
        }
        errors.push(`workers-ai(${cfModel}): empty response`);
      } catch (err) {
        errors.push(`workers-ai(${cfModel}): ${err?.message || 'failed'}`);
      }
    }
  }

  return jsonResponse(
    { error: 'All chat providers failed or are rate-limited.', diagnostics: errors },
    503
  );
}

export default {
  async fetch(request, env) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';

    if (request.method === 'GET' && (path === '/' || path === '/health')) {
      return jsonResponse({
        ok: true,
        service: 'claus-ai-proxy',
        version: '28.1.0',
        capabilities: {
          webGroundingDefault: true,
          tavilyConfigured: Boolean(env.TAVILY_API_KEY),
          taskModes: ['general', 'coding', 'reasoning', 'voice'],
          realTimeVoiceTts: Boolean(env.AI),
        },
        routes: [
          '/health',
          '/models/:file',
          '/v1/chat/completions',
          '/v1/images/generations',
          '/v1/audio/speech',
          '/v1/media/resolve',
          '/auth/google',
          '/auth/google/callback',
          '/auth/send-otp',
          '/auth/verify-otp',
        ],
        authProviders: {
          googleOAuthReady: Boolean(env.GOOGLE_CLIENT_SECRET),
          googleClientIdConfigured: Boolean(env.GOOGLE_CLIENT_ID || DEFAULT_GOOGLE_CLIENT_ID),
          brevoEmailOtpReady: Boolean(env.BREVO_API_KEY),
          otpFromEmailConfigured: Boolean(env.OTP_FROM_EMAIL || DEFAULT_OTP_FROM_EMAIL),
        },
        chatProviders: {
          groq: Boolean(env.GROQ_API_KEY),
          gemini: Boolean(env.GEMINI_API_KEY),
          mistral: Boolean(env.MISTRAL_API_KEY),
          openrouter: Boolean(env.OPENROUTER_API_KEY),
          cerebras: Boolean(env.CEREBRAS_API_KEY),
          workersAiFallback: Boolean(env.AI),
          activeOrder: ['groq', 'gemini', 'openrouter', 'cerebras', 'workersAi', 'mistral(last)'],
          cooldownActive: Array.from(providerCooldownUntil.entries()).filter(([, u]) => Date.now() < u).map(([n]) => n),
        },
        imageProviders: {
          workersAiFlux: Boolean(env.AI),
          imageOrOpenAiKey: Boolean(env.IMAGE_API_KEY || env.OPENAI_API_KEY),
          togetherKey: Boolean(env.TOGETHER_API_KEY),
        },
        audioProviders: {
          workersAiAura2Tts: Boolean(env.AI),
        },
      });
    }

    if (request.method === 'GET' && path === '/auth/google') {
      return handleGoogleAuthStart(request, env);
    }
    if (request.method === 'GET' && path === '/auth/google/callback') {
      return handleGoogleAuthCallback(request, env);
    }
    if (request.method === 'POST' && path === '/auth/send-otp') {
      return handleSendOtp(request, env);
    }
    if (request.method === 'POST' && path === '/auth/verify-otp') {
      return handleVerifyOtp(request, env);
    }

    if (request.method === 'POST' && path === '/v1/media/resolve') {
      return handleMediaResolve(request);
    }

    if (request.method === 'GET' && url.pathname.startsWith('/models/')) {
      const key = decodeURIComponent(url.pathname.slice('/models/'.length));
      if (!key || key.includes('..')) return jsonResponse({ error: 'Invalid model key' }, 400);

      if (env.MODEL_R2) {
        const obj = await env.MODEL_R2.get(key);
        if (obj) {
          return new Response(obj.body, {
            status: 200,
            headers: {
              ...CORS_HEADERS,
              'Content-Type': 'application/octet-stream',
              'Cache-Control': 'public, max-age=86400',
            },
          });
        }
      }

      const upstreamUrl = env.MODEL_MIRROR_URL || MODEL_MIRRORS[key];
      if (!upstreamUrl) return jsonResponse({ error: `Unknown model: ${key}` }, 404);

      const upstreamHeaders = new Headers();
      const range = request.headers.get('Range');
      if (range) upstreamHeaders.set('Range', range);

      const upstream = await fetch(upstreamUrl, { method: 'GET', headers: upstreamHeaders, redirect: 'follow' });
      const responseHeaders = new Headers(CORS_HEADERS);
      for (const h of ['content-type', 'content-length', 'content-range', 'accept-ranges', 'etag']) {
        const v = upstream.headers.get(h);
        if (v) responseHeaders.set(h, v);
      }
      if (!responseHeaders.has('content-type')) responseHeaders.set('content-type', 'application/octet-stream');
      responseHeaders.set('Cache-Control', 'public, max-age=86400');

      return new Response(upstream.body, { status: upstream.status, headers: responseHeaders });
    }

    if (request.method === 'POST' && (path === '/v1/images/generations' || path === '/images/generations')) {
      return handleImageGeneration(request, env);
    }

    if (request.method === 'POST' && (path === '/v1/audio/speech' || path === '/audio/speech')) {
      return handleAudioSpeech(request, env);
    }

    if (request.method === 'POST' && (path === '/v1/chat/completions' || path === '/chat/completions')) {
      return handleChatCompletions(request, env);
    }

    return jsonResponse(
      {
        error: `Route not found: ${request.method} ${url.pathname}`,
        routes: [
          '/health',
          '/models/:file',
          '/v1/chat/completions',
          '/v1/images/generations',
          '/v1/audio/speech',
          '/v1/media/resolve',
          '/auth/google',
          '/auth/google/callback',
          '/auth/send-otp',
          '/auth/verify-otp',
        ],
      },
      404
    );
  },
};
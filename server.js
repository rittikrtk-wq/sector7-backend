// ════════════════════════════════════════════════
//  Sector 7 — Backend Auth Server
//  Handles: Discord OAuth, member verification,
//           Supabase profile save/load
// ════════════════════════════════════════════════

require('dotenv').config();
const crypto     = require('crypto');
const express    = require('express');
const session    = require('express-session');
const fetch      = require('node-fetch');
const cors       = require('cors');
const { createClient } = require('@supabase/supabase-js');

// Stop at boot with a clear message instead of failing silently at login
const REQUIRED_ENV = [
  'DISCORD_CLIENT_ID', 'DISCORD_CLIENT_SECRET', 'DISCORD_REDIRECT_URI',
  'FRONTEND_URL', 'SESSION_SECRET', 'SUPABASE_URL', 'SUPABASE_SERVICE_KEY'
];
const missingEnv = REQUIRED_ENV.filter(name => !process.env[name]);
if (missingEnv.length) {
  console.error('Missing environment variables:', missingEnv.join(', '));
  process.exit(1);
}

const app = express();
// The host terminates HTTPS at a proxy. Without this, express-session sees
// plain HTTP and never sends the secure login cookie.
app.set('trust proxy', 1);
app.use(express.json());

// ── CORS ─────────────────────────────────────────
app.use(cors({
  origin: [
    process.env.FRONTEND_URL,
    'https://sector7calc.netlify.app'
  ],
  credentials: true,
  methods: ['GET', 'POST', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));

// ── SESSION ───────────────────────────────────────
app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    secure: true,
    httpOnly: true,
    sameSite: 'none',        // Required for cross-domain cookies
    maxAge: 7 * 24 * 60 * 60 * 1000
  }
}));

// ── SUPABASE ──────────────────────────────────────
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_KEY
);

// ── DISCORD CONSTANTS ─────────────────────────────
const DISCORD_CLIENT_ID     = process.env.DISCORD_CLIENT_ID;
const DISCORD_CLIENT_SECRET = process.env.DISCORD_CLIENT_SECRET;
const DISCORD_REDIRECT_URI  = process.env.DISCORD_REDIRECT_URI;
const SECTOR7_SERVER_ID     = process.env.SECTOR7_SERVER_ID;
const PROJECT7_SERVER_ID    = process.env.PROJECT7_SERVER_ID;

const DISCORD_API           = 'https://discord.com/api/v10';
const DISCORD_AUTH_URL      = 'https://discord.com/oauth2/authorize';
const DISCORD_TOKEN_URL     = 'https://discord.com/api/oauth2/token';

// ════════════════════════════════════════════════
//  ROUTES
// ════════════════════════════════════════════════

// ── Health check ─────────────────────────────────
app.get('/', (req, res) => {
  res.json({ status: 'Sector 7 backend running' });
});

// ── Step 1: Redirect user to Discord login ────────
// Frontend calls this when user clicks "Login with Discord"
app.get('/auth/discord', (req, res) => {
  // Random value checked in the callback, so nobody can forge a login
  const state = crypto.randomBytes(16).toString('hex');
  req.session.oauthState = state;

  const params = new URLSearchParams({
    client_id:     DISCORD_CLIENT_ID,
    redirect_uri:  DISCORD_REDIRECT_URI,
    response_type: 'code',
    scope:         'identify guilds',   // identify = who they are, guilds = what servers they're in
    state,
  });
  req.session.save(err => {
    if (err) {
      console.error('Session save failed:', err);
      return res.redirect(`${process.env.FRONTEND_URL}?auth=error`);
    }
    res.redirect(`${DISCORD_AUTH_URL}?${params}`);
  });
});

// ── Step 2: Discord sends user back here with a code
app.get('/auth/callback', async (req, res) => {
  const { code, state } = req.query;

  if (!code || !state || state !== req.session.oauthState) {
    console.error('Login callback rejected: missing code or state mismatch');
    return res.redirect(`${process.env.FRONTEND_URL}?auth=error`);
  }

  try {
    // Exchange the code for an access token
    const tokenRes = await fetch(DISCORD_TOKEN_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id:     DISCORD_CLIENT_ID,
        client_secret: DISCORD_CLIENT_SECRET,
        grant_type:    'authorization_code',
        code,
        redirect_uri:  DISCORD_REDIRECT_URI,
      })
    });

    const tokenData = await tokenRes.json();

    if (!tokenData.access_token) {
      console.error('Token exchange failed:', tokenData);
      return res.redirect(`${process.env.FRONTEND_URL}?auth=error`);
    }

    // Get the user's Discord profile
    const userRes = await fetch(`${DISCORD_API}/users/@me`, {
      headers: { Authorization: `Bearer ${tokenData.access_token}` }
    });
    if (!userRes.ok) throw new Error(`Discord user fetch failed: ${userRes.status}`);
    const discordUser = await userRes.json();

    // Get all servers the user is in
    const guildsRes = await fetch(`${DISCORD_API}/users/@me/guilds`, {
      headers: { Authorization: `Bearer ${tokenData.access_token}` }
    });
    // A Discord outage or rate limit is an error, not "you are not a member"
    if (!guildsRes.ok) throw new Error(`Discord guilds fetch failed: ${guildsRes.status}`);
    const guilds = await guildsRes.json();

    // Access granted if user is in ANY ONE of the three servers
    const guildIds = guilds.map(g => g.id);
    const inSector7  = guildIds.includes(process.env.SECTOR7_SERVER_ID);
    const inProject7 = guildIds.includes(process.env.PROJECT7_SERVER_ID);
    const inServer3  = guildIds.includes('1498774346670276690');
    const isMember   = inSector7 || inProject7 || inServer3;

    if (!isMember) {
      const missing = !inSector7 && !inProject7 ? 'both'
        : !inSector7 ? 'sector7'
        : 'project7';
      return res.redirect(`${process.env.FRONTEND_URL}?auth=rejected&missing=${missing}`);
    }

    // They are a member — start a fresh session and save them to it
    await new Promise((resolve, reject) =>
      req.session.regenerate(err => (err ? reject(err) : resolve())));
    req.session.user = {
      id:            discordUser.id,
      username:      discordUser.username,
      discriminator: discordUser.discriminator,
      avatar:        discordUser.avatar,
    };

    // Create or update their profile in Supabase
    const { error: upsertError } = await supabase.from('members').upsert({
      discord_id:  discordUser.id,
      username:    discordUser.username,
      avatar:      discordUser.avatar,
      last_login:  new Date().toISOString(),
    }, { onConflict: 'discord_id' });
    if (upsertError) console.error('Member upsert failed:', upsertError);

    // Make sure the session is stored before the browser moves on
    await new Promise((resolve, reject) =>
      req.session.save(err => (err ? reject(err) : resolve())));

    // Pass user data directly in URL so frontend doesn't need a cookie check
    const userParam = encodeURIComponent(JSON.stringify({
      id:       discordUser.id,
      username: discordUser.username,
      avatar:   discordUser.avatar,
    }));

    res.redirect(`${process.env.FRONTEND_URL}?auth=success&user=${userParam}`);

  } catch (err) {
    console.error('Auth error:', err);
    res.redirect(`${process.env.FRONTEND_URL}?auth=error`);
  }
});

// ── Step 3: Frontend checks if user is logged in ──
app.get('/auth/me', (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ loggedIn: false });
  }
  res.json({ loggedIn: true, user: req.session.user });
});

// ── Logout ────────────────────────────────────────
app.post('/auth/logout', (req, res) => {
  req.session.destroy(err => {
    if (err) {
      console.error('Logout failed:', err);
      return res.status(500).json({ error: 'Logout failed' });
    }
    res.clearCookie('connect.sid', { httpOnly: true, secure: true, sameSite: 'none' });
    res.json({ success: true });
  });
});

// ════════════════════════════════════════════════
//  PROFILE ROUTES (save/load member dashboard data)
// ════════════════════════════════════════════════

// Middleware: require login for all /profile routes
function requireAuth(req, res, next) {
  if (!req.session.user) {
    return res.status(401).json({ error: 'Not authenticated' });
  }
  next();
}

// ── Load profile ──────────────────────────────────
app.get('/profile', requireAuth, async (req, res) => {
  const { data, error } = await supabase
    .from('members')
    .select('*')
    .eq('discord_id', req.session.user.id)
    .single();

  if (error) return res.status(500).json({ error: error.message });
  res.json(data);
});

// ── Save dashboard data ───────────────────────────
app.post('/profile/save', requireAuth, async (req, res) => {
  const { dashboard_data } = req.body;

  const { error } = await supabase
    .from('members')
    .update({
      dashboard_data,
      updated_at: new Date().toISOString()
    })
    .eq('discord_id', req.session.user.id);

  if (error) return res.status(500).json({ error: error.message });
  res.json({ success: true });
});

// ── Save monthly check-in ─────────────────────────
app.post('/profile/checkin', requireAuth, async (req, res) => {
  const { score, net_worth, notes } = req.body;

  const { error } = await supabase
    .from('checkins')
    .insert({
      discord_id: req.session.user.id,
      score,
      net_worth,
      notes,
      created_at: new Date().toISOString()
    });

  if (error) return res.status(500).json({ error: error.message });
  res.json({ success: true });
});

// ── Load check-in history ─────────────────────────
app.get('/profile/checkins', requireAuth, async (req, res) => {
  const { data, error } = await supabase
    .from('checkins')
    .select('*')
    .eq('discord_id', req.session.user.id)
    .order('created_at', { ascending: false })
    .limit(24);

  if (error) return res.status(500).json({ error: error.message });
  res.json(data);
});

// ════════════════════════════════════════════════
//  START
// ════════════════════════════════════════════════
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Sector 7 backend running on port ${PORT}`);
});

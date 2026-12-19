// =====================================================================
// KhanaSanchaya — Full Backend API + Static Frontend Server (Node.js)
// =====================================================================
// Quick Start:
//   1. npm init -y
//   2. npm install express cors dotenv @supabase/supabase-js
//   3. Create a .env file in the same folder:
//        SUPABASE_URL=https://your-project.supabase.co
//        SUPABASE_ANON_KEY=your-anon-key
//        PORT=3000
//   4. Put index.html and server.js in the same folder
//   5. Run: node server.js
//   6. Open: http://localhost:3000
// =====================================================================

require('dotenv').config();
const path = require('path');
const express = require('express');
const cors = require('cors');
const { createClient } = require('@supabase/supabase-js');

const app = express();
const PORT = process.env.PORT || 3000;

const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_ANON_KEY = process.env.SUPABASE_ANON_KEY;

if (!SUPABASE_URL || !SUPABASE_ANON_KEY) {
  console.error('❌ Missing SUPABASE_URL or SUPABASE_ANON_KEY in .env file!');
  process.exit(1);
}

// Base client for public reads & auth sign-in/sign-up
const supabase = createClient(SUPABASE_URL, SUPABASE_ANON_KEY);

// Create a per-request Supabase client scoped to the logged-in user's JWT
// so PostgreSQL Row Level Security (RLS) enforces permissions accurately.
function createAuthClient(token) {
  return createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
    global: {
      headers: { Authorization: `Bearer ${token}` }
    }
  });
}

app.use(cors());
app.use(express.json());
app.use(express.static(__dirname));

// Auth Middleware
async function requireAuth(req, res, next) {
  try {
    const authHeader = req.headers.authorization || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;
    if (!token) {
      return res.status(401).json({ error: 'Authentication required. Please log in.' });
    }

    const { data: { user }, error } = await supabase.auth.getUser(token);
    if (error || !user) {
      return res.status(401).json({ error: 'Invalid or expired session. Please log in again.' });
    }

    const db = createAuthClient(token);
    const { data: profile } = await db
      .from('profiles')
      .select('id, full_name, role, email')
      .eq('id', user.id)
      .maybeSingle();

    req.user = {
      id: user.id,
      email: user.email,
      full_name: profile?.full_name || user.user_metadata?.full_name || user.email.split('@')[0],
      role: profile?.role || user.user_metadata?.role || 'community'
    };
    req.token = token;
    req.db = db;
    next();
  } catch (err) {
    console.error('Auth error:', err);
    res.status(401).json({ error: 'Unauthorized request.' });
  }
}

// ---------------------------------------------------------------------
// Health Check
// ---------------------------------------------------------------------
app.get('/api/health', (_req, res) => {
  res.json({ status: 'ok', service: 'KhanaSanchaya API' });
});

// ---------------------------------------------------------------------
// AUTH ROUTES
// ---------------------------------------------------------------------

// POST /api/auth/signup
app.post('/api/auth/signup', async (req, res) => {
  try {
    const { full_name, email, password, role } = req.body;
    if (!full_name || !email || !password) {
      return res.status(400).json({ error: 'Full name, email, and password are required.' });
    }
    if (password.length < 6) {
      return res.status(400).json({ error: 'Password must be at least 6 characters.' });
    }
    const safeRole = role === 'vendor' ? 'vendor' : 'community';

    const { data, error } = await supabase.auth.signUp({
      email: email.trim().toLowerCase(),
      password,
      options: {
        data: {
          full_name: full_name.trim(),
          role: safeRole
        }
      }
    });

    if (error) {
      return res.status(400).json({ error: error.message });
    }

    if (!data.session) {
      return res.status(201).json({
        needs_email_confirmation: true,
        message: 'Account created! Please check your email to confirm, or disable Confirm Email in Supabase Auth settings for instant hackathon login.'
      });
    }

    // Ensure profile row exists
    const authDb = createAuthClient(data.session.access_token);
    await authDb.from('profiles').upsert({
      id: data.user.id,
      email: data.user.email,
      full_name: full_name.trim(),
      role: safeRole
    });

    res.status(201).json({
      token: data.session.access_token,
      user: {
        id: data.user.id,
        email: data.user.email,
        full_name: full_name.trim(),
        role: safeRole
      }
    });
  } catch (err) {
    console.error('Signup error:', err);
    res.status(500).json({ error: 'Failed to create account.' });
  }
});

// POST /api/auth/login
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required.' });
    }

    const { data, error } = await supabase.auth.signInWithPassword({
      email: email.trim().toLowerCase(),
      password
    });

    if (error || !data.session) {
      return res.status(401).json({ error: error?.message || 'Invalid email or password.' });
    }

    const authDb = createAuthClient(data.session.access_token);
    const { data: profile } = await authDb
      .from('profiles')
      .select('full_name, role')
      .eq('id', data.user.id)
      .maybeSingle();

    res.json({
      token: data.session.access_token,
      user: {
        id: data.user.id,
        email: data.user.email,
        full_name: profile?.full_name || data.user.user_metadata?.full_name || data.user.email.split('@')[0],
        role: profile?.role || data.user.user_metadata?.role || 'community'
      }
    });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ error: 'Failed to log in.' });
  }
});

// GET /api/auth/me
app.get('/api/auth/me', requireAuth, (req, res) => {
  res.json({ user: req.user });
});

// POST /api/auth/logout
app.post('/api/auth/logout', (_req, res) => {
  res.json({ success: true });
});

// ---------------------------------------------------------------------
// LISTINGS ROUTES
// ---------------------------------------------------------------------

// GET /api/listings — List all active/recent surplus meals
app.get('/api/listings', async (req, res) => {
  try {
    const { filter, search, sort } = req.query;
    let query = supabase
      .from('listings')
      .select('id, vendor_id, vendor_name, food_name, description, quantity, initial_quantity, original_price, discounted_price, is_vegetarian, location, lat, lng, pickup_window, expires_at, status, created_at');

    if (filter === 'free') query = query.eq('discounted_price', 0);
    if (filter === 'veg') query = query.eq('is_vegetarian', true);
    if (filter === 'budget') query = query.lte('discounted_price', 150);
    if (search && search.trim()) {
      const s = search.trim();
      query = query.or(`food_name.ilike.%${s}%,vendor_name.ilike.%${s}%,location.ilike.%${s}%`);
    }

    if (sort === 'price') {
      query = query.order('discounted_price', { ascending: true });
    } else if (sort === 'qty') {
      query = query.order('quantity', { ascending: false });
    } else {
      query = query.order('expires_at', { ascending: true });
    }

    const { data, error } = await query;
    if (error) throw error;
    res.json({ listings: data || [] });
  } catch (err) {
    console.error('GET /api/listings error:', err);
    res.status(500).json({ error: err.message });
  }
});

// POST /api/listings — Create new surplus meal (Protected)
app.post('/api/listings', requireAuth, async (req, res) => {
  try {
    const {
      vendor_name,
      food_name,
      description,
      quantity,
      original_price,
      discounted_price,
      is_vegetarian,
      location,
      lat,
      lng,
      pickup_window,
      expires_in_minutes
    } = req.body;

    if (!food_name || !location || !pickup_window || !quantity) {
      return res.status(400).json({ error: 'Food name, quantity, location, and pickup window are required.' });
    }

    const parsedLat = Number(lat);
    const parsedLng = Number(lng);
    if (!Number.isFinite(parsedLat) || !Number.isFinite(parsedLng)) {
      return res.status(400).json({ error: 'Please pick a valid location on the map.' });
    }

    const qty = Math.max(1, Number(quantity));
    const mins = Math.max(10, Number(expires_in_minutes || 60));
    const expires_at = new Date(Date.now() + mins * 60000).toISOString();

    const { data, error } = await req.db
      .from('listings')
      .insert([{
        vendor_id: req.user.id,
        vendor_name: (vendor_name || req.user.full_name).trim(),
        food_name: food_name.trim(),
        description: (description || '').trim(),
        quantity: qty,
        initial_quantity: qty,
        original_price: Math.max(0, Number(original_price || 0)),
        discounted_price: Math.max(0, Number(discounted_price || 0)),
        is_vegetarian: Boolean(is_vegetarian),
        location: location.trim(),
        lat: parsedLat,
        lng: parsedLng,
        pickup_window: pickup_window.trim(),
        expires_at,
        status: 'available'
      }])
      .select()
      .single();

    if (error) throw error;
    res.status(201).json({ listing: data });
  } catch (err) {
    console.error('POST /api/listings error:', err);
    res.status(500).json({ error: err.message });
  }
});

// POST /api/listings/:id/claim — Atomic one-tap meal reservation (Protected)
app.post('/api/listings/:id/claim', requireAuth, async (req, res) => {
  try {
    const { id } = req.params;
    const { data, error } = await req.db.rpc('claim_meal', {
      p_listing_id: id,
      p_user_id: req.user.id,
      p_claimer_name: req.user.full_name
    });

    if (error) throw error;
    if (!data || !data.success) {
      return res.status(409).json(data || { error: 'Could not claim this meal.' });
    }
    res.json(data);
  } catch (err) {
    console.error('POST /api/listings/:id/claim error:', err);
    res.status(500).json({ error: err.message });
  }
});

// PATCH /api/listings/:id/status — Toggle status (Protected: owner only)
app.patch('/api/listings/:id/status', requireAuth, async (req, res) => {
  try {
    const { id } = req.params;
    const { status } = req.body;
    if (!['available', 'claimed', 'picked_up'].includes(status)) {
      return res.status(400).json({ error: 'Invalid status value.' });
    }

    const { data, error } = await req.db
      .from('listings')
      .update({ status })
      .eq('id', id)
      .eq('vendor_id', req.user.id)
      .select()
      .maybeSingle();

    if (error) throw error;
    if (!data) {
      return res.status(403).json({ error: 'Only the vendor who posted this meal can update its status.' });
    }
    res.json({ listing: data });
  } catch (err) {
    console.error('PATCH /api/listings/:id/status error:', err);
    res.status(500).json({ error: err.message });
  }
});

// Serve index.html for root
app.get('/', (_req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.listen(PORT, () => {
  console.log(`✅ KhanaSanchaya server running at http://localhost:${PORT}`);
});
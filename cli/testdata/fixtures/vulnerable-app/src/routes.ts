// Synthetic vulnerable fixture for Turtle Ant - Defender Phase 2 tests (DO NOT deploy).
import crypto from 'crypto';
import { exec } from 'child_process';
import jwt from 'jsonwebtoken';

export function registerRoutes(app: any, db: any) {
  // Cat #1: Missing object-level ownership check & trusting client role
  app.get('/api/orders/:id', async (req: any, res: any) => {
    const order = await db.orders.findUnique({ where: { id: req.params.id } });
    const role = req.body.isAdmin;
    return res.json({ order, role });
  });

  // Cat #1: Admin route without auth middleware
  app.delete('/api/admin/users/:id', async (req: any, res: any) => {
    return res.json({ deleted: req.params.id });
  });

  // Cat #3: SQLi, DOM XSS sink, Command Injection
  app.get('/api/search', async (req: any, res: any) => {
    const rows = await db.query(`SELECT * FROM items WHERE name = '${req.query.q}'`);
    exec('ls ' + req.query.dir);
    return res.json(rows);
  });

  // Cat #5: Insecure cookie flags, unverified JWT decode, login without rate limit
  app.post('/api/auth/login', async (req: any, res: any) => {
    const claims = jwt.decode(req.headers.authorization);
    res.cookie('sid', 'demo-session', { httpOnly: false, secure: false });
    return res.json(claims);
  });

  // Cat #9: Weak password hash, disabled TLS validation, weak PRNG for reset token
  const weakHash = crypto.createHash('sha1').update('demo').digest('hex');
  const tlsOpts = { rejectUnauthorized: false };
  const resetToken = Math.random().toString(36).slice(2);
  console.log(weakHash, tlsOpts, resetToken);
}

export function renderComment(el: HTMLElement, text: string) {
  el.innerHTML = text;
}

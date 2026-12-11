// Synthetic vulnerable workflow/SSRF/concurrency fixture for Phase 3 tests (DO NOT deploy).
import path from 'path';
import fs from 'fs';

export async function webhookPreview(req: any, res: any) {
  // Cat #6: Unvalidated outbound server-side fetch (SSRF risk)
  const resp = await fetch(req.body.callbackUrl);
  return res.status(200).json({ status: resp.status });
}

export function uploadAvatar(req: any, res: any) {
  // Cat #6: Unsafe file upload using raw client originalname
  const target = path.join('/uploads', req.file.originalname);
  fs.writeFileSync(target, req.file.buffer);
  return res.json({ saved: true });
}

export function denyUnauth(res: any) {
  // Cat #6: 403 denial without structured audit logging
  return res.status(403).json({ error: 'forbidden' });
}

export async function finalizeOrder(req: any, res: any, db: any) {
  // Cat #7: Client-supplied unitPrice/quantity without bounds + client paid flag
  const total = req.body.quantity * req.body.unitPrice;
  if (req.body.paid) {
    await db.orders.create({ total });
  }
  return res.json({ total });
}

export async function redeemPromo(code: string, db: any) {
  // Cat #8: Non-atomic check-then-act on single-use promo code
  const promo = await db.promos.findUnique({ where: { code } });
  if (promo.redeemedCount < promo.maxUses) {
    await db.promos.update({ where: { code }, data: { redeemedCount: promo.redeemedCount + 1 } });
  }
}

export function verifyAccessToken(token: string) {
  // Cat #8: Fail-open catch block in auth verification path
  try {
    if (!token) throw new Error('missing auth token');
    return true;
  } catch (err) { return true; }
}

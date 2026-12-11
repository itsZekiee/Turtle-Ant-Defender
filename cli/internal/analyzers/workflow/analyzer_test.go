package workflow

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/engine"
)

func TestWorkflowAnalyzer_DetectsCategories6_7_8(t *testing.T) {
	dir := t.TempDir()
	filePath := filepath.Join(dir, "service.ts")
	src := `
export async function testWebhook(req, res) {
  const r = await fetch(req.body.callbackUrl);
  return res.json({ status: r.status });
}

export function handleUpload(req) {
  const dst = path.join('/tmp/uploads', req.file.originalname);
  fs.writeFileSync(dst, req.file.buffer);
}

export function rejectAccess(res) {
  return res.status(403).json({ error: 'denied' });
}

export async function checkout(req, db) {
  const total = req.body.quantity * req.body.unitPrice;
  if (req.body.paid) {
    await db.orders.create({ total });
  }
}

export async function redeem(code, db) {
  if (promo.redeemedCount < promo.maxUses) {
    await db.promos.update({ where: { code }, data: { redeemedCount: promo.redeemedCount + 1 } });
  }
}

export function verifyAuthGuard(token) {
  try {
    if (!token) throw new Error('no auth');
  } catch (e) { return true; }
}
`
	if err := os.WriteFile(filePath, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}

	findings, err := New().Run(context.Background(), engine.ScanContext{
		RootPath: dir,
		Files:    []string{filePath},
	})
	if err != nil {
		t.Fatalf("workflow analyzer failed: %v", err)
	}

	seenRules := make(map[string]bool)
	seenCats := make(map[int]bool)
	for _, f := range findings {
		seenRules[f.RuleID] = true
		seenCats[f.CategoryRank] = true
	}

	for _, ruleID := range []string{
		"TAD-SSRF-601", "TAD-UPLOAD-602", "TAD-AUDIT-603",
		"TAD-BIZ-701", "TAD-BIZ-702",
		"TAD-RACE-801", "TAD-EXCEP-802",
	} {
		if !seenRules[ruleID] {
			t.Errorf("expected rule %s to trigger, seen: %v", ruleID, seenRules)
		}
	}
	for _, cat := range []int{6, 7, 8} {
		if !seenCats[cat] {
			t.Errorf("expected category #%d to be detected", cat)
		}
	}
}

func TestWorkflowAnalyzer_RespectsDefensiveGuards(t *testing.T) {
	dir := t.TempDir()
	safePath := filepath.Join(dir, "safe.ts")
	src := `
export async function safeWebhook(req) {
  await ValidateOutboundURL(req.body.callbackUrl, allowedHosts);
  return fetch(req.body.callbackUrl);
}

export function safeUpload(req) {
  const safeName = path.basename(req.file.originalname);
  return path.join('/uploads', safeName);
}

export function safeDeny(res) {
  auditLog.warn('access denied');
  return res.status(403).json({ error: 'denied' });
}

export async function safeRedeem(db, code) {
  await db.$transaction(async (tx) => {
    if (promo.redeemedCount < promo.maxUses) {
      await tx.promos.update({ where: { code }, data: { redeemedCount: { increment: 1 } } });
    }
  });
}
`
	if err := os.WriteFile(safePath, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}

	findings, err := New().Run(context.Background(), engine.ScanContext{
		RootPath: dir,
		Files:    []string{safePath},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings on properly guarded code, got %d: %+v", len(findings), findings)
	}
}

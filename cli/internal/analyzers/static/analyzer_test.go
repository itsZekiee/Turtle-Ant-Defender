package static

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/engine"
)

func TestStaticAnalyzer_DetectsCategories1_3_5_9_10(t *testing.T) {
	dir := t.TempDir()
	tsPath := filepath.Join(dir, "app.ts")
	tsContent := `
app.get('/api/items/:id', async (req, res) => {
  const item = await db.items.findUnique({ where: { id: req.params.id } });
  const admin = req.body.isAdmin;
  el.innerHTML = req.query.bio;
  const rows = await db.query(` + "`SELECT * FROM users WHERE name = '${req.query.q}'`" + `);
  exec('echo ' + req.query.msg);
  const claims = jwt.decode(req.headers.authorization);
  res.cookie('sid', 'x', { httpOnly: false, secure: false });
  const h = crypto.createHash('md5').update('pw').digest('hex');
  const tls = { rejectUnauthorized: false };
  const token = Math.random().toString(36);
  return res.json({ item, admin, rows, claims, h, tls, token });
});
app.delete('/api/admin/nuke', async (req, res) => res.end());
`
	if err := os.WriteFile(tsPath, []byte(tsContent), 0o600); err != nil {
		t.Fatal(err)
	}

	pyPath := filepath.Join(dir, "tasks.py")
	pyContent := `
import pickle
import yaml

def run(blob, doc):
    a = pickle.loads(blob)
    b = yaml.load(doc)
    return a, b

@csrf_exempt
def hook(req):
    return "ok"
`
	if err := os.WriteFile(pyPath, []byte(pyContent), 0o600); err != nil {
		t.Fatal(err)
	}

	a := New()
	findings, err := a.Run(context.Background(), engine.ScanContext{
		RootPath: dir,
		Files:    []string{tsPath, pyPath},
	})
	if err != nil {
		t.Fatalf("static analyzer failed: %v", err)
	}

	seenRules := make(map[string]bool)
	seenCats := make(map[int]bool)
	for _, f := range findings {
		seenRules[f.RuleID] = true
		seenCats[f.CategoryRank] = true
	}

	for _, expectedRule := range []string{
		"TAD-BAC-101", "TAD-BAC-102", "TAD-BAC-103",
		"TAD-INJ-301", "TAD-INJ-302", "TAD-INJ-303",
		"TAD-AUTH-501", "TAD-AUTH-502",
		"TAD-CRYPTO-901", "TAD-CRYPTO-902", "TAD-CRYPTO-903",
		"TAD-DESER-1001", "TAD-DESER-1002",
	} {
		if !seenRules[expectedRule] {
			t.Errorf("expected rule %s to trigger, seen rules: %v", expectedRule, seenRules)
		}
	}

	for _, cat := range []int{1, 3, 5, 9, 10} {
		if !seenCats[cat] {
			t.Errorf("expected category %d to be detected", cat)
		}
	}
}

func TestStaticAnalyzer_RespectsSafeNegativeFilters(t *testing.T) {
	dir := t.TempDir()
	safeFile := filepath.Join(dir, "safe.ts")
	safeContent := `
app.get('/api/items/:id', requireAuth, async (req, res) => {
  const item = await db.items.findUnique({ where: { id: req.params.id, ownerId: req.user.id } });
  el.innerHTML = DOMPurify.sanitize(item.description);
  return res.json(item);
});
`
	if err := os.WriteFile(safeFile, []byte(safeContent), 0o600); err != nil {
		t.Fatal(err)
	}

	safePy := filepath.Join(dir, "safe.py")
	if err := os.WriteFile(safePy, []byte("cfg = yaml.load(doc, Loader=yaml.SafeLoader)\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	findings, err := New().Run(context.Background(), engine.ScanContext{
		RootPath: dir,
		Files:    []string{safeFile, safePy},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings on sanitized/safe code, got %d: %+v", len(findings), findings)
	}
}

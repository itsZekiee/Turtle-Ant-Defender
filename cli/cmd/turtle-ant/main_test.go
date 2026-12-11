package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunInteractiveIntro_ShowsOnlyBannerAndMenuThenExecutesChoice(t *testing.T) {
	var out, errOut bytes.Buffer
	code := runInteractiveIntro(strings.NewReader("version\n"), &out, &errOut, true)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (stderr=%q)", code, errOut.String())
	}

	got := out.String()
	for _, want := range []string{
		"Welcome to Turtle Ant - Defender",
		"Created by CodeWithZeke & Zypher Studio - Developer Group",
		"Open Source Defensive-Only Cybersecurity Testing & Diagnostic Agent",
		"Choose a command to run",
		"❯ 1. scan",
		"2. sample",
		"3. serve",
		"4. help",
		"5. version",
		"6. exit",
		"Agent Runtime Profile",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("expected interactive output to contain %q", want)
		}
	}

	// Ensure the banner is printed only once (not duplicated when running the chosen command).
	if count := strings.Count(got, "Open Source Defensive-Only Cybersecurity Testing & Diagnostic Agent"); count != 1 {
		t.Errorf("expected banner tagline once, got %d", count)
	}
}

func TestRunInteractiveIntro_InvalidThenExitAndEOF(t *testing.T) {
	var out, errOut bytes.Buffer
	code := runInteractiveIntro(strings.NewReader("bogus\n6\n"), &out, &errOut, true)
	if code != 0 {
		t.Fatalf("expected exit 0 on exit choice, got %d", code)
	}
	if !strings.Contains(out.String(), `Unknown selection "bogus"`) {
		t.Errorf("expected inline hint for unknown selection, got:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "Exiting Turtle Ant - Defender.") {
		t.Errorf("expected exit message, got:\n%s", out.String())
	}

	// Immediate EOF should exit cleanly with code 0 without hanging.
	out.Reset()
	errOut.Reset()
	if code := runInteractiveIntro(strings.NewReader(""), &out, &errOut, true); code != 0 {
		t.Fatalf("expected exit 0 on EOF, got %d", code)
	}
	if strings.Contains(out.String(), "Command Console") {
		t.Errorf("intro screen should not render Command Console before user chooses help")
	}
}

func TestRunScanWithIO_BlocksUnsafeRepoURL(t *testing.T) {
	var out, errOut bytes.Buffer
	code := runScanWithIO([]string{"--repo", "file:///C:/Windows/System32", "--no-color"}, &out, &errOut, true)
	if code != 1 {
		t.Fatalf("expected exit 1 for blocked file:// repo URL, got %d", code)
	}
	if !strings.Contains(errOut.String(), "INVALID REPOSITORY URL") {
		t.Errorf("expected INVALID REPOSITORY URL alert box in stderr, got:\n%s", errOut.String())
	}
}


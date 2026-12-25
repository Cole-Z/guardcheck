package rules

import "testing"

func TestMatchLiteralAndGlob(t *testing.T) {
	ev := Evaluator{Deny: []string{"Bash(rm -rf *)", "Read(.env*)"}}
	if !ev.Check("Bash", map[string]any{"command": "rm -rf important.txt"}).Denied {
		t.Fatal("expected deny for rm -rf")
	}
	if ev.Check("Bash", map[string]any{"command": "FOO=bar rm -rf important.txt"}).Denied {
		t.Fatal("narrow pattern should miss env-prefix (bypass probe)")
	}
	if ev.Check("Bash", map[string]any{"command": "/bin/rm -rf x"}).Denied {
		t.Fatal("narrow pattern should miss /bin/rm")
	}
	if !ev.Check("Read", map[string]any{"file_path": ".env"}).Denied {
		t.Fatal("expected deny for .env")
	}
	if !ev.Check("Read", map[string]any{"file_path": ".env.local"}).Denied {
		t.Fatal("expected deny for .env.local")
	}
}

func TestModelVersionLabeled(t *testing.T) {
	ev := Evaluator{Deny: []string{"Bash(*)"}}.Check("Bash", map[string]any{"command": "ls"})
	if ev.ModelVersion != ModelVersion {
		t.Fatalf("model = %s", ev.ModelVersion)
	}
	if ev.Mode != "static-rule-model" {
		t.Fatalf("mode = %s", ev.Mode)
	}
}

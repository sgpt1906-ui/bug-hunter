package server

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestInstallToolValidation(t *testing.T) {
	s := &Server{dataDir: t.TempDir()}
	bad := []installToolInput{
		{Manager: "shell", Package: "x"},
		{Manager: "", Package: "x"},
		{Manager: "pip", Package: "evil;rm -rf /"},
		{Manager: "pip", Package: "--break-system-packages"},
		{Manager: "npm", Package: "pkg; whoami"},
		{Manager: "apt", Package: "../bad"},
		{Manager: "binary", Name: "x"},
		{Manager: "binary", Name: "tool", URL: "http://github.com/a/b"},
		{Manager: "binary", Name: "tool", URL: "https://evil.example/tool"},
		{Manager: "binary", Name: "tool", URL: "https://github.com/a/b", SHA256: "zz"},
		{Manager: "binary", Name: "../tool", URL: "https://github.com/a/b"},
	}
	for _, in := range bad {
		if _, err := s.installTool(context.Background(), in); err == nil {
			t.Errorf("expected error for %+v", in)
		}
	}
}

func TestInstallVerifyNameFromPackage(t *testing.T) {
	cases := map[string]string{
		"httpx":                 "httpx",
		"package[extra]==1.2.3": "package",
		"pkg>=2.0":              "pkg",
		"../bad":                "",
	}
	for in, want := range cases {
		if got := installVerifyNameFromPackage(in); got != want {
			t.Errorf("installVerifyNameFromPackage(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestInstallToolBinaryRejectsNonAllowlistedHost(t *testing.T) {
	s := &Server{dataDir: t.TempDir()}
	_, err := s.installTool(context.Background(), installToolInput{Manager: "binary", Name: "tool", URL: "https://example.com/tool"})
	if err == nil || !strings.Contains(err.Error(), "allowed only") {
		t.Fatalf("expected host error, got %v", err)
	}
}

func TestPrependEnvPath(t *testing.T) {
	t.Setenv("ARTEX_TEST_PATH", "/usr/bin:/bin")
	prependEnvPath("ARTEX_TEST_PATH", "/a", "/bin", "/b")
	if got := os.Getenv("ARTEX_TEST_PATH"); got != "/a:/b:/usr/bin:/bin" {
		t.Fatalf("path = %q", got)
	}
	prependEnvPath("ARTEX_TEST_PATH", "/a", "/b")
	if got := os.Getenv("ARTEX_TEST_PATH"); got != "/a:/b:/usr/bin:/bin" {
		t.Fatalf("idempotence broken: %q", got)
	}
}

package capture

import (
	"testing"

	"proxy.local/m0/internal/config"
)

func TestUpstreamReloadRequiresRestart(t *testing.T) {
	for _, tc := range []struct {
		name  string
		mode  string
		scope string
	}{
		{name: "local global", mode: "local", scope: "global"},
		{name: "gateway gateway", mode: "gateway", scope: "gateway"},
		{name: "gateway global", mode: "gateway", scope: "global"},
		{name: "windivert global", mode: "windivert", scope: "global"},
		{name: "windivert gateway", mode: "windivert", scope: "gateway"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := config.Capture{Mode: tc.mode, Scope: tc.scope}
			before := map[string]config.Outbound{"upstream": {Type: "socks5", Address: "127.0.0.1:7891"}}
			after := map[string]config.Outbound{"upstream": {Type: "socks5", Address: "127.0.0.1:7892"}}
			if ValidateUpstreamReload(c, before, after) == nil {
				t.Fatal("new local upstream accepted without capture refresh")
			}
			after["upstream"] = config.Outbound{Type: "socks5", Address: "127.0.0.1:7891", Password: "changed"}
			if err := ValidateUpstreamReload(c, before, after); err != nil {
				t.Fatal(err)
			}
		})
	}
	lab := config.Capture{Mode: "gateway", Scope: "lab"}
	before := map[string]config.Outbound{"upstream": {Type: "socks5", Address: "127.0.0.1:7891"}}
	after := map[string]config.Outbound{"upstream": {Type: "socks5", Address: "127.0.0.1:7892"}}
	if err := ValidateUpstreamReload(lab, before, after); err != nil {
		t.Fatalf("lab gateway reload unexpectedly blocked: %v", err)
	}
}

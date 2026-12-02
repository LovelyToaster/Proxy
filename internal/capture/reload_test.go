package capture

import (
	"testing"

	"proxy.local/m0/internal/config"
)

func TestUpstreamReloadRequiresRestart(t *testing.T) {
	for _, mode := range []string{"local", "windivert"} {
		t.Run(mode, func(t *testing.T) {
			c := config.Capture{Mode: mode, Scope: "global"}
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
}

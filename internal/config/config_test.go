package config

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestDefaults(t *testing.T) {
	c, err := Parse(nil, env(map[string]string{"POD_NAMESPACE": "vuln-tracker"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Namespace != "vuln-tracker" || c.StateConfigMap != "vuln-tracker-state" {
		t.Errorf("state: %q/%q", c.Namespace, c.StateConfigMap)
	}
	if c.TrivyServer != "http://trivy-service.trivy-system:4954" || c.ScanTimeout != 10*time.Minute || c.ScanInterval != time.Minute {
		t.Errorf("scan: %+v", c)
	}
	if c.FleetInfra.Name != "yuanying/fleet-infra" || c.FleetInfra.Branch != "main" {
		t.Errorf("fleet-infra: %+v", c.FleetInfra)
	}
	if len(c.Manifests) != 2 || c.Manifests[1].Name != "yuanying/k8s-manifests-fraction" || c.Manifests[1].Branch != "master" {
		t.Errorf("manifests: %+v", c.Manifests)
	}
	if !c.DetailSeverities["CRITICAL"] || !c.DetailSeverities["HIGH"] || c.DetailSeverities["MEDIUM"] {
		t.Errorf("severities: %v", c.DetailSeverities)
	}
	if c.Location.String() != "Asia/Tokyo" || c.Schedule.Weekday != time.Monday || c.Schedule.Hour != 9 {
		t.Errorf("time: %v %+v", c.Location, c.Schedule)
	}
	if c.LeaderElect {
		t.Error("leader election is off by default (ADR 0001)")
	}
	if c.GitHubToken != "" || c.SlackWebhookURL != "" {
		t.Error("no secrets by default")
	}
	// Requests to vuln-responder are off unless a URL is given (ADR 0009).
	if c.ResponderURL != "" || c.ResponderTokenFile != "/var/run/secrets/a2a/token" || c.ResponderMode != "vex-only" {
		t.Errorf("responder: %q %q %q", c.ResponderURL, c.ResponderTokenFile, c.ResponderMode)
	}
	if c.ResponderTaskTimeout != 3*time.Hour || c.ResponderPollInterval != time.Minute {
		t.Errorf("responder times: %v %v", c.ResponderTaskTimeout, c.ResponderPollInterval)
	}
	// Critical findings are followed until resolved, asked again after 7
	// days, and retried at least once a day (ADR 0017).
	if len(c.ResponderSeverities) != 1 || !c.ResponderSeverities["CRITICAL"] || c.ResponderReviewInterval != 7*24*time.Hour || c.ResponderMaxBackoff != 24*time.Hour {
		t.Errorf("responder convergence: %v %v %v", c.ResponderSeverities, c.ResponderReviewInterval, c.ResponderMaxBackoff)
	}
}

func TestResponderFlags(t *testing.T) {
	c, err := Parse([]string{
		"--namespace=x",
		"--responder-url=http://vuln-responder.fraction-agents:8080/",
		"--responder-token-file=/tmp/token",
		"--responder-mode=fix",
		// Of no effect since ADR 0017, but still accepted, so that a
		// Deployment passing it starts.
		"--responder-new-within=72h",
		"--responder-severities=critical,high",
		"--responder-task-timeout=1h",
		"--responder-poll-interval=30s",
	}, env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if c.ResponderURL != "http://vuln-responder.fraction-agents:8080/" || c.ResponderTokenFile != "/tmp/token" || c.ResponderMode != "fix" {
		t.Errorf("got %+v", c)
	}
	if !c.ResponderSeverities["HIGH"] || c.ResponderTaskTimeout != time.Hour || c.ResponderPollInterval != 30*time.Second {
		t.Errorf("got %+v", c)
	}
}

func TestFlagsAndSecrets(t *testing.T) {
	c, err := Parse([]string{
		"--namespace=ops",
		"--manifests=a/b@main,c/d@trunk",
		"--detail-severities=critical",
		"--digest-schedule=Fri 17:30",
		"--timezone=UTC",
		"--dashboard-url=https://grafana.example/d/x",
		"--leader-elect",
	}, env(map[string]string{
		"GITHUB_TOKEN":      "ghp_x",
		"SLACK_WEBHOOK_URL": "https://hooks.slack.com/services/x",
		"TRIVY_TOKEN":       "t",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Namespace != "ops" || !c.LeaderElect || c.DashboardURL != "https://grafana.example/d/x" {
		t.Errorf("got %+v", c)
	}
	if got := []string{c.Manifests[0].Name + "@" + c.Manifests[0].Branch, c.Manifests[1].Name + "@" + c.Manifests[1].Branch}; !slices.Equal(got, []string{"a/b@main", "c/d@trunk"}) {
		t.Errorf("manifests %v", got)
	}
	if !c.DetailSeverities["CRITICAL"] || len(c.DetailSeverities) != 1 {
		t.Errorf("severities %v", c.DetailSeverities)
	}
	if c.Schedule.Weekday != time.Friday || c.Schedule.Hour != 17 || c.Schedule.Minute != 30 {
		t.Errorf("schedule %+v", c.Schedule)
	}
	if c.GitHubToken != "ghp_x" || c.SlackWebhookURL != "https://hooks.slack.com/services/x" || c.TrivyToken != "t" {
		t.Error("secrets are read from the environment")
	}
}

// Secrets are never flags: a flag shows in the Pod spec and in ps.
func TestNoSecretFlags(t *testing.T) {
	for _, f := range []string{"--github-token=x", "--slack-webhook-url=x", "--trivy-token=x"} {
		if _, err := Parse([]string{f}, env(nil)); err == nil {
			t.Errorf("%s was accepted", f)
		}
	}
}

func TestInvalid(t *testing.T) {
	tests := map[string][]string{
		"no namespace":       {},
		"bad repo":           {"--namespace=x", "--manifests=nobranch"},
		"bad severity":       {"--namespace=x", "--detail-severities=urgent"},
		"bad schedule":       {"--namespace=x", "--digest-schedule=someday"},
		"bad timezone":       {"--namespace=x", "--timezone=Mars/Base"},
		"bad renovate re":    {"--namespace=x", "--renovate-author=("},
		"zero scan timeout":  {"--namespace=x", "--scan-timeout=0s"},
		"bad responder mode": {"--namespace=x", "--responder-mode=merge"},
		"bad responder url":  {"--namespace=x", "--responder-url=vuln-responder:8080"},
		"zero review":        {"--namespace=x", "--responder-review-interval=0s"},
		"zero max backoff":   {"--namespace=x", "--responder-max-backoff=0s"},
		"bad resp severity":  {"--namespace=x", "--responder-severities=urgent"},
		"zero task timeout":  {"--namespace=x", "--responder-task-timeout=0s"},
		"zero poll interval": {"--namespace=x", "--responder-poll-interval=0s"},
	}
	for name, args := range tests {
		_, err := Parse(args, env(nil))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), "ghp_") {
			t.Errorf("%s: error mentions a secret", name)
		}
	}
}

func TestGitHubAppAndAPIDefaults(t *testing.T) {
	c, err := Parse([]string{"--namespace=x"}, env(nil))
	if err != nil {
		t.Fatal(err)
	}
	// App ID 0 keeps $GITHUB_TOKEN (ADR 0013).
	if c.GitHubAppID != 0 || c.GitHubAppInstallationID != 0 || c.GitHubAppPrivateKeyFile != "/var/run/secrets/github-app/private-key.pem" {
		t.Errorf("github app: %d %d %q", c.GitHubAppID, c.GitHubAppInstallationID, c.GitHubAppPrivateKeyFile)
	}
	if c.APIAddr != ":8082" {
		t.Errorf("api: %q", c.APIAddr)
	}
}

func TestGitHubAppFlags(t *testing.T) {
	c, err := Parse([]string{
		"--namespace=x",
		"--github-app-id=12345",
		"--github-app-installation-id=678",
		"--github-app-private-key-file=/tmp/key.pem",
		"--api-bind-address=:9000",
	}, env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if c.GitHubAppID != 12345 || c.GitHubAppInstallationID != 678 || c.GitHubAppPrivateKeyFile != "/tmp/key.pem" || c.APIAddr != ":9000" {
		t.Errorf("got %+v", c)
	}
}

func TestGitHubAppInvalid(t *testing.T) {
	tests := map[string][]string{
		"app without installation": {"--namespace=x", "--github-app-id=1"},
		"app without key file":     {"--namespace=x", "--github-app-id=1", "--github-app-installation-id=2", "--github-app-private-key-file="},
		"negative app id":          {"--namespace=x", "--github-app-id=-1"},
	}
	for name, args := range tests {
		if _, err := Parse(args, env(nil)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

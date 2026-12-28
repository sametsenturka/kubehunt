package version

import "testing"

func TestParseKubernetesVersionProviders(t *testing.T) {
	cases := []struct {
		in    string
		major int
		minor int
		ok    bool
	}{
		{"v1.35.2-eks-49d8fe8", 1, 35, true},
		{"v1.31.4-gke.1203000", 1, 31, true},
		{"v1.35.12+k3s1", 1, 35, true},
		{"v1.32.6-azure.2", 1, 32, true},
		{"v1.35.1-eks", 1, 35, true},
		{"1.35", 1, 35, true},
		{"v1.28.15-eks-036c24b", 1, 28, true},
		{"v1.30.0+aks", 1, 30, true},
		{"", 0, 0, false},
		{"unknown", 0, 0, false},
		{"v1", 0, 0, false},
	}
	for _, tc := range cases {
		got, ok := ParseKubernetesVersion(tc.in)
		if ok != tc.ok || (ok && (got.Major != tc.major || got.Minor != tc.minor)) {
			t.Errorf("ParseKubernetesVersion(%q) = %+v, %v", tc.in, got, ok)
		}
		if ok && got.MinorString() == "" {
			t.Errorf("empty MinorString for %q", tc.in)
		}
	}
}

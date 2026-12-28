package rules

// techniques names the MITRE ATT&CK techniques that a problem makes easier. It
// does not mean that anyone used them. A rule without a fitting technique for
// containers is not here: a writable root file system (K01-010), NET_RAW
// (K01-011), and the default namespace (K01-014).
var techniques = map[string][]string{
	"KSCAN-K01-001": {"T1611"},
	"KSCAN-K01-002": {"T1611"},
	"KSCAN-K01-003": {"T1068"},
	"KSCAN-K01-004": {"T1611"},
	"KSCAN-K01-005": {"T1611"},
	"KSCAN-K01-006": {"T1611"},
	"KSCAN-K01-007": {"T1046"},
	"KSCAN-K01-008": {"T1552.001", "T1611"},
	"KSCAN-K01-009": {"T1068", "T1611"},
	"KSCAN-K01-012": {"T1611"},
	"KSCAN-K01-013": {"T1190"},

	"KSCAN-K02-001": {"T1098.006", "T1552.007", "T1609", "T1610"},
	"KSCAN-K02-002": {"T1552.007", "T1613"},
	"KSCAN-K02-003": {"T1552.007"},
	"KSCAN-K02-004": {"T1609"},
	"KSCAN-K02-005": {"T1609"},
	"KSCAN-K02-006": {"T1610"},
	"KSCAN-K02-007": {"T1528", "T1550.001"},
	"KSCAN-K02-008": {"T1098.006"},
	"KSCAN-K02-009": {"T1098.006"},
	"KSCAN-K02-010": {"T1078"},
	"KSCAN-K02-011": {"T1098.006"},
	"KSCAN-K02-012": {"T1078", "T1098.006"},
	"KSCAN-K02-013": {"T1611"},
	"KSCAN-K02-014": {"T1609"},
	"KSCAN-K02-015": {"T1098"},
	"KSCAN-K02-016": {"T1685"},

	"KSCAN-K03-001": {"T1552"},
	"KSCAN-K03-002": {"T1552"},

	"KSCAN-K04-001": {"T1610", "T1611"},
	"KSCAN-K04-002": {"T1610"},
	"KSCAN-K04-003": {"T1685"},
	"KSCAN-K04-004": {"T1685"},

	"KSCAN-K05-001": {"T1046"},
	"KSCAN-K05-002": {"T1046"},
	"KSCAN-K05-003": {"T1046"},
	"KSCAN-K05-004": {"T1046"},

	"KSCAN-K06-001": {"T1190"},
	"KSCAN-K06-002": {"T1190"},
	"KSCAN-K06-003": {"T1190"},
	"KSCAN-K06-004": {"T1190"},
	"KSCAN-K06-005": {"T1133", "T1190"},

	"KSCAN-K07-001": {"T1098.006", "T1552.007", "T1609", "T1610"},
	"KSCAN-K07-002": {"T1133"},
	"KSCAN-K07-003": {"T1609"},
	"KSCAN-K07-004": {"T1613"},
	"KSCAN-K07-005": {"T1552"},

	"KSCAN-K08-001": {"T1528"},
	"KSCAN-K08-002": {"T1552"},
	"KSCAN-K08-003": {"T1552"},
	"KSCAN-K08-004": {"T1552"},

	"KSCAN-K09-001": {"T1133"},
	"KSCAN-K09-002": {"T1078.001", "T1528"},
	"KSCAN-K09-003": {"T1133", "T1609"},

	"KSCAN-K10-001": {"T1685"},
	"KSCAN-K10-002": {"T1685"},

	// EKS cloud control-plane rules. KSCAN-EKS-601 (ownership tags) and KSCAN-EKS-603 (hybrid auth context) have no fitting ATT&CK technique.
	"KSCAN-EKS-101": {"T1133", "T1190"},
	"KSCAN-EKS-102": {"T1133"},
	"KSCAN-EKS-103": {"T1133"},
	"KSCAN-EKS-104": {"T1078", "T1133"},
	"KSCAN-EKS-105": {"T1046", "T1190"},
	"KSCAN-EKS-106": {"T1190"},
	"KSCAN-EKS-107": {"T1528", "T1552"},
	"KSCAN-EKS-108": {"T1528", "T1552"},
	"KSCAN-EKS-109": {"T1046", "T1190"},
	"KSCAN-EKS-201": {"T1098", "T1528"},
	"KSCAN-EKS-202": {"T1550.001"},
	"KSCAN-EKS-203": {"T1098", "T1528"},
	"KSCAN-EKS-204": {"T1098"},
	"KSCAN-EKS-205": {"T1528"},
	"KSCAN-EKS-206": {"T1078", "T1098.006"},
	"KSCAN-EKS-210": {"T1078", "T1098.006"},
	"KSCAN-EKS-211": {"T1078"},
	"KSCAN-EKS-301": {"T1490", "T1552"},
	"KSCAN-EKS-302": {"T1552"},
	"KSCAN-EKS-303": {"T1552"},
	"KSCAN-EKS-401": {"T1070", "T1685"},
	"KSCAN-EKS-402": {"T1070", "T1685"},
	"KSCAN-EKS-501": {"T1190"},
	"KSCAN-EKS-502": {"T1190"},
	"KSCAN-EKS-503": {"T1190"},
	"KSCAN-EKS-504": {"T1190"},
	"KSCAN-EKS-602": {"T1078"},
	"KSCAN-EKS-604": {"T1098.006"},
}

// Techniques returns the MITRE ATT&CK techniques of a built-in rule, for its
// metadata.
func Techniques(rule string) []string { return techniques[rule] }

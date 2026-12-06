// Command gendocs regenerates the vulnerability reference under
// docs/{en,fr}/vulnerabilities from the live check metadata, one page per
// reportable check at the path its `link` points to, so the docs never drift
// from the code. Run it from the repository root:
//
//	go run ./internal/gendocs
package main

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/cerberauth/baasguard/scan"
	"github.com/cerberauth/harnessx/checkdef"
)

const linkPrefix = "https://www.cerberauth.com/docs/baasguard/vulnerabilities/"

// locale holds the per-language text of the generated pages.
type locale struct {
	lang                                            string
	severity                                        map[string]string
	classifications, attackPattern, owaspCategory   string
	checkID, code, howToTest, runsAs, aggressive    string
	info, tentative, authorized                     string
	indexTitle, indexDescription, indexIntro, howTo string
	indexHowTo, meta                                string
	sectionTitle                                    map[string]string
	translate                                       func(checkdef.CheckDef) checkdef.CheckDef
}

var locales = []locale{
	{
		lang:            "en",
		severity:        map[string]string{sevCritical: "Critical", sevHigh: "High", sevMedium: "Medium", sevLow: "Low", sevInfo: "Info"},
		classifications: "Classifications", attackPattern: "Attack Pattern", owaspCategory: "OWASP Category",
		checkID: "Check ID", code: "Code", howToTest: "How to test?",
		runsAs:     "BaaSGuard runs this check as part of a scan of the %s backend:",
		aggressive: "This check sends intrusive, capped payloads and only runs with `--aggressive`. Any canary data it writes is deleted afterwards unless `--no-cleanup` is set.",
		info:       "This is an informational, manual-review item: it cannot be proven from outside the project, so BaaSGuard reports it for coverage without a severity.",
		tentative:  "This finding is inferred from black-box behaviour: confirm it against the project's security rules or configuration.",
		authorized: "Only scan projects you own or are explicitly authorised to test.",
		indexTitle: "Firebase Vulnerabilities", indexDescription: "The Firebase security misconfigurations BaaSGuard detects, with their severity, classification and how to test for them.",
		indexIntro: "BaaSGuard runs %d checks across %d Firebase services. Each one probes the live backend over HTTPS, the way an attacker holding the public web config would.",
		howTo:      "How to test",
		indexHowTo: "Run every check against a project at once with the `scan` command:",
		meta:       "Vulnerabilities",
		translate:  func(d checkdef.CheckDef) checkdef.CheckDef { return d },
	},
	{
		lang:            "fr",
		severity:        map[string]string{sevCritical: "Critique", sevHigh: "Élevée", sevMedium: "Moyenne", sevLow: "Faible", sevInfo: "Info"},
		classifications: "Classifications", attackPattern: "Schéma d'attaque", owaspCategory: "Catégorie OWASP",
		checkID: "Identifiant du contrôle", code: "Code", howToTest: "Comment tester ?",
		runsAs:     "BaaSGuard exécute ce contrôle lors d'un scan du backend %s :",
		aggressive: "Ce contrôle envoie des charges intrusives et plafonnées et ne s'exécute qu'avec `--aggressive`. Les données canari qu'il écrit sont supprimées ensuite, sauf avec `--no-cleanup`.",
		info:       "Ce point est informatif et à vérifier manuellement : il ne peut pas être prouvé depuis l'extérieur du projet, BaaSGuard le signale donc pour la couverture, sans gravité.",
		tentative:  "Ce résultat est déduit d'un comportement observé en boîte noire : confirmez-le dans les règles de sécurité ou la configuration du projet.",
		authorized: "Ne scannez que des projets qui vous appartiennent ou que vous êtes explicitement autorisé à tester.",
		indexTitle: "Vulnérabilités Firebase", indexDescription: "Les mauvaises configurations de sécurité Firebase détectées par BaaSGuard, avec leur gravité, leur classification et comment les tester.",
		indexIntro: "BaaSGuard exécute %d contrôles sur %d services Firebase. Chacun sonde le backend en ligne en HTTPS, comme le ferait un attaquant disposant de la configuration web publique.",
		howTo:      "Comment tester",
		indexHowTo: "Exécutez tous les contrôles sur un projet en une fois avec la commande `scan` :",
		meta:       "Vulnérabilités",
		sectionTitle: map[string]string{
			"firestore": "Cloud Firestore", "rtdb": "Realtime Database", "auth": "Firebase Authentication",
			"storage": "Cloud Storage for Firebase", "functions": "Cloud Functions for Firebase", "remoteconfig": "Remote Config",
			"apikeys": "Clés d'API et configuration du projet", "hosting": "Firebase Hosting", "appcheck": "Firebase App Check",
		},
		translate: func(d checkdef.CheckDef) checkdef.CheckDef {
			t, ok := fr[d.ID]
			if !ok {
				panic("gendocs: no French translation for " + d.ID)
			}
			d.Name, d.Description = t.name, t.description
			return d
		},
	},
}

func (l locale) title(s section) string {
	if t, ok := l.sectionTitle[s.prefix]; ok {
		return t
	}
	return s.title
}

type section struct {
	prefix, title, flags string
}

// sections lists the pack's sections in report order, with the scan flags a
// check of that section needs.
var sections = []section{
	{"firestore", "Cloud Firestore", "--project-id <project-id> --api-key <api-key>"},
	{"rtdb", "Realtime Database", "--database-url https://<project-id>-default-rtdb.firebaseio.com"},
	{"auth", "Firebase Authentication", "--project-id <project-id> --api-key <api-key>"},
	{"storage", "Cloud Storage for Firebase", "--storage-bucket <project-id>.appspot.com --api-key <api-key>"},
	{"functions", "Cloud Functions for Firebase", "--project-id <project-id> --messaging-sender-id <project-number> --region us-central1"},
	{"remoteconfig", "Remote Config", "--project-id <project-id> --api-key <api-key> --app-id <app-id>"},
	{"apikeys", "API Keys & Project Configuration", "--api-key <api-key> --hosting-url https://<project-id>.web.app"},
	{"hosting", "Firebase Hosting", "--hosting-url https://<project-id>.web.app"},
	{"appcheck", "Firebase App Check", "--project-id <project-id> --api-key <api-key> --app-id <app-id>"},
}

var cweNames = map[string]string{
	"CWE-20":   "Improper Input Validation",
	"CWE-22":   "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
	"CWE-200":  "Exposure of Sensitive Information to an Unauthorized Actor",
	"CWE-204":  "Observable Response Discrepancy",
	"CWE-209":  "Generation of Error Message Containing Sensitive Information",
	"CWE-213":  "Exposure of Sensitive Information Due to Incompatible Policies",
	"CWE-250":  "Execution with Unnecessary Privileges",
	"CWE-269":  "Improper Privilege Management",
	"CWE-284":  "Improper Access Control",
	"CWE-285":  "Improper Authorization",
	"CWE-306":  "Missing Authentication for Critical Function",
	"CWE-307":  "Improper Restriction of Excessive Authentication Attempts",
	"CWE-312":  "Cleartext Storage of Sensitive Information",
	"CWE-367":  "Time-of-check Time-of-use (TOCTOU) Race Condition",
	"CWE-434":  "Unrestricted Upload of File with Dangerous Type",
	"CWE-489":  "Active Debug Code",
	"CWE-521":  "Weak Password Requirements",
	"CWE-540":  "Inclusion of Sensitive Information in Source Code",
	"CWE-601":  "URL Redirection to Untrusted Site ('Open Redirect')",
	"CWE-602":  "Client-Side Enforcement of Server-Side Security",
	"CWE-613":  "Insufficient Session Expiration",
	"CWE-639":  "Authorization Bypass Through User-Controlled Key",
	"CWE-646":  "Reliance on File Name or Extension of Externally-Supplied File",
	"CWE-693":  "Protection Mechanism Failure",
	"CWE-732":  "Incorrect Permission Assignment for Critical Resource",
	"CWE-770":  "Allocation of Resources Without Limits or Throttling",
	"CWE-798":  "Use of Hard-coded Credentials",
	"CWE-834":  "Excessive Iteration",
	"CWE-843":  "Access of Resource Using Incompatible Type ('Type Confusion')",
	"CWE-918":  "Server-Side Request Forgery (SSRF)",
	"CWE-942":  "Permissive Cross-domain Policy with Untrusted Domains",
	"CWE-943":  "Improper Neutralization of Special Elements in Data Query Logic",
	"CWE-1104": "Use of Unmaintained Third Party Components",
	"CWE-1321": "Improperly Controlled Modification of Object Prototype Attributes ('Prototype Pollution')",
}

var capecNames = map[string]string{
	"CAPEC-12":  "Choosing Message Identifier",
	"CAPEC-16":  "Dictionary-based Password Attack",
	"CAPEC-17":  "Using Malicious Files",
	"CAPEC-29":  "Leveraging Time-of-Check and Time-of-Use (TOCTOU) Race Conditions",
	"CAPEC-49":  "Password Brute Forcing",
	"CAPEC-54":  "Query System for Information",
	"CAPEC-60":  "Reusing Session IDs (aka Session Replay)",
	"CAPEC-77":  "Manipulating User-Controlled Variables",
	"CAPEC-115": "Authentication Bypass",
	"CAPEC-116": "Excavation",
	"CAPEC-118": "Collect and Analyze Information",
	"CAPEC-122": "Privilege Abuse",
	"CAPEC-125": "Flooding",
	"CAPEC-126": "Path Traversal",
	"CAPEC-127": "Directory Indexing",
	"CAPEC-153": "Input Data Manipulation",
	"CAPEC-194": "Fake the Source of Data",
	"CAPEC-207": "Removing Important Client Functionality",
	"CAPEC-209": "XSS Using MIME Type Mismatch",
	"CAPEC-248": "Command Injection",
	"CAPEC-580": "System Footprinting",
	"CAPEC-586": "Object Injection",
	"CAPEC-664": "Server Side Request Forgery",
}

var owasp = map[string]struct{ name, slug string }{
	"API1:2023": {"Broken Object Level Authorization", "0xa1-broken-object-level-authorization"},
	"API2:2023": {"Broken Authentication", "0xa2-broken-authentication"},
	"API3:2023": {"Broken Object Property Level Authorization", "0xa3-broken-object-property-level-authorization"},
	"API4:2023": {"Unrestricted Resource Consumption", "0xa4-unrestricted-resource-consumption"},
	"API5:2023": {"Broken Function Level Authorization", "0xa5-broken-function-level-authorization"},
	"API6:2023": {"Unrestricted Access to Sensitive Business Flows", "0xa6-unrestricted-access-to-sensitive-business-flows"},
	"API7:2023": {"Server Side Request Forgery", "0xa7-server-side-request-forgery"},
	"API8:2023": {"Security Misconfiguration", "0xa8-security-misconfiguration"},
	"API9:2023": {"Improper Inventory Management", "0xa9-improper-inventory-management"},
}

// Severity labels, from the CVSS score.
const (
	sevCritical = "Critical"
	sevHigh     = "High"
	sevMedium   = "Medium"
	sevLow      = "Low"
	sevInfo     = "Info"
)

func severity(score float64) string {
	switch {
	case score >= 9.0:
		return sevCritical
	case score >= 7.0:
		return sevHigh
	case score >= 4.0:
		return sevMedium
	case score > 0:
		return sevLow
	default:
		return sevInfo
	}
}

// specCode returns the spec identifier (FS-001, etc.) from a check's tags.
func specCode(tags []string) string {
	for _, t := range tags {
		if strings.Contains(t, "-") && strings.ToUpper(t) == t {
			return t
		}
	}
	return ""
}

func hasTag(tags []string, tag string) bool {
	for _, t := range tags {
		if t == tag {
			return true
		}
	}
	return false
}

func slug(def checkdef.CheckDef) string {
	if !strings.HasPrefix(def.Link, linkPrefix) {
		panic(fmt.Sprintf("%s: link %q is not under %s", def.ID, def.Link, linkPrefix))
	}
	return strings.TrimSuffix(strings.TrimPrefix(def.Link, linkPrefix), "/")
}

func yamlString(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}

func numberAfter(id, prefix string) string {
	return strings.TrimPrefix(id, prefix)
}

func page(l locale, s section, def checkdef.CheckDef) string {
	var b strings.Builder
	fmt.Fprintf(&b, "---\ntitle: %s\ndescription: %s\n---\n\n", yamlString(def.Name), yamlString(def.Description))
	fmt.Fprintf(&b, "{/* Generated by internal/gendocs from the check metadata. Do not edit. */}\n\n")

	fmt.Fprintf(&b, "<table>\n")
	fmt.Fprintf(&b, "  <tr>\n    <th>%s</th>\n    <td>%s</td>\n  </tr>\n", map[string]string{"en": "Severity", "fr": "Gravité"}[l.lang], l.severity[severity(def.CVSSScore)])
	if def.CWEID != "" {
		label := def.CWEID
		if n, ok := cweNames[def.CWEID]; ok {
			label += ": " + n
		}
		fmt.Fprintf(&b, "  <tr>\n    <th>%s</th>\n    <td>\n      <a href=\"https://cwe.mitre.org/data/definitions/%s.html\">%s</a>\n    </td>\n  </tr>\n", l.classifications, numberAfter(def.CWEID, "CWE-"), label)
	}
	if def.CAPECID != "" {
		label := def.CAPECID
		if n, ok := capecNames[def.CAPECID]; ok {
			label += ": " + n
		}
		fmt.Fprintf(&b, "  <tr>\n    <th>%s</th>\n    <td>\n      <a href=\"https://capec.mitre.org/data/definitions/%s.html\">%s</a>\n    </td>\n  </tr>\n", l.attackPattern, numberAfter(def.CAPECID, "CAPEC-"), label)
	}
	if o, ok := owasp[def.OWASP]; ok {
		fmt.Fprintf(&b, "  <tr>\n    <th>%s</th>\n    <td>\n      <a href=\"https://owasp.org/API-Security/editions/2023/en/%s/\">OWASP %s %s</a>\n    </td>\n  </tr>\n", l.owaspCategory, o.slug, def.OWASP, o.name)
	}
	fmt.Fprintf(&b, "  <tr>\n    <th>%s</th>\n    <td><code>%s</code></td>\n  </tr>\n", l.checkID, def.ID)
	if code := specCode(def.Tags); code != "" {
		fmt.Fprintf(&b, "  <tr>\n    <th>%s</th>\n    <td><code>%s</code></td>\n  </tr>\n", l.code, code)
	}
	fmt.Fprintf(&b, "</table>\n\n")

	fmt.Fprintf(&b, "%s\n\n", def.Description)

	fmt.Fprintf(&b, "## %s\n\n", l.howToTest)
	fmt.Fprintf(&b, l.runsAs+"\n\n", l.title(s))
	flags := s.flags
	if hasTag(def.Tags, "aggressive") {
		flags += " --aggressive"
	}
	fmt.Fprintf(&b, "```bash\nbaasguard scan %s\n```\n\n", flags)
	if hasTag(def.Tags, "aggressive") {
		fmt.Fprintf(&b, "%s\n\n", l.aggressive)
	}
	if hasTag(def.Tags, "info") {
		fmt.Fprintf(&b, "%s\n\n", l.info)
	}
	if hasTag(def.Tags, "tentative") {
		fmt.Fprintf(&b, "%s\n\n", l.tentative)
	}
	fmt.Fprintf(&b, "%s\n", l.authorized)
	return b.String()
}

func main() {
	written, err := generate(".")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("wrote docs for %d checks\n", written)
}

// generate writes the vulnerability pages of every locale under root/docs and
// returns how many checks were documented.
func generate(root string) (int, error) {
	defs := scan.CheckDefs()
	bySection := map[string][]checkdef.CheckDef{}
	for _, c := range scan.Checks() {
		if c.Internal {
			continue
		}
		prefix := strings.SplitN(strings.TrimPrefix(string(c.ID), "firebase."), ".", 2)[0]
		bySection[prefix] = append(bySection[prefix], defs[c.ID])
	}
	for _, list := range bySection {
		sort.SliceStable(list, func(i, j int) bool { return specCode(list[i].Tags) < specCode(list[j].Tags) })
	}

	written := 0
	for _, l := range locales {
		n, err := generateLocale(root, l, bySection, len(defs))
		if err != nil {
			return 0, err
		}
		written = n
	}
	return written, nil
}

func generateLocale(root string, l locale, bySection map[string][]checkdef.CheckDef, total int) (int, error) {
	outDir := filepath.Join(root, "docs", l.lang, "vulnerabilities")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return 0, err
	}
	// Remove the previously generated pages so a renamed or deleted check
	// leaves no stale page behind.
	old, _ := filepath.Glob(filepath.Join(outDir, "*.mdx"))
	for _, f := range old {
		if err := os.Remove(f); err != nil {
			return 0, err
		}
	}

	var index strings.Builder
	fmt.Fprintf(&index, "---\ntitle: %s\ndescription: %s\nsidebar:\n  order: 1\n---\n\n", yamlString(l.indexTitle), yamlString(l.indexDescription))
	fmt.Fprintf(&index, "{/* Generated by internal/gendocs from the check metadata. Do not edit. */}\n\n")
	fmt.Fprintf(&index, "import { CardGrid, LinkCard } from '@/components/docs';\n\n")
	fmt.Fprintf(&index, l.indexIntro+"\n\n", total, len(sections))

	seen := map[string]string{}
	written := 0
	for _, s := range sections {
		fmt.Fprintf(&index, "## %s\n\n<CardGrid>\n", l.title(s))
		for _, def := range bySection[s.prefix] {
			sl := slug(def)
			if prev, dup := seen[sl]; dup {
				return 0, fmt.Errorf("%s and %s share the docs page %s", prev, def.ID, sl)
			}
			seen[sl] = def.ID
			def = l.translate(def)
			if err := os.WriteFile(filepath.Join(outDir, sl+".mdx"), []byte(page(l, s, def)), 0o644); err != nil { //nolint:gosec // docs pages are public files committed to the repo
				return 0, err
			}
			written++
			fmt.Fprintf(&index, "  <LinkCard title=%s description=%s href=%s />\n",
				yamlString(def.Name), yamlString(l.severity[severity(def.CVSSScore)]+" · "+specCode(def.Tags)), yamlString("./"+path.Clean(sl)+"/"))
		}
		fmt.Fprintf(&index, "</CardGrid>\n\n")
	}
	fmt.Fprintf(&index, "## %s\n\n%s\n\n```bash\nbaasguard scan --project-id <project-id> --api-key <api-key> --app-id <app-id>\n```\n", l.howTo, l.indexHowTo)

	if err := os.WriteFile(filepath.Join(outDir, "index.mdx"), []byte(index.String()), 0o644); err != nil { //nolint:gosec // docs pages are public files committed to the repo
		return 0, err
	}
	if err := os.WriteFile(filepath.Join(outDir, "_meta.yml"), []byte("label: "+l.meta+"\n"), 0o644); err != nil { //nolint:gosec // docs pages are public files committed to the repo
		return 0, err
	}
	return written, nil
}

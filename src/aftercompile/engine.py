"""Conservative, deterministic rules. Heuristics never prove absence."""
import ast
from . import __version__
from .regression import fingerprint
from dataclasses import asdict, dataclass
from html.parser import HTMLParser
from importlib.resources import files
import json
from itertools import islice
from pathlib import PurePosixPath
import posixpath
import re
from urllib.parse import urlsplit
from .security import scan_security
from .quality import scan_quality, scan_test_quality
from .routes import scan_routes
from .performance import scan_performance
from .accessibility import scan_accessibility
from .deployment import scan_deployment
from .vibe import scan_vibe
from .extra_checks import scan_extra, scan_environment
from .expanded import scan_expanded_python, scan_expanded_html, scan_expanded_configs
from .config_checks import scan_manifests
from .advisories import match_advisories
from .review_evidence import scan_design_signals, apply_observations
from .project_contracts import apply_contracts
from .runtime_measurements import compare_measurements
from .contract_checks import scan_contract_python, scan_route_spelling, scan_contracts, scan_deploy_contracts, scan_small_layout
from .runtime_risks import scan_runtime_risks, scan_local_relationships, scan_client_failures, scan_navigation, scan_error_templates
from .asset_policy import scan_asset_sizes, match_policy
from .lifecycle_checks import scan_lifecycle_python, scan_local_api
from .integrity_checks import scan_integrity_configs, scan_integrity_python, scan_input_handlers, scan_migrations
from .consistency_checks import scan_consistency_python, scan_duplicate_routes, scan_contrast
from .workload_checks import scan_workload_python, scan_cycles
from .functional_checks import scan_functional_python, scan_functional_html, scan_form_routes, scan_project_configs
from .final_checks import scan_final_python, scan_final_html, scan_final_configs, scan_health, scan_local_imports

CATEGORIES = dict(S='Security', C='Code quality', P='Performance and hosting costs', F='Functional correctness', U='UI, UX and accessibility', D='Production readiness', V='Vibe-code-specific')
SOURCE = {'.py','.js','.jsx','.ts','.tsx','.vue','.html','.htm','.jinja','.jinja2','.j2','.sql','.css','.mjs','.cjs','.rules'}
JS = {'.js','.jsx','.ts','.tsx','.vue','.mjs','.cjs'}
HTML = {'.html','.htm'}

@dataclass(frozen=True)
class Finding:
    rule_id: str
    path: str
    line: int
    severity: str
    confidence: str
    explanation: str
    remediation: str
    evidence_kind: str = 'heuristic'

# (extensions, pattern, severity, explanation, remediation). Patterns are signals;
# no raw code/credential values are included in reports.
PATTERNS = {
'S02': ({'.py'}, r'\b(?:hashlib\.)?(?:md5|sha1)\s*\([^\n]*(?:password|passwd)', 'high', 'Weak hash used near a password expression.', 'Use an established password hashing library with Argon2id or scrypt.'),
'S06': (SOURCE, r'verify_signature["\']?\s*[:=]\s*(?:False|false)|algorithms\s*=\s*\[["\']none', 'high', 'JWT signature verification appears disabled.', 'Verify signatures and restrict accepted algorithms; test invalid tokens.'),
'S15': (SOURCE|{'.env','.json','.yml','.yaml'}, r'(?i)\b(?:api[_-]?key|access[_-]?token|client[_-]?secret)\s*["\']?\s*[:=]\s*["\'][A-Za-z0-9_\-+/]{16,}["\']', 'high', 'Potential literal API credential (value withheld).', 'Revoke and rotate real credentials and load them from protected environment settings.'),
'S16': (SOURCE|{'.env','.json','.yaml','.yml'}, r'(?i)(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?):\/\/[^\s:/@]+:[^\s/@]+@', 'high', 'Connection URL contains apparent credentials (value withheld).', 'Rotate real credentials and use environment-based connection settings.'),
'S18': (SOURCE|{'.env','.json'}, r'(?i)\b(?:secret_key|jwt_secret|session_secret)\s*["\']?\]?\s*[:=]\s*["\'][^"\'\n]{5,}["\']', 'high', 'Literal signing/session secret appears in source.', 'Use a strong environment-provided secret; rotate any exposed value.'),
'S19': (SOURCE|{'.pem','.key','.txt','.env'}, r'-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----', 'critical', 'Private key marker found; contents withheld.', 'Remove the key, rotate it if real, and inspect exposure history.'),
'S21': (SOURCE, r'(?i)\b(?:print|logger\.(?:info|debug|warning)|console\.log)\s*\([^\n]*(?:password|secret_key|access_token)\b', 'medium', 'Logging expression may include sensitive information.', 'Redact sensitive fields and add tests for log output.'),
'S22': (JS, r'(?i)(?:VITE_|NEXT_PUBLIC_|VUE_APP_)[A-Z0-9_]*(?:SECRET|PRIVATE_KEY|SERVICE_ROLE|PASSWORD)', 'high', 'Public frontend variable name suggests a private credential.', 'Keep actual private credentials on a trusted backend; distinguish public identifiers from secrets.'),
'S23': (SOURCE, r'(?i)\badmin_password\s*[:=]\s*["\'][^"\'\n]+["\']', 'high', 'Literal admin password may be present.', 'Remove default credentials and use secure administrator provisioning.'),
'S24': ({'.py'}, r'\.execute\s*\(\s*(?:f["\']|["\'][^\n]*["\']\s*\+)', 'high', 'SQL execution uses string construction; verify whether user input reaches it.', 'Use parameterized SQL or safe ORM expressions; test untrusted inputs.'),
'S25': (JS|HTML|{'.jinja','.jinja2','.j2'}, r'\b(?:innerHTML\s*=|v-html\s*=|dangerouslySetInnerHTML\s*=)|\|\s*safe\b', 'high', 'Raw HTML rendering bypasses normal escaping.', 'Use escaped text rendering or a vetted sanitizer for approved HTML.'),
'S28': ({'.py'}, r'\bshell\s*=\s*True\b|\bos\.system\s*\(', 'high', 'Shell execution pattern warrants input-flow review.', 'Use argument arrays with shell disabled; validate inputs.'),
'S32': ({'.py'}, r'\bpickle\.loads?\s*\(|\byaml\.load\s*\(', 'high', 'Potentially unsafe deserialization API.', 'Use safe formats and safe loaders; never deserialize untrusted executable objects.'),
'S33': ({'.py'}, r'render_template_string\s*\(\s*(?!["\'])\w', 'high', 'Dynamic template source needs trust-boundary review.', 'Render a fixed template and pass untrusted values as data.'),
'S35': ({'.py'}|JS, r'\b(?:eval|exec)\s*\(', 'high', 'Dynamic code execution call requires review.', 'Replace dynamic evaluation with explicit parsing or allowlisted operations.'),
'S39': ({'.py'}|JS|{'.json'}, r'(?i)(?:Access-Control-Allow-Origin["\']?\s*[:=]|origins\s*=|origin\s*:)\s*["\']\*["\']', 'medium', 'Wildcard CORS configuration detected.', 'Restrict origins where credentials or sensitive data are involved; verify actual deployment responses.'),
'S41': ({'.py'}, r'\bdebug\s*=\s*True\b|\bDEBUG\s*=\s*True\b', 'high', 'Debug setting enabled in source; confirm production cannot use it.', 'Disable debugging in production and separate development configuration.'),
'S43': ({'.py'}, r'\b(?:SESSION_COOKIE_SECURE|SESSION_COOKIE_HTTPONLY|JWT_COOKIE_SECURE)\b["\']?\s*[:=]\s*False', 'high', 'Cookie protection explicitly disabled.', 'Set appropriate Secure and HttpOnly flags and verify production behavior.'),
'S49': ({'.sql'}, r'(?i)\bdisable\s+row\s+level\s+security\b', 'high', 'SQL migration disables row-level security.', 'Review effective RLS and define least-privilege policies for sensitive tables.'),
'S50': ({'.rules'}, r'allow\s+(?:read|write|read\s*,\s*write)\s*:\s*if\s+true\s*;', 'high', 'Firebase rule permits unconditional access.', 'Restrict reads and writes using authenticated ownership and role conditions.'),
'S57': ({'.json'}, r'"(?:preinstall|postinstall|install)"\s*:\s*"[^"\n]*(?:curl|wget)\b', 'medium', 'Dependency lifecycle hook downloads content.', 'Review source and integrity; avoid untrusted download-and-execute hooks.'),
'C10': ({'.py'}, r'except[^\n]*:\s*pass\b', 'medium', 'Exception is silently swallowed.', 'Handle expected exceptions explicitly and report unexpected failures.'),
'C20': (SOURCE, r'(?i)(?:#|//|/\*)\s*(?:TODO|FIXME)\b', 'low', 'TODO/FIXME marker found.', 'Determine if unfinished behavior blocks release; implement and test it if needed.'),
'P03': ({'.py','.sql'}|JS, r'(?i)\bSELECT\s+\*\s+FROM\b', 'low', 'Wildcard SQL selection may retrieve unnecessary fields.', 'Select only needed columns if appropriate; benchmark impact.'),
'P04': ({'.py'}, r'\b(?:query|session\.query\([^\n]+?\))\.all\s*\(', 'medium', 'Potential unbounded ORM query; pagination may be needed.', 'Trace callers and add bounded pagination where result size can grow.'),
'P07': ({'.py'}, r'\btime\.sleep\s*\(', 'low', 'Blocking sleep requires context review.', 'Avoid blocking request/event-loop paths; use suitable scheduling.'),
'P20': (JS, r'\bsetInterval\s*\(', 'low', 'Periodic client polling may generate avoidable requests.', 'Review interval, cleanup, visibility handling, and request costs.'),
'D05': (SOURCE|{'.json','.yaml','.yml'}, r'https?://(?:localhost|127\.0\.0\.1)(?::\d+)?', 'low', 'Localhost URL in source/configuration.', 'Use environment-specific settings; retain localhost only for intentional development use.'),
'D06': (SOURCE, r'["\'](?:[A-Za-z]:\\Users\\|/home/[^/]+/|/Users/[^/]+/)', 'low', 'Machine-specific absolute path.', 'Use project-relative or configurable paths.'),
'D17': ({'.yml','.yaml'}, r'\bprivileged\s*:\s*true\b', 'high', 'Container privileged mode is enabled.', 'Remove unnecessary privileges and run with least privilege.'),
'V04': (SOURCE, r'(?i)(?:#|//|/\*)\s*(?:placeholder|implement later|not implemented)\b', 'medium', 'Placeholder implementation marker.', 'Verify required behavior and implement the missing feature or remove misleading UI.'),
'V09': ({'.py'}|JS, r'\bverify\s*=\s*False\b|\brejectUnauthorized\s*:\s*false\b|\bWTF_CSRF_ENABLED\b["\']?\s*[:=]\s*False', 'high', 'A security verification control appears disabled.', 'Restore verification and correct the underlying integration problem.'),
'V17': ({'.sql'}, r'(?i)\b(?:using|with\s+check)\s*\(\s*true\s*\)', 'high', 'Unconditional SQL policy expression; effective permissions need review.', 'Validate roles and ownership conditions against intended access.'),
}

class Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags = []
    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs), self.getpos()[0]))


def scan_patterns(snapshot, evaluated, add):
    for rid,(extensions,pattern,severity,explanation,remediation) in PATTERNS.items():
        for path,text in snapshot.files.items():
            if any(p in {'tests','examples'} for p in PurePosixPath(path).parts):
                continue
            base = PurePosixPath(path).name.lower()
            suffix = '.env' if base == '.env' or base.startswith('.env.') else PurePosixPath(path).suffix.lower()
            if suffix not in extensions:
                continue
            evaluated.add(rid)
            for match in islice(re.finditer(pattern,text), 50):
                add(rid,path,text.count('\n',0,match.start())+1,severity,explanation,remediation)


def scan_structure(names, evaluated, complete, add):
    evaluated.update({'S17','D01','D03','D04','D13','D14','C06'})
    complete.update({'D01','D03','C06'})
    for path in sorted(names):
        base=PurePosixPath(path).name
        if (base=='.env' or base.startswith('.env.')) and base not in {'.env.example','.env.sample','.env.template'}:
            add('S17',path,1,'high','Environment file is included in scan input; may contain secrets. Git tracking not verified.','Keep private environment files out of shared source and rotate exposed credentials.','high')
        if base.endswith(('.pem','.key')):
            evaluated.add('S19')
            add('S19',path,1,'medium','Key-like filename found; contents and sensitivity not verified.','Confirm whether it is a private key; remove and rotate if exposed.')
    for rid,found,msg,fix in [
        ('D01','.gitignore' in names,'Root .gitignore missing.','Add appropriate ignore rules for source control.'),
        ('D03',any('/' not in p and p.lower().startswith('readme') for p in names),'Root README missing.','Document setup, usage and limitations.'),
        ('D04',bool(names & {'pyproject.toml','requirements.txt','package.json','Pipfile','setup.py','Cargo.toml','go.mod'}),'No recognized root dependency manifest.','Document dependencies or explain why the project has none.'),
        ('D13',any(p.startswith('tests/') or PurePosixPath(p).name.startswith('test_') for p in names),'No recognized automated test files.','Add regression tests or identify the existing test suite.'),
        ('D14',any(p.startswith('.github/workflows/') for p in names) or '.gitlab-ci.yml' in names,'No recognized CI configuration.','Add CI checks if applicable.')]:
        if not found:
            add(rid,'(project)',1,'low',msg,fix,'high' if rid in complete else 'medium')


def scan_python(path,text,evaluated,add):
    try:
        tree=ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        evaluated.add('D15')
        add('D15',path,1,'high','Python syntax could not be parsed.','Verify Python version and correct syntax before release.','high')
        return
    scan_security(path, tree, evaluated, add)
    scan_quality(path, tree, evaluated, add)
    scan_performance(path, tree, evaluated, add)
    scan_vibe(path, tree, evaluated, add)
    scan_extra(path, tree, evaluated, add)
    scan_expanded_python(path, tree, evaluated, add)
    scan_final_python(path, tree, evaluated, add)
    scan_workload_python(path, tree, evaluated, add)
    scan_functional_python(path, tree, evaluated, add)
    scan_consistency_python(path, tree, evaluated, add)
    scan_integrity_python(path, tree, evaluated, add)
    scan_lifecycle_python(path, tree, evaluated, add)
    scan_runtime_risks(path, tree, evaluated, add)
    scan_contract_python(path, tree, evaluated, add)
    scan_design_signals(path, tree, evaluated, add)
    evaluated.update({'D15','C05','C07','C10','V06'})
    for node in ast.walk(tree):
        if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)):
            if node.end_lineno-node.lineno+1>80:
                add('C05',path,node.lineno,'low','Function exceeds 80 lines.','Review cohesion; extract focused helpers where appropriate.')
            complexity=1+sum(isinstance(n,(ast.If,ast.For,ast.While,ast.ExceptHandler,ast.IfExp,ast.AsyncFor)) for n in ast.walk(node))
            if complexity>15:
                add('C07',path,node.lineno,'medium','Function has more than 15 approximate decision points.','Simplify control flow and add branch coverage.')
            body=[n for n in node.body if not (isinstance(n,ast.Expr) and isinstance(n.value,ast.Constant) and isinstance(n.value.value,str))]
            if body and all(isinstance(n,ast.Pass) or isinstance(n,ast.Expr) and isinstance(n.value,ast.Constant) and n.value.value is Ellipsis for n in body):
                add('V06',path,node.lineno,'medium','Function body contains only placeholders.','Verify whether intentional abstraction; implement required behavior.')
        if isinstance(node,ast.ExceptHandler) and len(node.body)==1 and isinstance(node.body[0],ast.Pass):
            add('C10',path,node.lineno,'medium','Exception handler contains only pass.','Handle or report the exception appropriately.')


def scan_html(path,text,names,evaluated,add):
    evaluated.update({'U01','U04','U14','F01'})
    scan_accessibility(path,text,evaluated,add)
    scan_expanded_html(path,text,evaluated,add)
    scan_final_html(path,text,evaluated,add)
    scan_functional_html(path,text,evaluated,add)
    scan_contrast(path,text,evaluated,add)
    scan_input_handlers(path,text,evaluated,add)
    page=Page(); page.feed(text); page.close()
    tags=page.tags
    if not any(t=='meta' and a.get('name')=='viewport' for t,a,l in tags):
        add('U01',path,1,'medium','Viewport metadata missing.','Add viewport metadata and test responsive layouts.','high')
    if not any(t=='title' for t,a,l in tags) or not any(t=='meta' and a.get('name')=='description' for t,a,l in tags):
        add('U14',path,1,'low','Page title or description metadata absent.','Add descriptive unique title and metadata.','high')
    for tag,attrs,line in tags:
        if tag=='img' and 'alt' not in attrs:
            add('U04',path,line,'medium','Image has no alt attribute.','Add descriptive alt text, or empty alt for decorative images.','high')
        if tag=='a' and attrs.get('href'):
            try: u=urlsplit(attrs['href'])
            except ValueError: continue
            if u.scheme or u.netloc or not u.path or u.path.startswith('/') or any(c in u.path for c in '{}%'):
                continue
            dest=posixpath.normpath(posixpath.join(posixpath.dirname(path),u.path))
            if dest not in names and dest.rstrip('/')+'/index.html' not in names:
                add('F01',path,line,'medium','Relative link target not found in supplied files.','Verify route or correct the relative target.')


def scan_sources(source,names,evaluated,add):
    for path,text in source.items():
        if len(text.splitlines())>800:
            add('C06',path,1,'low','Source file exceeds 800 lines.','Review cohesion and split only where it improves maintainability.','high')
        if path.endswith('.py'):
            scan_python(path,text,evaluated,add)
        if PurePosixPath(path).suffix.lower() in HTML:
            scan_html(path,text,names,evaluated,add)



def rule_method(rid, hits, evaluated):
    if rid not in evaluated and not hits:
        return 'not implemented or requires additional evidence'
    if rid in {'S13','S20','S54','C14','C23','F10','F11','D09'}:
        return 'user-supplied review evidence or explicit budget'
    if rid in {'F19','C22','V20','V12','V13'}:
        return 'user-declared project contract'
    if rid in {'P06','P11','P19','P22','P24','P26','P27'}:
        return 'user-supplied runtime measurements'
    if rid in {'S52','S53','D22'}:
        return 'user-supplied dependency policy'
    if rid == 'S51':
        return 'user-supplied advisory evidence'
    if rid in {'P16','P17'}:
        return 'asset size metadata'
    return 'bounded static heuristic'


def rule_status(rid, hits, evaluated, complete, skipped):
    if hits:
        return 'needs_review'
    if rid in complete and not skipped:
        return 'no_issue_detected'
    return 'no_signal' if rid in evaluated else 'not_verified'


def finalize_rules(rules, findings, evaluated, complete, skipped):
    unique = {}
    severity_order = {'low': 0, 'medium': 1, 'high': 2, 'critical': 3}
    evidence_order = {'heuristic': 0, 'local_data_flow': 1}
    def rank(finding):
        return severity_order[finding.severity], evidence_order.get(finding.evidence_kind, 0)
    for finding in findings:
        key = (finding.rule_id, finding.path, finding.line)
        previous = unique.get(key)
        if previous is None or rank(finding) > rank(previous):
            unique[key] = finding
    findings=sorted(unique.values(),key=lambda f:(f.rule_id,f.path,f.line))
    by_rule={r['id']:[] for r in rules}
    for f in findings:
        item = asdict(f)
        item['fingerprint'] = fingerprint(item, '')
        by_rule[f.rule_id].append(item)
    for rule in rules:
        rid=rule['id']; hits=by_rule[rid]
        rule.update(category=CATEGORIES[rid[0]],status=rule_status(rid,hits,evaluated,complete,skipped),findings=hits,method=rule_method(rid,hits,evaluated))
    return len(findings)

def scan(snapshot, advisories=None, policy=None, measurements=None, contracts=None, review_evidence=None):
    rules = json.loads(files('aftercompile').joinpath('rules.json').read_text(encoding='utf-8'))
    findings = []
    evaluated = set()
    complete = set()
    names = snapshot.names
    source = {n:t for n,t in snapshot.files.items() if PurePosixPath(n).suffix.lower() in SOURCE and not any(p in {'tests','examples'} for p in PurePosixPath(n).parts)}
    def add(rid,path,line,severity,explanation,remediation,confidence='medium',evidence_kind='heuristic'):
        findings.append(Finding(rid,path,line,severity,confidence,explanation,remediation,evidence_kind))
    scan_patterns(snapshot,evaluated,add)
    scan_asset_sizes(snapshot,evaluated,add)
    scan_structure(names,evaluated,complete,add)
    scan_manifests(snapshot,evaluated,add)
    scan_deployment(snapshot,evaluated,add)
    scan_environment(snapshot,evaluated,add)
    scan_expanded_configs(snapshot,evaluated,add)
    scan_final_configs(snapshot,evaluated,add)
    scan_project_configs(snapshot,evaluated,add)
    scan_integrity_configs(snapshot,evaluated,add)
    scan_deploy_contracts(snapshot,evaluated,add)
    for path,text in source.items():
        scan_small_layout(path,text,evaluated,add)
    scan_sources(source,names,evaluated,add)
    scan_test_quality(snapshot,evaluated,add)
    scan_routes(source,snapshot.skipped,evaluated,add)
    scan_health(source,snapshot.skipped,evaluated,add)
    scan_local_imports(source,names,snapshot.skipped,evaluated,add)
    scan_cycles(source,snapshot.skipped,evaluated,add)
    scan_form_routes(source,snapshot.skipped,evaluated,add)
    scan_duplicate_routes(source,snapshot.skipped,evaluated,add)
    scan_migrations(source,names,snapshot.skipped,evaluated,add)
    scan_local_api(source,snapshot.skipped,evaluated,add)
    scan_local_relationships(source,snapshot.skipped,evaluated,add)
    scan_client_failures(source,evaluated,add)
    scan_navigation(source,evaluated,add)
    scan_error_templates(source,names,snapshot.skipped,evaluated,add)
    scan_route_spelling(source,snapshot.skipped,evaluated,add)
    scan_contracts(source,snapshot.skipped,evaluated,add)
    advisory_metadata = match_advisories(snapshot,advisories,evaluated,add) if advisories is not None else None
    policy_metadata = match_policy(snapshot,policy,evaluated,add) if policy is not None else None
    measurement_metadata = compare_measurements(snapshot,measurements,evaluated,add) if measurements is not None else None
    contract_metadata = apply_contracts(snapshot,contracts,evaluated,add) if contracts is not None else None
    review_metadata = apply_observations(snapshot,review_evidence,evaluated,add) if review_evidence is not None else None
    finding_count = finalize_rules(rules,findings,evaluated,complete,snapshot.skipped)
    return {'schema_version':1,'scanner_version':__version__,'advisory_input':advisory_metadata,'dependency_policy':policy_metadata,'runtime_measurements':measurement_metadata,'project_contracts':contract_metadata,'review_evidence':review_metadata,'files_read':len(snapshot.files),'files_skipped':snapshot.skipped,'rules':rules,'finding_count':finding_count,'summary':{s:sum(r['status']==s for r in rules) for s in ['needs_review','no_issue_detected','no_signal','not_verified']},'catalogue_count':len(rules),'rules_evaluated':len(evaluated)}

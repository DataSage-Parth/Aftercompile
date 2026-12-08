from . import __version__
import argparse
import json
from pathlib import Path
import sys
import zipfile
from .source import load
from .engine import scan
from .report import generate
from .outputs import default_output
from .browser import open_report
from .architecture import build_architecture, write_architecture
from .requirements import load_spec, verify_requirements, write_requirements
from .cost import estimate
from .regression import compare_reports
from .benchmark import run_benchmark
from .release_gate import assess


def read_audit(path):
    with Path(path).open('rb') as stream:
        raw = stream.read(32 * 1024 * 1024 + 1)
    if len(raw) > 32 * 1024 * 1024:
        raise ValueError('Audit report exceeds 32 MiB')
    return json.loads(raw.decode('utf-8-sig'))


def main(argv=None):
    parser=argparse.ArgumentParser(prog='aftercompile', description='Local-first application audit; no project execution')
    parser.add_argument('--version', action='version', version=__version__)
    sub=parser.add_subparsers(dest='command',required=True)
    run=sub.add_parser('scan',help='Scan a directory or ZIP archive')
    run.add_argument('target'); run.add_argument('-o','--output',help='Override automatic target/aftercompile report location')
    run.add_argument('--review-evidence',help='Optional redacted external review observations JSON')
    run.add_argument('--project-contracts',help='Optional explicit project contract JSON')
    run.add_argument('--runtime-measurements',help='Optional local measured workload and budget JSON')
    run.add_argument('--dependency-policy',help='Optional local exact-version dependency policy JSON')
    run.add_argument('--advisories',help='Optional local exact-version advisory JSON')
    run.add_argument('--no-open',action='store_true',help='Do not automatically open the generated HTML report')
    run.add_argument('--fail-on-high',action='store_true',help='Return 1 for high/critical signals (review required)')
    mapping=sub.add_parser('map',help='Build a static architecture inventory')
    mapping.add_argument('target'); mapping.add_argument('-o','--output',default='architecture-results')
    verification=sub.add_parser('verify',help='Check explicit requirements against static evidence')
    verification.add_argument('target'); verification.add_argument('--requirements',required=True)
    verification.add_argument('-o','--output',default='requirements-results')
    cost=sub.add_parser('cost',help='Estimate resource usage from workload assumptions')
    cost.add_argument('workload')
    regression=sub.add_parser('regress',help='Compare findings with line-shift-tolerant fingerprints')
    regression.add_argument('before'); regression.add_argument('after')
    sub.add_parser('benchmark',help='Run bundled targeted synthetic fixtures')
    readiness=sub.add_parser('readiness',help='Review audit evidence and release blockers')
    readiness.add_argument('report')
    compare=sub.add_parser('compare',help='Compare two JSON reports by rule, path and line')
    compare.add_argument('before'); compare.add_argument('after')
    args=parser.parse_args(argv)
    try:
        if args.command=='benchmark':
            result=run_benchmark()
            print(json.dumps(result,indent=2))
            return int(bool(result['counts']['fp'] or result['counts']['fn']))
        if args.command=='readiness':
            result=assess(read_audit(args.report))
            print(json.dumps(result,indent=2))
            return int(result['status']=='not_ready')
        if args.command=='cost':
            print(json.dumps(estimate(load_spec(args.workload)),indent=2))
            return 0
        if args.command=='regress':
            print(json.dumps(compare_reports(read_audit(args.before),read_audit(args.after)),indent=2))
            return 0
        if args.command=='verify':
            result=verify_requirements(load(args.target),load_spec(args.requirements))
            write_requirements(result,args.output)
            print('Requirements:',json.dumps(result['summary']))
            return 0
        if args.command=='map':
            graph=build_architecture(load(args.target)); write_architecture(graph,args.output)
            print(f"{len(graph['nodes'])} nodes | {len(graph['edges'])} candidate connections")
            print('Architecture written to',Path(args.output).resolve())
            return 0
        if args.command=='compare':
            def items(path):
                report=json.loads(Path(path).read_text(encoding='utf-8'))
                return {(r['id'],f['path'],f['line']) for r in report['rules'] for f in r['findings']}
            before,after=items(args.before),items(args.after)
            print(json.dumps({'no_longer_reported':sorted(before-after),'newly_reported':sorted(after-before),'unchanged':sorted(before&after),'note':'Line shifts can change identity; disappearance is not proof of a fix.'},indent=2))
            return 0
        output = Path(args.output) if args.output else default_output(args.target)
        result=scan(load(args.target),advisories=read_audit(args.advisories) if args.advisories else None,policy=read_audit(args.dependency_policy) if args.dependency_policy else None,measurements=read_audit(args.runtime_measurements) if args.runtime_measurements else None,contracts=read_audit(args.project_contracts) if args.project_contracts else None,review_evidence=read_audit(args.review_evidence) if args.review_evidence else None); generate(result,output)
        print(f"{result['catalogue_count']} catalogue entries | {result['rules_evaluated']} evaluated | {result['finding_count']} findings")
        print('Status:',json.dumps(result['summary']))
        print('Reports written to',output.resolve())
        if not args.no_open:
            if open_report(output):
                print('Opened HTML report in your default browser.')
            else:
                print('Open manually:', (output / 'report.html').resolve())
        if args.fail_on_high and any(f['severity'] in {'high','critical'} for r in result['rules'] for f in r['findings']): return 1
        return 0
    except (OSError,ValueError,RuntimeError,KeyError,zipfile.BadZipFile) as e:
        print(f'Scan failed: {type(e).__name__}',file=sys.stderr)
        return 2

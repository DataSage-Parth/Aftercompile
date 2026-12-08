from . import __version__
import argparse
import json
from pathlib import Path
import sys
import zipfile
from .source import load
from .engine import scan
from .report import generate
from .architecture import build_architecture, write_architecture
from .requirements import load_spec, verify_requirements, write_requirements


def main(argv=None):
    parser=argparse.ArgumentParser(prog='aftercompile', description='Local-first application audit; no project execution')
    parser.add_argument('--version', action='version', version=__version__)
    sub=parser.add_subparsers(dest='command',required=True)
    run=sub.add_parser('scan',help='Scan a directory or ZIP archive')
    run.add_argument('target'); run.add_argument('-o','--output',default='audit-results')
    run.add_argument('--fail-on-high',action='store_true',help='Return 1 for high/critical signals (review required)')
    mapping=sub.add_parser('map',help='Build a static architecture inventory')
    mapping.add_argument('target'); mapping.add_argument('-o','--output',default='architecture-results')
    verification=sub.add_parser('verify',help='Check explicit requirements against static evidence')
    verification.add_argument('target'); verification.add_argument('--requirements',required=True)
    verification.add_argument('-o','--output',default='requirements-results')
    compare=sub.add_parser('compare',help='Compare two JSON reports by rule, path and line')
    compare.add_argument('before'); compare.add_argument('after')
    args=parser.parse_args(argv)
    try:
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
        result=scan(load(args.target)); generate(result,args.output)
        print(f"{result['catalogue_count']} catalogue entries | {result['rules_evaluated']} evaluated | {result['finding_count']} findings")
        print('Status:',json.dumps(result['summary']))
        print('Reports written to',Path(args.output).resolve())
        if args.fail_on_high and any(f['severity'] in {'high','critical'} for r in result['rules'] for f in r['findings']): return 1
        return 0
    except (OSError,ValueError,RuntimeError,KeyError,zipfile.BadZipFile) as e:
        print(f'Scan failed: {type(e).__name__}',file=sys.stderr)
        return 2

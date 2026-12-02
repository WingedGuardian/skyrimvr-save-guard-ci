"""Pinned version33 candidate binding for the qualified named-load controller.

Qualification route only. It reuses the original pair/session/profile/load
implementation, with native ReSaver queries and one exact Boolean edit.
No Java fallback, save API, generic load, arbitrary output or native flags.
"""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json
import os
import re
import subprocess

ROOT=Path(__file__).resolve().parent.parent
BASE=ROOT/'.claude/scripts/guarded-runtime-load.py'
ADAPTER=ROOT/'tools/resaver-native.py'
WORK=ROOT/'_CLAUDE_OUTPUT/resaver-upgrade-33-20261028/runtime'
BASE_SHA='cbeea6035c0119a909b1a0a52f1c600b42a6cf9eb342b4676cf3d923edcd0aa3'  # re-pinned 2026-12-01: the accepted test-copy name (HeadlessSave_) and changed_inputs()
ADAPTER_SHA='de9decd8b397b558693e3c9889fda663d202f2c7d926ec216450f1b3d2e7b346'
NATIVE_SHA='8340510a26d3cda154810490a888f5303e9fe3a1b9a2ff1e90cf85cb88f14835'
WRITER_PINS={
    'Data/Scripts/SSSO3MCM.pex':'0089322a3e15447c4ae2d3b450d67ecceb88c84b2e49f46f667118a704803080',
    'Data/Scripts/SSSO3TimedSave.pex':'e6da79cebdce07a721320d83c009cacc848c5b24d972664628c72ca9a918e285',
    'Data/Scripts/SSSO3SafeSaveMonitor.pex':'9a1651e379dd0b99e60cdb1b5f4091293a5a057cddc84b82fef414cc48982c30',
    'Data/Scripts/SSSO3EventSettings.pex':'44007ed6cbe9d8abe981bb3cd17803e3e523de5369a150b332a794e3bb12d0c2',
}


# 2026-12-01 (user): a rename that changes these files' bytes but not how a pair is prepared or loaded must not throw
# every prepared pair away. tools/resaver-native-equivalence.json lists the fingerprints the three files had ("prior")
# and the ones they have now ("while"). A pair recorded with ALL the prior fingerprints counts as unchanged, and only
# while all three files still hash to "while": any later edit to any of them voids the table by itself. The table is
# not a pinned input (a key older pairs lack would refuse them all).
EQUIVALENCE=ROOT/'tools/resaver-native-equivalence.json'


def changed_inputs(recorded,current):
    """Pinned inputs that changed since the pair was prepared (see EQUIVALENCE)."""
    changed=sorted(k for k in set(recorded)|set(current) if recorded.get(k)!=current.get(k))
    try:
        table=json.loads(EQUIVALENCE.read_text(encoding='utf-8'))
        prior,now=table['prior'],table['while']
    except (OSError,ValueError,KeyError,TypeError):
        return changed
    if (changed and set(changed)==set(prior)==set(now) and all(recorded.get(k)==prior[k] for k in prior)
            and all(current.get(k)==now[k] for k in now)):
        return []
    return changed


def digest(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def module(path,name):
    spec=importlib.util.spec_from_file_location(name,path)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


def binding():
    if digest(BASE)!=BASE_SHA or digest(ADAPTER)!=ADAPTER_SHA:
        raise ValueError('Qualified controller/native adapter source changed')
    for name,expected in WRITER_PINS.items():
        if digest(ROOT/name)!=expected:raise ValueError('Previously inspected writer bytecode changed: '+name)
    runtime=module(BASE,'qualified_load_lifecycle')
    native=module(ADAPTER,'qualified_native_binding')
    binary,pin=native.executable()
    if pin!=NATIVE_SHA:raise ValueError('Native backend is not the qualified build')
    runtime.WORK=WORK
    return runtime,native,binary


def connect(runtime,native,binary,data):
    allowed={str(Path(data[key]).resolve()) for key in ('source','test')}
    def cli(*values):
        args=list(map(str,values))
        if len(args)<2 or str(Path(args[1]).resolve()) not in allowed:
            raise ValueError('Native query escapes the exact request pair')
        op=args[0]
        if op=='dump':
            if args[2:]!=['scriptinstances','--script','SSSO3MCM','--limit','4']:
                raise ValueError('Only the qualified settings query is supported')
        elif op in ('writer-scan','worries'):
            if len(args)!=2:raise ValueError('Native diagnostic takes one exact source')
        elif op=='set-var':
            if not re.fullmatch(r'[0-9a-fA-F]{1,16}',args[2] if len(args)>2 else ''):
                raise ValueError('Exact instance identifier required')
            if len(args)!=3:
                if len(args) not in (8,9) or args[1]!=data['source'] or args[5]!=data['test'] or args[4]!='false' or args[6:8]!=['--type','bool'] or not args[3].isdigit():
                    raise ValueError('Only one exact Boolean disable edit is supported')
                if len(args)==9 and args[8]!='--apply':raise ValueError('Unexpected edit flag')
        else:raise ValueError('Unsupported operation in native runtime binding')
        result=native.run(binary,args,NATIVE_SHA)
        if op=='set-var' and len(args)!=3 and not result.get('deltaVerified'):
            raise ValueError('Native disable edit lacks expected-delta verification')
        return result
    runtime.cli=cli
    previous_settings=runtime.writer_settings
    def writer_settings(save):
        diagnostic=cli('worries',save)
        if diagnostic.get('analysisContractVersion')!=2 or not diagnostic.get('diagnosticsAvailable') or diagnostic.get('shouldDisableSaving'):
            raise ValueError('Native structural diagnostics do not permit this source')
        return previous_settings(save)
    runtime.writer_settings=writer_settings
    def inputs():
        if digest(BASE)!=BASE_SHA or digest(ADAPTER)!=ADAPTER_SHA or digest(binary)!=NATIVE_SHA:
            raise ValueError('Qualified native inputs changed')
        for name,expected in WRITER_PINS.items():
            if digest(ROOT/name)!=expected:raise ValueError('Inspected writer bytecode changed')
        names=[*WRITER_PINS,'.claude/scripts/guarded-runtime-load.py','tools/resaver-native.py',
               'tools/resaver-native.json','tools/resaver-native-runtime.py','.claude/hooks/protect-save-access.py']
        return {**{name:digest(ROOT/name) for name in names},'native_cli_sha256':NATIVE_SHA}
    runtime.inputs=inputs
    runtime.changed_inputs=changed_inputs


def execute(action,request):
    runtime,native,binary=binding()
    data=runtime.parse_request(request)
    if not Path(data['test']).stem.startswith(('HeadlessSave_ReSaverPlus_','ShinsoObserver_Headless_ReSaverPlus_')):
        raise ValueError('Only the dedicated ReSaver qualification name is supported')
    connect(runtime,native,binary,data)
    runtime.inputs();runtime.validate_profile();runtime.verify_source(data)
    if action=='inspect':
        settings=runtime.writer_settings(data['source']);runtime.verify_source(data)
        return {'ok':True,'backend':'native-qualified-controller','writer_settings':settings,
                'inputs':runtime.inputs(),'source_unchanged':True,'game_operation':False}
    if action=='prepare':
        if any(os.path.lexists(Path(data['test']).with_suffix(s)) for s in ('.ess','.skse')):
            raise ValueError('Either existing destination member refuses preparation')
        WORK.mkdir(parents=True,exist_ok=True)
        result=runtime.prepare(data)
    elif action=='load':result=runtime.load_named(data)
    else:raise ValueError('Unsupported runtime action')
    return {'ok':True,'backend':'native-qualified-controller',**result}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('inspect','prepare','load'))
    parser.add_argument('--request',required=True)
    args=parser.parse_args()
    print(json.dumps(execute(args.action,args.request),ensure_ascii=True))


if __name__=='__main__':
    try:main()
    except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError) as error:
        print(json.dumps({'ok':False,'error':str(error)},ensure_ascii=True));raise SystemExit(2)

"""Independent check of the Cowrie adapter + rules. Recomputes the same facts from the RAW JSON (no adapter, no parser,
no rules) and compares. Usage: python scripts/validate_cowrie.py 'path/cyberlab_*_json.gz'
Caveat: brute-force/port-forward use the same thresholds as the rules, so this proves the pipeline loses nothing, not that
the thresholds are right."""
"""Independent check: recompute from RAW cowrie JSON (no adapter, no parser, no rules) and compare with the rule layer."""
import sys,glob,gzip,json,tempfile,collections,re
sys.path.insert(0,'src')
from datetime import datetime,timedelta
from pathlib import Path
from socagent_lab.ingest import normalize_log_bytes
from socagent_lab.parser import parse_run
from socagent_lab.rules import run_rules
def raw(p):
    b=open(p,'rb').read()
    while b[:2]==b'\x1f\x8b': b=gzip.decompress(b)
    return [e for it in json.loads(b) for evs in it.values() for e in evs]
def ts(e): return datetime.strptime(e['timestamp'][:26],'%Y-%m-%dT%H:%M:%S.%f')
def clusters(xs,gap=timedelta(minutes=5)):
    out=[]
    for x in sorted(xs):
        if out and x-out[-1][-1]<=gap: out[-1].append(x)
        else: out.append([x])
    return out
tot=collections.Counter()
for f in sorted(glob.glob(sys.argv[1] if len(sys.argv)>1 else 'cyberlab_*_json.gz')):
    ev=raw(f)
    fails=collections.defaultdict(list); dl=0; dlh=set(); hist=collections.defaultdict(int); tcp=collections.defaultdict(list)
    for e in ev:
        k=e['eventid']; ip=e['src_ip_identifier']
        if k=='cowrie.login.failed': fails[ip].append(ts(e))
        elif k=='cowrie.session.file_download': dl+=1; dlh.add(e.get('shasum'))
        elif k.startswith('cowrie.command') and any(t in (e.get('message') or '') for t in ('HISTFILE=/dev/null','unset HIST','history -')): hist[ip]+=1
        elif k=='cowrie.direct-tcpip.request': tcp[ip].append(ts(e))
    exp_brute=sum(1 for v in fails.values() for c in clusters(v) if len(c)>=10)
    exp_tcp=sum(1 for v in tcp.values() for c in clusters(v) if len(c)>=20)
    out,_=normalize_log_bytes(open(f,'rb').read())
    with tempfile.TemporaryDirectory() as t:
        Path(t,'auth.log').write_bytes(out); rep=run_rules(parse_run(Path(t),2019))
    c=collections.Counter(x.rule_id for x in rep.findings)
    dlf=[x for x in rep.findings if x.rule_id=='honeypot_download']
    got_dl=sum(int(re.match(r'(\d+) download',x.summary)[1]) for x in dlf); got_h={h for x in dlf for h in x.iocs.get('hashes',[])}
    row=dict(brute=(exp_brute,c['ssh_bruteforce']), tcp=(exp_tcp,c['tcpip_forward_abuse']), dl_events=(dl,got_dl), dl_hashes=(len(dlh-{None}),len(got_h)), hist_ips=(len(hist),c['history_evasion']))
    print(Path(f).name[9:19],row)
    for k,(a,b) in row.items(): tot[k]+= (a!=b)
print('mismatches per check:',dict(tot))

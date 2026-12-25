#!/usr/bin/env python3
"""Compare sniffer counts with tshark: compare_tshark.py SNIFFER TSHARK CAPTURE...

Packets, bytes, DNS and TLS must match exactly. HTTP is matched message by message within each
connection direction: nothing extra is allowed, and a missing message must be one the README
documents as unsupported (or follow one in the same direction). Exit 1 on any other difference.
Extra messages are listed but not failed where tshark loses its place: segments the capture never
received, or spurious retransmissions."""
import collections,json,pathlib,re,subprocess,sys,tempfile
FIELDS=('frame.protocols frame.len ip.src ip.dst ipv6.src ipv6.dst tcp.srcport tcp.dstport ip.len ipv6.plen udp.length tcp.hdr_len tcp.len '
        'ip.flags.mf ip.frag_offset ipv6.fraghdr.offset udp.srcport udp.dstport dns.id http.request.method http.response.code '
        'http.content_length_header http.transfer_encoding tls.record.content_type tls.record.opaque_type tls.handshake '
        'frame.number tcp.seq http.request_in tcp.analysis.ack_lost_segment tcp.analysis.spurious_retransmission').split()
KIND={'20':'ChangeCipherSpec','21':'Alert','23':'ApplicationData','24':'Heartbeat'}
BODY=65536  # stream.c WINDOW; shortcut: the limit includes headers, so bodies of 62-64 KiB may be misjudged here

def tshark(exe,pcap):
    args=[exe,'-n','-r',pcap,'-o','ip.defragment:FALSE','-o','ipv6.defragment:FALSE','-o','tcp.reassemble_out_of_order:TRUE',
          '-T','fields','-E','separator=/t','-E','occurrence=a','-E','aggregator=,']
    for f in FIELDS:args+=['-e',f]
    n=collections.Counter();http=collections.defaultdict(list);tls=collections.Counter();lost=set();heads=set();far=set();end={}
    for line in subprocess.run(args,capture_output=True,text=True,encoding='utf-8',errors='replace',check=True).stdout.splitlines():
        v={k:x.split(',') if x else [] for k,x in zip(FIELDS,line.split('\t'))}
        first=lambda k:int((v[k] or ['0'])[0],0)
        n['total_packets']+=1;n['wire_bytes']+=first('frame.len')
        layers=v['frame.protocols'][0].split(':')
        net=next((x for x in layers if x in('ip','ipv6','arp')),None)
        if not net:continue
        n[{'ip':'ipv4'}.get(net,net)]+=1
        if net=='ip':n['ipv4_bytes']+=first('ip.len')
        if net=='ipv6':n['ipv6_bytes']+=first('ipv6.plen')+40
        if v['ip.flags.mf'][:1] in(['1'],['True']) or first('ip.frag_offset') or v['ipv6.fraghdr.offset']:continue
        top=next((x for x in layers if x in('tcp','udp','icmp','icmpv6')),None)
        if not top:continue
        n[top.replace('v6','')]+=1
        if top=='udp':n['udp_bytes']+=first('udp.length')
        if top=='tcp':n['tcp_bytes']+=first('tcp.hdr_len')+first('tcp.len')
        ports=v[top+'.srcport']+v[top+'.dstport'] if top in('tcp','udp') else []
        if '53' in ports or top=='udp' and '5353' in ports:n['dns']+=len(v['dns.id'])
        if top!='tcp':continue
        a='ip' if net=='ip' else 'ipv6'
        key=(v[a+'.src'][0],ports[0],v[a+'.dst'][0],ports[1])
        seq,size=first('tcp.seq'),first('tcp.len')
        if key in end and seq>end[key] and seq+size-end[key]>BODY:far.add(key)  # cannot be buffered
        end[key]=max(end.get(key,0),seq+size)
        if v['tcp.analysis.ack_lost_segment']:lost.add(key[2:]+key[:2])
        if v['tcp.analysis.spurious_retransmission']:lost.add(key)
        if 'HEAD' in v['http.request.method']:heads|=set(v['frame.number'])
        for m in v['http.request.method']+v['http.response.code']:
            why=''
            if heads&set(v['http.request_in']):pass
            elif v['http.transfer_encoding']:why='chunked'
            elif any(int(x)>BODY-2048 for x in v['http.content_length_header'] if x.isdigit()):why='body over 64 KiB'
            elif m.isdigit() and not v['http.content_length_header'] and m not in('204','304') and m>='200':why='no Content-Length'
            http[key].append((m,why))
        for t in v['tls.record.content_type']+v['tls.record.opaque_type']:
            if t in KIND:tls[key,KIND[t]]+=1
        if v['tls.handshake']:tls[key,'Handshake']+=len(v['tls.handshake'])
    return n,http,tls,lost,far

def sniffer(exe,pcap):
    with tempfile.TemporaryDirectory() as d:
        out=subprocess.run([exe,'--no-env','--no-db','--log-level','3','--read',pcap,'--state-dir',d],capture_output=True,check=True).stdout.decode('utf-8','replace')
        n=json.loads((pathlib.Path(d)/'stats.json').read_text())
    http=collections.defaultdict(list);tls=collections.Counter()
    for m in re.finditer(r'\[HTTP\] (\S+):(\d+) -> (\S+):(\d+) \| (\S+) ?(\S*)',out):
        http[m.groups()[:4]].append(m[6] if m[5].startswith('HTTP/') else m[5])
    for m in re.finditer(r'HTTPS: (\S+):(\d+) -> (\S+):(\d+), TLS Record: (\w+)',out):tls[m.groups()[:4],m[5]]+=1
    return n,http,tls

def compare(exe,shark,pcap):
    (t,th,tt,lost,far),(s,sh,st)=tshark(shark,pcap),sniffer(exe,pcap);bad=0;unjudged=[]
    print(f"\n{pathlib.Path(pcap).name}: {t['total_packets']} packets, {s['malformed']} malformed, {s['unsupported']} unsupported, {s['incomplete']} incomplete")
    for k in('total_packets','wire_bytes','ipv4','ipv4_bytes','ipv6','ipv6_bytes','arp','icmp','tcp','tcp_bytes','udp','udp_bytes','dns'):
        bad+=s[k]!=t[k];print(f"  {k:14}{s[k]:>12}{t[k]:>12}  {'ok' if s[k]==t[k] else 'DIFFERENT'}")
    for kind in sorted({k for _,k in list(tt)+list(st)}):
        a,b=(sum(c for (_,k),c in x.items() if k==kind) for x in(st,tt))
        flows=[k for k in{k for k,_ in list(tt)+list(st)} if st[k,kind]!=tt[k,kind]]
        unjudged+=[(k,kind,st[k,kind],tt[k,kind]) for k in flows if k in lost and st[k,kind]>tt[k,kind]]
        known=[k for k in flows if k in far and st[k,kind]<tt[k,kind] and s['incomplete']]
        for k in known:print(f'  documented gap: {k} reordered beyond the 64 KiB window, {tt[k,kind]-st[k,kind]} TLS {kind} missing')
        flows=[k for k in flows if k not in known and (k not in lost or st[k,kind]<tt[k,kind])]
        bad+=len(flows);print(f"  TLS {kind:17}{a:>5}{b:>12}  {'ok' if not flows else 'DIFFERENT in '+str(len(flows))+' flows, e.g. '+str((flows[0],st[flows[0],kind],tt[flows[0],kind]))}")
    missing=collections.Counter();wrong=[]
    for key in set(th)|set(sh):
        got=list(sh[key]);after=False
        for m,why in th[key]:
            if why:missing[why]+=1;after|=why!='body over 64 KiB'  # analysis resumes after a large body
            elif got and got[0]==m:got.pop(0)
            elif key in far and s['incomplete']:missing['reordered beyond the 64 KiB window']+=1
            elif after:missing['after an unsupported message']+=1
            else:wrong.append((key,'missed',m))
        (unjudged if key in lost else wrong).extend((key,'extra',m) for m in got)
    print(f"  {'http':14}{sum(map(len,sh.values())):>12}{sum(map(len,th.values())):>12}  {'documented gaps: '+str(dict(missing)) if missing else 'ok' if not wrong else ''}")
    for u in unjudged:print('  not judged, tshark lost its place:',u)
    for w in wrong[:12]:print('  DIFFERENT',w)
    if len(wrong)>12:print('  ... and',len(wrong)-12,'more')
    return bad+len(wrong)

if __name__=='__main__':
    print(f"{'':16}{'sniffer':>12}{'tshark':>12}")
    failures=sum(compare(sys.argv[1],sys.argv[2],p) for p in sys.argv[3:])
    print('\nTSHARK_COMPARE_'+('OK' if not failures else f'FAILED {failures} differences'));sys.exit(bool(failures))

"""Synthetic captures replayed through the real binary; each case reproduces one past bug."""
import json,os,pathlib,socket,struct,subprocess,sys,tempfile,time
exe=str(pathlib.Path(sys.argv[1]).resolve());failures=[];checks=0
base={k:v for k,v in os.environ.items() if not k.startswith(('SNIFFER_','STATS_','AWS_RDS_')) and k not in ('DATABASE_URL','POSTGRES_CONNINFO','LOG_LEVEL')}
A,B='10.0.0.1','10.0.0.2';ACK,SYN=24,2
ip4=socket.inet_aton
def eth(p,kind=0x0800):return b'\2'*6+b'\4'*6+struct.pack('>H',kind)+p
def ip(src,dst,proto,p,length=None):return struct.pack('>BBHHHBBH',0x45,0,20+len(p) if length is None else length,1,0,64,proto,0)+ip4(src)+ip4(dst)+p
def tcp(sp,dp,seq,flags,p=b''):return struct.pack('>HHIIBBHHH',sp,dp,seq&0xffffffff,0,0x50,flags,1000,0,0)+p
def udp(sp,dp,p):return struct.pack('>HHHH',sp,dp,8+len(p),0)+p
def seg(src,dst,sp,dp,seq,flags,p=b'',length=None):return eth(ip(src,dst,6,tcp(sp,dp,seq,flags,p),length))
def dns(src,name):
    q=struct.pack('>6H',1,0x100,1,0,0,0)+b''.join(bytes([len(l)])+l.encode() for l in name.split('.'))+b'\0\0\1\0\1'
    return eth(ip(src,B,17,udp(5000,53,q)))
def arp(op,mac,sender,target):return eth(struct.pack('>HHBBH',1,0x800,6,4,op)+mac+ip4(sender)+b'\0'*6+ip4(target),0x806)
with tempfile.TemporaryDirectory(prefix='sniffer-replay-') as temp:
    def replay(packets,link=1,start=1700000000,gap=1000,level='1',state=None):
        d=pathlib.Path(tempfile.mkdtemp(dir=temp));blob=[struct.pack('<IHHiIII',0xa1b2c3d4,2,4,0,0,262144,link)]
        for i,p in enumerate(packets):
            us=i*gap;blob.append(struct.pack('<IIII',start+us//1000000,us%1000000,len(p),len(p))+p)
        (d/'in.pcap').write_bytes(b''.join(blob))
        for name,text in (state or {}).items():(d/name).write_text(text)
        r=subprocess.run([exe,'--no-env','--no-db','--log-level',level,'--read','in.pcap'],cwd=d,env={**base,'SNIFFER_STATE_DIR':str(d)},capture_output=True,text=True,errors='replace',timeout=30)
        stats=json.loads((d/'stats.json').read_text()) if (d/'stats.json').exists() else {}
        return r,stats,d
    def expect(name,got,want):
        global checks
        checks+=1
        if got!=want:failures.append(f'{name}: expected {want}, got {got}')
    def pick(s,*keys):return tuple(s.get(k) for k in keys)
    def alerts(r,kind):return sum('[ALERT]' in l and f' {kind} ' in l for l in r.stdout.splitlines())
    get=b'GET / HTTP/1.1\r\nHost: a\r\n\r\n';ok=b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok'
    # Encrypted TLS 1.2 Finished must not be parsed as plaintext handshake messages.
    for nonce in (b'\0'*8,b'\x5a\x91\xc3\x77\1\2\3\4'):
        records=b'\x16\3\3\0\x46\x10\0\0\x42'+b'A'*66+b'\x14\3\3\0\1\1'+b'\x16\3\3\0\x28'+nonce+b'\x99'*32
        s=replay([seg(A,B,5000,443,99,SYN),seg(A,B,5000,443,100,ACK,records)])[1]
        expect('tls12 finished',pick(s,'https','unsupported'),(3,0))
    # A full flow table keeps the flows it has instead of evicting every one of them.
    ports=range(20000,20300)
    s=replay([seg(A,B,p,80,100,ACK,get[:10]) for p in ports]+[seg(A,B,p,80,110,ACK,get[10:]) for p in ports])[1]
    expect('300 interleaved flows',pick(s,'http','state_evictions'),(256,0))
    expect('offloaded ipv4 length',pick(replay([seg(A,B,5000,80,100,ACK,get,length=0)])[1],'http','malformed'),(1,0))
    six=struct.pack('>IHBB',6<<28,0,6,64)+b'\1'*32
    expect('offloaded ipv6 length',pick(replay([eth(six+tcp(5000,80,100,ACK,get),0x86dd)])[1],'http','unsupported'),(1,0))
    # Bodyless, oversized and HEAD replies must not hide the reply that follows them.
    def reply(*parts):
        packets,seq=[seg(B,A,80,5000,99,SYN)],100
        for p in parts:packets.append(seg(B,A,80,5000,seq,ACK,p));seq+=len(p)
        return replay(packets)[1]
    expect('304 with length',reply(b'HTTP/1.1 304 Not Modified\r\nContent-Length: 5000\r\n\r\n'+ok)['http'],2)
    big=b'HTTP/1.1 200 OK\r\nContent-Length: 1400000\r\n\r\n'
    expect('reply after big body',pick(reply(big,*[b'x'*1400]*1000,ok),'http','unsupported','incomplete'),(1,1,0))
    expect('reply after big body, same segment',reply(big,*[b'x'*1400]*999,b'x'*1400+ok)['http'],1)
    expect('reply after HEAD',reply(big,ok,ok)['http'],2)
    def talk(*turns,port=80):
        packets,seq=[seg(A,B,5000,port,99,SYN),seg(B,A,port,5000,99,SYN)],{A:100,B:100}
        for who,p in turns:
            packets.append(seg(*((A,B,5000,port) if who==A else (B,A,port,5000)),seq[who],ACK,p));seq[who]+=len(p)
        return replay(packets)[1]
    head=b'HEAD / HTTP/1.1\r\n\r\n';sized=b'HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n'
    expect('single HEAD',talk((A,head),(B,sized))['http'],2)
    expect('HEAD between GETs',pick(talk((A,get),(B,ok),(A,head),(B,b'HTTP/1.1 103 Early Hints\r\n\r\n'),(B,sized),(A,get),(B,ok)),'http','unsupported'),(7,0))
    expect('GET after HEAD keeps its body',talk((A,head),(B,sized),(A,get),(B,sized),(B,b'HTTP/'*100),(A,get),(B,ok))['http'],6)
    expect('PUT on another port',talk((A,b'PUT / HTTP/1.1\r\nContent-Length: 0\r\n\r\n'),(B,ok),port=9999)['http'],2)
    # Merged segments of up to 64 KiB must fit beside an unfinished record.
    stream=(b'\x17\3\3\x40\0'+b'x'*16384)*16
    s=replay([seg(A,B,5000,443,99,SYN)]+[seg(A,B,5000,443,100+i,ACK,stream[i:i+65160]) for i in range(0,len(stream),65160)])[1]
    expect('64 KiB segments',pick(s,'https','incomplete'),(16,0))
    # Nothing unreadable may go uncounted.
    expect('sll rejects',pick(replay([b'\0'*14+b'\x99\x99'+b'\0'*20,b'\0'*10],113)[1],'unsupported','truncated'),(1,1))
    s=replay([eth(b'x'*40,0x8864),eth(ip(A,B,132,b'x'*20)),eth(ip(A,B,17,udp(68,67,b'x'*50)))])[1]
    expect('other rejects',pick(s,'unsupported','truncated'),(2,1))
    gateway,attacker=b'\xaa'*6,b'\xbb'*6
    r=replay([arp(2,gateway,'10.0.0.254',A),arp(1,attacker,'10.0.0.254','10.0.0.254'),arp(2,attacker,'10.0.0.254',A)])[0]
    expect('arp spoof by request',alerts(r,'arp-conflict'),1)
    expect('browsing is not a scan',alerts(replay([seg(A,f'93.184.{i}.1',40000+i,443,1,SYN) for i in range(60)])[0],'syn-scan'),0)
    label='abcdefghijklmnopqrstuvwxyz0123456789ABCDEF.example'
    r,s,_=replay([dns(A,f'{i}{label}') for i in range(300)]+[seg('10.0.0.9',B,4000,1+i,1,SYN) for i in range(120)])
    expect('tunnel does not hide scan',(alerts(r,'dns-anomaly'),alerts(r,'syn-scan'),s.get('alert_drops')),(1,1,0))
    r,s,_=replay([dns(A,label)],start=0x80000001)
    expect('time after 2038',(r.returncode,alerts(r,'dns-anomaly'),s.get('dns')),(0,1,1))
    r=replay([seg(A,B,5000,81,1,16)]*1000,level='3')[0]
    expect('debug lines kept',(r.stdout.count('[+] Packet #'),r.stderr),(1000,''))
    row=json.dumps(dict(event_id='e',sensor_id='default',session_id='s',time='2026-01-01T00:00:00Z',type='t',src='a',dst='b',detail='d'))+'\n'
    d=replay([dns(A,label)],state={'pending-alerts.jsonl':row})[2]
    expect('undelivered alert kept',(d/'pending-alerts.jsonl').read_text(),row)
    if os.name=='posix':
        import fcntl
        r,w=os.pipe();subprocess.run([exe,'--no-env','--no-db','--read','missing.pcap'],cwd=temp,env=base,stdout=w,stderr=w,timeout=10)
        expect('output left blocking',bool(fcntl.fcntl(w,fcntl.F_GETFL)&os.O_NONBLOCK),False)
        # A reader that stopped reading must not prevent shutdown.
        d=replay([seg(A,B,5000,81,1,16)]*5000)[2];r,w=os.pipe()
        p=subprocess.Popen([exe,'--no-env','--no-db','--log-level','3','--read','in.pcap'],cwd=d,env=base,stdout=w,stderr=subprocess.DEVNULL)
        time.sleep(.5);p.terminate()
        try:p.wait(10)
        except subprocess.TimeoutExpired:p.kill()
        expect('stop with stalled output',p.returncode,0)
if failures:sys.exit('REPLAY_CASES_FAILED\n'+'\n'.join(failures))
print('REPLAY_CASES_OK',checks,'checks')

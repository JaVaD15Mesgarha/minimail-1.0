from pathlib import Path
import struct, csv, hashlib, socket
def inspect(p):
    buf=p.read_bytes()
    assert buf[:4] in (b'\xd4\xc3\xb2\xa1',b'\xa1\xb2\xc3\xd4')
    fmt='<' if buf[0]==212 else '>'
    assert struct.unpack_from(fmt+'I',buf,20)[0]==1
    i,n=24,0
    streams={}
    dup=[]
    while i<len(buf):
        ts,us,cap,total=struct.unpack_from(fmt+'4I',buf,i)
        i+=16
        pkt=buf[i:i+cap]
        i+=cap
        n+=1
        assert len(pkt)==total
        if pkt[12:14]!=b'\x08\x00' or pkt[23]!=6:continue
        end=14+int.from_bytes(pkt[16:18],'big')
        offset=14+(pkt[14]&15)*4
        sp,dp,seq=struct.unpack_from('!HHI',pkt,offset)
        if dp!=2525 or pkt[26:34]!=bytes([10,0,0,2,10,0,0,3]):continue
        data=pkt[offset+((pkt[offset+12]>>4)*4):end]
        if not data:continue
        stream=streams.setdefault(sp,{})
        if seq in stream and data==stream[seq][1]:
            dup.append((stream[seq][0],n,len(data),seq))
        stream[seq]=(n,data)
    print(p.name,n,'frames',len(dup),'exact repeats',dup[:5])
    sample=bytes(range(256))*4096
    for port,stream in streams.items():
        body=b''.join(stream[k][1] for k in sorted(stream))
        if sample in body:
            print('verified 1 MiB in TCP stream',port)
            return
    raise RuntimeError('check segment overlap or repacketization')
for name in ['normal','loss']:
    inspect(Path('results')/(name+'.pcap'))

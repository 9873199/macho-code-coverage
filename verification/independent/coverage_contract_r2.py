"""Independent byte fixtures; never executes analyzed Mach-O files."""
import hashlib,json,struct,sys
import lief
MAGIC=0xfade0c02;SUPER=0xfade0cc0
HS={1:('sha1',20),2:('sha256',32),3:('sha256',20),4:('sha384',48),5:('sha512',64)}
HEAD={0x20001:44,0x20100:48,0x20200:52,0x20300:64,0x20400:88,0x20500:96}
checks=[]
def check(name,actual,expected):
    checks.append({'name':name,'actual':actual,'expected':expected,'passed':actual==expected})
def digest(data,h=2):return hashlib.new(HS[h][0],data).digest()[:HS[h][1]]
def directory(code,h=2,v=0x20500,page=12,ent=None):
    size=HS[h][1];n=5 if ent is not None else 0;header=HEAD[v]
    out=bytearray(header);ident=b'forensic.fixture\0';offset=header+len(ident)+n*size
    pages=[code] if page==0 else [code[i:i+(1<<page)] for i in range(0,len(code),1<<page)]
    length=offset+len(pages)*size
    struct.pack_into('>9I',out,0,MAGIC,length,v,0,offset,header,n,len(pages),len(code))
    out[36:40]=bytes([size,h,0,page]);out+=ident+bytes(n*size)
    if ent is not None:out[offset-5*size:offset-4*size]=digest(ent,h)
    out+=b''.join(digest(x,h) for x in pages)
    return bytes(out)
def superblob(blobs,padding=0):
    start=12+8*len(blobs);body=bytearray(padding);entries=[]
    for kind,data in blobs:
        entries.append((kind,start+len(body)));body+=data
        if padding:body+=bytes(padding)
    return struct.pack('>3I',SUPER,start+len(body),len(blobs))+b''.join(struct.pack('>2I',*x) for x in entries)+body
def simple(code=b'a'*5001,h=2,v=0x20500,page=12,padding=0,ent=False,alternate=False):
    special=struct.pack('>2I',0xfade7171,12)+b'test' if ent else None
    cd=directory(code,h,v,page,special);blobs=[(0,cd)]
    if special is not None:blobs.append((5,special))
    if alternate:blobs.append((0x1000,directory(code,1,v,page,special)))
    sig=superblob(blobs,padding);return code+sig,sig,len(code)
def verify(image,sig,offset,base=0):return lief.MachO.CodeSignatureVerifier.verify(image,sig,offset,base)
def thin(padding=0):
    # Separate __TEXT and __LINKEDIT segments; signature bytes are in __LINKEDIT.
    offset=208
    def prefix(n):
        header=struct.pack('<8I',0xfeedfacf,0x1000007,3,2,3,160,0,0)
        text=struct.pack('<II16sQQQQIIII',0x19,72,b'__TEXT'.ljust(16,b'\0'),0x100000000,4096,0,offset,5,5,0,0)
        link=struct.pack('<II16sQQQQIIII',0x19,72,b'__LINKEDIT'.ljust(16,b'\0'),0x100001000,4096,offset,n,1,1,0,0)
        return header+text+link+struct.pack('<4I',0x1d,16,offset,n)+bytes(16)
    sig=superblob([(0,directory(prefix(0)))],padding)
    code=prefix(len(sig));sig=superblob([(0,directory(code))],padding)
    return code+sig
def fat(parts):
    start=8+20*len(parts);body=bytearray();entries=[]
    for i,part in enumerate(parts):
        off=(start+len(body)+4095)&~4095;body+=bytes(off-start-len(body))
        entries.append(struct.pack('>5I',0x1000007,3,off,len(part),12));body+=part
    return struct.pack('>2I',0xcafebabe,len(parts))+b''.join(entries)+body
def basic():
    for h in [1,2,3,4]:
        im,sig,off=simple(h=h);r=verify(im,sig,off);check('hash '+str(h)+' complete',r.complete,True)
        check('hash '+str(h)+' no trust evaluation',r.trust_evaluated,False)
    for v in HEAD:
        im,sig,off=simple(v=v);check('version '+hex(v),verify(im,sig,off).complete,True)
    for page in [0,10,12,14]:
        im,sig,off=simple(page=page);r=verify(im,sig,off);check('page '+str(page),r.complete,True)
        bad=bytearray(im);bad[4999]^=1;r=verify(bytes(bad),sig,off,8192)
        check('mutation rejected page '+str(page),r.bytes_match,False)
        check('slice provenance page '+str(page),all(x.slice_offset==8192 for x in r.issues),True)
    for ent,alt in [(True,False),(False,True),(True,True)]:
        im,sig,off=simple(ent=ent,alternate=alt);check('special/alternate '+str((ent,alt)),verify(im,sig,off).complete,True)
    im,sig,off=simple();cd=struct.unpack_from('>I',sig,16)[0]
    for name,position,value in [('unknown version',cd+8,0x20600),('huge hash offset',cd+16,0xfffffff0),('wrong slot count',cd+28,0xffffffff)]:
        bad=bytearray(sig);struct.pack_into('>I',bad,position,value);check(name,verify(im,bytes(bad),off).complete,False)
    bad=bytearray(sig);bad[cd+37]=255;check('unknown hash',verify(im,bytes(bad),off).complete,False)
    check('cross slice range',verify(im,sig,len(im)-1).complete,False)
    parsed=lief.MachO.parse(thin());check('actual thin parse and verify',parsed.at(0).code_signature.verify().complete,True)
    parsed=lief.MachO.parse(fat([thin(),thin()]));check('actual fat two slices',len(parsed),2)
    check('actual fat verify all',all(x.code_signature.verify().complete for x in parsed),True)
def padding():
    # The SuperBlob index explicitly locates every blob; zero padding is outside all declared blobs.
    for pad in [0,4,8]:
        im,sig,off=simple(padding=pad,ent=True,alternate=True)
        count=struct.unpack_from('>I',sig,8)[0];ranges=[];valid=True
        for i in range(count):
            kind,start=struct.unpack_from('>2I',sig,12+8*i);length=struct.unpack_from('>I',sig,start+4)[0]
            valid &= start>=12+8*count and start+length<=len(sig)
            ranges.append((start,start+length))
        valid &= all(a[1]<=b[0] for a,b in zip(sorted(ranges),sorted(ranges)[1:]))
        check('index bounds/nonoverlap pad '+str(pad),bool(valid),True)
        r=verify(im,sig,off)
        check('valid padded signature '+str(pad),r.complete,True)
        print('padding',pad,'structural',r.structural_valid,'complete',r.complete,'issues',[x.message for x in r.issues])
        parsed=lief.MachO.parse(thin(pad));check('parsed padded thin '+str(pad),parsed.at(0).code_signature.verify().complete,True)
def unknown_hash():
    # Apple CS_HASHTYPE currently defines 1..4. Value 5 has no SHA-512 assignment.
    im,sig,off=simple(h=5);r=verify(im,sig,off)
    check('unassigned hash type 5 is unsupported',r.has_unsupported,True)
    check('unassigned hash type 5 never complete',r.complete,False)
    print('hash type 5: complete=',r.complete,'unsupported=',r.has_unsupported,'coverage=',str(r.coverage))
if __name__=='__main__':
    mode=sys.argv[1];{'basic':basic,'padding':padding,'unknown':unknown_hash}[mode]()
    result={'checks':checks,'passed':sum(x['passed'] for x in checks),'failed':sum(not x['passed'] for x in checks),'analyzed_programs_executed':False}
    if len(sys.argv)>2:open(sys.argv[2],'x',encoding='utf8').write(json.dumps(result,indent=2))
    print(json.dumps(result,indent=2));sys.exit(bool(result['failed']))

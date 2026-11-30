import contextlib,io,sys
import contract as c
if sys.argv[1]=='basic':
    with contextlib.redirect_stdout(io.StringIO()):c.basic()
    passed=sum(x['passed'] for x in c.checks)
    print(str(passed)+'/'+str(len(c.checks))+' independent coverage checks passed')
    print('Defined hashes, versions, partial pages and pageSize=0')
    print('Thin/fat parsing, mutation rejection and slice offsets')
    print('System trust was not evaluated; no target program ran')
    sys.exit(any(not x['passed'] for x in c.checks))
with contextlib.redirect_stdout(io.StringIO()):
    c.unknown_hash();c.padding()
im,sig,off=c.simple(h=5);unknown=c.verify(im,sig,off)
im,sig,off=c.simple(padding=4);padded=c.verify(im,sig,off)
print('Unassigned hash type 5 should be unsupported')
print('Actual: complete='+str(unknown.complete)+', unsupported='+str(unknown.has_unsupported))
print('Valid indexed blobs with 4 bytes of zero padding')
print('Actual: structural_valid='+str(padded.structural_valid))
print('Boundary failures: '+str(sum(not x['passed'] for x in c.checks)))
sys.exit(any(not x['passed'] for x in c.checks))

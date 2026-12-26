"""Informational full-content verification benchmark; synthetic, not a startup claim."""
import concurrent.futures
import hashlib
import os
from pathlib import Path
import runpy
import stat
import statistics
import tempfile
import time

current=runpy.run_path(str(Path(__file__).resolve().parents[2]/"scripts/prepared_dependencies.py"))["_entry_digest"]

def legacy(path,digest,rel,skip):
    info=path.lstat()
    if path.is_symlink() or getattr(info,"st_file_attributes",0)&getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",0x400):
        raise ValueError("redirected")
    digest.update(rel.encode("utf-8"));digest.update(b"\0")
    if stat.S_ISDIR(info.st_mode):
        digest.update(b"D")
        for child in sorted(path.iterdir(),key=lambda x:x.name):
            childrel=rel+"/"+child.name
            if childrel not in skip: legacy(child,digest,childrel,skip)
    elif stat.S_ISREG(info.st_mode):
        digest.update(b"F")
        with path.open("rb") as stream: digest.update(hashlib.file_digest(stream,"sha256").digest())
    else: raise ValueError("special")

class ByteSink:
    def __init__(self): self.data=bytearray()
    def update(self,value): self.data.extend(value)

def serial(root,fn):
    digest=hashlib.sha256()
    fn(root,digest,"tree",set())
    return digest.hexdigest()

def parallel_partitions(root,workers):
    # Benchmark only; split independent top-level directory partitions, but
    # recombine the exact original ordered byte sequence before hashing. No
    # change to the production receipt or reliance on mtime/file length.
    def partition(child):
        sink=ByteSink()
        current(child,sink,"tree/"+child.name,set())
        return sink.data
    digest=hashlib.sha256()
    digest.update(b"tree\0D")
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for data in pool.map(partition,sorted(root.iterdir(),key=lambda p:p.name)):
            digest.update(data)
    return digest.hexdigest()

def main():
    with tempfile.TemporaryDirectory(prefix="netfusion-hash-benchmark-") as tmp:
        root=Path(tmp)/"tree";root.mkdir()
        small=b"0123456789abcdef"*512
        big=small*512
        for i in range(200):
            directory=root/f"dir{i:03d}";directory.mkdir()
            for j in range(100):
                (directory/f"file{j:03d}").write_bytes(small)
            if i%5==0: (directory/"large.bin").write_bytes(big)
        expected=serial(root,legacy)
        cases=(
            ("original serial",lambda:serial(root,legacy)),
            ("optimized serial",lambda:serial(root,current)),
            ("two partition workers (benchmark only)",lambda:parallel_partitions(root,2)),
            ("four partition workers (benchmark only)",lambda:parallel_partitions(root,4)),
        )
        print(f"Synthetic fixture: 20,040 files; {(20_000*len(small)+40*len(big))/2**20:.1f} MiB. {os.name}. Warm-cache benchmark.",flush=True)
        for name,run in cases:
            timings=[]
            for _ in range(3):
                started=time.perf_counter()
                actual=run()
                timings.append(time.perf_counter()-started)
                if actual!=expected: raise RuntimeError("Full-content ordered digest changed")
            print(f"{name}: median {statistics.median(timings):.3f}s; samples {', '.join(f'{t:.3f}s' for t in timings)}",flush=True)
        print("All exact complete-content digests matched. Synthetic benchmark only: real Windows startup remains a separate gate.",flush=True)

if __name__=="__main__": main()

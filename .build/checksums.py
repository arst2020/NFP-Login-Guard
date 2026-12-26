# Writes checksums.json for the release. Run from the plugin root: python3 .build/checksums.py
import hashlib, json, os, re
ver = re.search(r"Version:\s*([\d.]+)", open('nfp-login-guard.php').read()).group(1)
files = {}
for root, dirs, names in os.walk('.'):
    dirs[:] = [d for d in dirs if d not in ('.git', '.build')]
    for n in names:
        p = os.path.relpath(os.path.join(root, n), '.').replace(os.sep, '/')
        if p == 'checksums.json':
            continue
        files[p] = hashlib.md5(open(p, 'rb').read()).hexdigest()
json.dump({'version': ver, 'files': dict(sorted(files.items()))}, open('checksums.json', 'w'), indent=0)
print(ver, len(files))

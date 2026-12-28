import json, re, sys
HEB = re.compile(r'[\u0590-\u05FF]')
d = json.load(open(sys.argv[1]))
print('### ' + d.get('title', ''))
for l in d['fileContent'].split('\n'):
    print(l[::-1] if HEB.search(l) else l)

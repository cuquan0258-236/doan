import requests
import urllib.parse

url = 'https://t.co/QOkUu1qP4O'
q = urllib.parse.quote(f'page.url:"{url}"')
r = requests.get(f'https://urlscan.io/api/v1/search/?q={q}&size=1')
print('Status:', r.status_code)
if r.status_code == 200:
    results = r.json().get('results', [])
    print('Found results:', len(results))
    if results:
        first = results[0]
        print('Result URL:', first.get('result'))
        print('Screenshot:', first.get('screenshot'))
        print('Page:', first.get('page'))

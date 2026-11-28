import requests
import urllib.parse

def search_urlscan(url):
    q = urllib.parse.quote(f'page.url:"{url}"')
    r = requests.get(f'https://urlscan.io/api/v1/search/?q={q}&size=1', timeout=6)
    if r.status_code == 200:
        results = r.json().get('results', [])
        if results:
            first = results[0]
            page = first.get('page', {})
            stats = first.get('stats', {})
            scan_uuid = first.get('_id')
            return {
                'status': 'success',
                'url': url,
                'scan_uuid': scan_uuid,
                'scan_url': f'https://urlscan.io/result/{scan_uuid}/',
                'screenshot_url': first.get('screenshot', f'https://urlscan.io/screenshots/{scan_uuid}.png'),
                'page': {
                    'title': page.get('title', 'N/A'),
                    'server': page.get('server', 'N/A'),
                    'ip': page.get('ip', 'N/A'),
                    'country': page.get('country', 'N/A'),
                    'status_code': page.get('status', '200')
                },
                'verdicts': {
                    'overall_malicious': first.get('verdicts', {}).get('overall', {}).get('malicious', False),
                    'overall_score': first.get('verdicts', {}).get('overall', {}).get('score', 0),
                    'engines': {},
                    'community': {}
                },
                'stats': {
                    'requests': stats.get('uniqCountries', 0),
                    'ips': stats.get('uniqIPs', 0)
                },
                'from_search': True
            }
    return None

test_urls = [
    'https://t.co/QOkUu1qP4O',
    'https://t.co/RKXqUZPn2f',
    'https://www.linkedin.com'
]

for u in test_urls:
    res = search_urlscan(u)
    print(u, '=>', 'FOUND!' if res else 'Not found')

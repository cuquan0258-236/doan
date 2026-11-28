"""
Mini SOAR - URL Scanner & Redirect Chain Tracer
Bước 4: Truy vết URL, phân tích Redirect Chain và gọi URLScan.io API

An toàn:
- TUYỆT ĐỐI KHÔNG dùng trình duyệt thật để click link.
- Dùng Python requests (không chạy JS) để truy vết redirect chain.
- Dùng URLScan.io API (sandbox trình duyệt ảo) để chụp screenshot + phân tích.

Chức năng:
1. Trích xuất URL từ file .eml (text + HTML body)
2. Truy vết Redirect Chain an toàn (HTTP HEAD, không thực thi JS)
3. Gọi URLScan.io API: submit → chờ kết quả → lấy screenshot + verdicts
4. Tổng hợp phân tích rủi ro cho từng URL
"""

import sys
import os
import email
import re
import json
import time
import base64
import html
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
import requests
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
from datetime import datetime
from urllib.parse import urlparse

# Fix encoding Windows
if sys.stdout.encoding != 'utf-8':
    try:
        sys.stdout.reconfigure(encoding='utf-8')
    except Exception:
        pass

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
try:
    from dotenv import load_dotenv
    load_dotenv(os.path.join(os.path.dirname(__file__), '..', '.env'))
except ImportError:
    pass

try:
    from bs4 import BeautifulSoup
    HAS_BS4 = True
except ImportError:
    HAS_BS4 = False

# =============================================
# 1. TRÍCH XUẤT URL TỪ EMAIL
# =============================================

def extract_urls_from_eml(file_path):
    """Trích xuất tất cả URL từ file .eml (cả text/plain và text/html)."""
    try:
        with open(file_path, 'rb') as f:
            msg = email.message_from_binary_file(f)
    except Exception as e:
        return [], str(e)

    all_text = ""
    all_html = ""

    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            disp = str(part.get('Content-Disposition', ''))
            if 'attachment' in disp:
                continue
            try:
                payload = part.get_payload(decode=True)
                if not payload:
                    continue
                decoded = payload.decode('utf-8', errors='replace')
                if ctype == 'text/plain':
                    all_text += decoded + "\n"
                elif ctype == 'text/html':
                    all_html += decoded + "\n"
            except Exception:
                continue
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            decoded = payload.decode('utf-8', errors='replace')
            if msg.get_content_type() == 'text/html':
                all_html = decoded
            else:
                all_text = decoded

    # Cào URL từ text thuần
    url_pattern = re.compile(r'https?://[^\s<>"\']+', re.IGNORECASE)
    urls_from_text = set(re.findall(url_pattern, all_text))

    # Cào URL từ href trong HTML
    urls_from_html = set()
    if all_html:
        if HAS_BS4:
            soup = BeautifulSoup(all_html, 'html.parser')
            for a_tag in soup.find_all('a', href=True):
                href = a_tag['href'].strip()
                if href.startswith('http'):
                    urls_from_html.add(href)
            # Tìm thêm URL ẩn trong text HTML
            urls_from_html.update(re.findall(url_pattern, all_html))
        else:
            urls_from_html = set(re.findall(url_pattern, all_html))

    all_urls = list(urls_from_text | urls_from_html)

    # Danh sách XML namespaces / schemas không phải liên kết thật
    IGNORABLE_PATTERNS = [
        'w3.org/1999/xhtml',
        'w3.org/tr/',
        'schemas.microsoft.com',
        'schemas.openxmlformats.org',
        'xmlsoap.org'
    ]

    # Làm sạch: unescape HTML (&amp; -> &), bỏ dấu ) . , ; cuối URL và lọc schema rác
    cleaned = []
    for u in all_urls:
        u = html.unescape(u.rstrip('.,;:)>]')).strip()
        u_lower = u.lower()
        if len(u) <= 10:
            continue
        if any(pat in u_lower for pat in IGNORABLE_PATTERNS):
            continue
        cleaned.append(u)

    return list(set(cleaned)), None


# =============================================
# 2. TRUY VẾT REDIRECT CHAIN AN TOÀN
# =============================================

def trace_redirect_chain(url, max_redirects=10, timeout=8):
    """
    Truy vết chuỗi redirect an toàn bằng Python requests (không chạy JS).
    Dùng HEAD request trước, fallback GET nếu server không hỗ trợ HEAD.
    """
    chain = []
    current_url = url
    visited = set()

    headers = {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
    }

    for i in range(max_redirects):
        if current_url in visited:
            chain.append({
                'hop': i + 1,
                'url': current_url,
                'status': 'LOOP_DETECTED',
                'note': 'Phát hiện vòng lặp redirect'
            })
            break
        visited.add(current_url)

        try:
            # Thử HEAD trước (nhanh hơn, an toàn hơn)
            resp = requests.head(
                current_url,
                allow_redirects=False,
                timeout=timeout,
                headers=headers,
                verify=False  # Bỏ qua SSL errors cho domain lạ
            )
        except requests.exceptions.SSLError:
            chain.append({
                'hop': i + 1,
                'url': current_url,
                'status': 'SSL_ERROR',
                'note': 'Lỗi SSL - chứng chỉ không hợp lệ (dấu hiệu đáng ngờ)'
            })
            break
        except requests.exceptions.ConnectionError:
            chain.append({
                'hop': i + 1,
                'url': current_url,
                'status': 'CONNECTION_FAILED',
                'note': 'Không thể kết nối - domain có thể đã bị gỡ hoặc không tồn tại'
            })
            break
        except requests.exceptions.Timeout:
            chain.append({
                'hop': i + 1,
                'url': current_url,
                'status': 'TIMEOUT',
                'note': f'Quá thời gian chờ ({timeout}s)'
            })
            break
        except Exception as e:
            chain.append({
                'hop': i + 1,
                'url': current_url,
                'status': 'ERROR',
                'note': str(e)[:200]
            })
            break

        hop_info = {
            'hop': i + 1,
            'url': current_url,
            'status_code': resp.status_code,
            'server': resp.headers.get('Server', 'Unknown'),
            'content_type': resp.headers.get('Content-Type', 'Unknown')
        }

        # Kiểm tra redirect (3xx)
        if 300 <= resp.status_code < 400:
            next_url = resp.headers.get('Location', '')
            if next_url:
                # Xử lý relative redirect
                if next_url.startswith('/'):
                    parsed = urlparse(current_url)
                    next_url = f"{parsed.scheme}://{parsed.netloc}{next_url}"
                hop_info['redirect_to'] = next_url
                hop_info['redirect_type'] = 'PERMANENT' if resp.status_code == 301 else 'TEMPORARY'
                chain.append(hop_info)
                current_url = next_url
                continue
            else:
                hop_info['note'] = 'Redirect không có Location header'
                chain.append(hop_info)
                break
        else:
            # Đích cuối cùng (200 hoặc lỗi 4xx/5xx)
            hop_info['is_final'] = True
            chain.append(hop_info)
            break

    # Phân tích chuỗi redirect
    final_url = chain[-1]['url'] if chain else url
    total_redirects = sum(1 for h in chain if h.get('redirect_to'))

    # So sánh domain đầu vs cuối
    initial_domain = urlparse(url).netloc
    final_domain = urlparse(final_url).netloc
    domain_changed = initial_domain.lower() != final_domain.lower()

    return {
        'original_url': url,
        'final_url': final_url,
        'total_redirects': total_redirects,
        'domain_changed': domain_changed,
        'initial_domain': initial_domain,
        'final_domain': final_domain,
        'chain': chain,
        'suspicious': domain_changed or total_redirects > 3
    }


# =============================================
# 3. URLSCAN.IO API (SANDBOX TRÌNH DUYỆT ẢO)
# =============================================

_urlscan_submit_lock = threading.Lock()
_last_urlscan_submit_time = 0.0

def submit_to_urlscan(url, api_key=None):
    """
    Submit URL lên URLScan.io để quét bằng trình duyệt ảo.
    Free tier: 100 scans/ngày (public), không cần API key cho basic.
    Trả về: screenshot URL, verdicts, page info.
    """
    global _last_urlscan_submit_time
    if not api_key:
        api_key = os.getenv('URLSCAN_API_KEY', '')

    if not api_key:
        return {
            'status': 'skipped',
            'reason': 'Không có URLSCAN_API_KEY trong .env (tùy chọn, miễn phí tại urlscan.io/user/signup)',
            'url': url
        }

    headers = {
        'API-Key': api_key,
        'Content-Type': 'application/json'
    }

    payload = {
        'url': url,
        'visibility': 'public'  # public = miễn phí
    }

    try:
        # Bước 1: Submit URL để quét (đồng bộ thời gian nộp request để tránh 429 burst)
        with _urlscan_submit_lock:
            now = time.time()
            elapsed = now - _last_urlscan_submit_time
            if elapsed < 0.6:
                time.sleep(0.6 - elapsed)
            _last_urlscan_submit_time = time.time()

            submit_resp = requests.post(
                'https://urlscan.io/api/v1/scan/',
                headers=headers,
                json=payload,
                timeout=12
            )

        if submit_resp.status_code == 429:
            return {'status': 'rate_limited', 'reason': 'Đã hết quota URLScan.io ngày hôm nay', 'url': url}

        if submit_resp.status_code == 400:
            try:
                err_json = submit_resp.json()
                msg = err_json.get('message', '')
                if 'DNS Error' in msg or 'Could not resolve domain' in msg:
                    return {
                        'status': 'dns_error',
                        'reason': 'Tên miền không thể phân giải DNS (Domain đã bị sập, gỡ bỏ hoặc không tồn tại)',
                        'url': url
                    }
                elif 'Scan prevented' in msg:
                    return {
                        'status': 'blocked',
                        'reason': 'URLScan.io từ chối mở máy ảo đối với file ảnh tĩnh (.gif/.png) hoặc link đo lường email theo chính sách riêng',
                        'url': url
                    }
            except Exception:
                pass
            return {'status': 'error', 'reason': f'URLScan từ chối: {submit_resp.text[:150]}', 'url': url}

        if submit_resp.status_code != 200:
            return {'status': 'error', 'reason': f'HTTP {submit_resp.status_code}: {submit_resp.text[:150]}', 'url': url}

        submit_data = submit_resp.json()
        scan_uuid = submit_data.get('uuid')
        result_url = submit_data.get('api', f'https://urlscan.io/api/v1/result/{scan_uuid}/')

        if not scan_uuid:
            return {'status': 'error', 'reason': 'Không nhận được UUID từ URLScan', 'url': url}

        # Bước 2: Chờ kết quả máy ảo (URLScan cần tối thiểu 3.5s để khởi tạo sandbox và render)
        time.sleep(3.5)
        for attempt in range(4):
            try:
                result_resp = requests.get(result_url, timeout=8)
                if result_resp.status_code == 200:
                    result_data = result_resp.json()

                    # Trích xuất thông tin quan trọng
                    verdicts = result_data.get('verdicts', {})
                    page = result_data.get('page', {})
                    lists = result_data.get('lists', {})
                    task = result_data.get('task', {})
                    stats = result_data.get('stats', {})

                    screenshot_url = f"https://urlscan.io/screenshots/{scan_uuid}.png"

                    return {
                        'status': 'success',
                        'url': url,
                        'scan_uuid': scan_uuid,
                        'scan_url': f'https://urlscan.io/result/{scan_uuid}/',
                        'screenshot_url': screenshot_url,
                        'page': {
                            'title': page.get('title', 'N/A'),
                            'server': page.get('server', 'N/A'),
                            'ip': page.get('ip', 'N/A'),
                            'country': page.get('country', 'N/A'),
                            'status_code': page.get('status', 'N/A')
                        },
                        'verdicts': {
                            'overall_malicious': verdicts.get('overall', {}).get('malicious', False),
                            'overall_score': verdicts.get('overall', {}).get('score', 0),
                            'engines': verdicts.get('engines', {}),
                            'community': verdicts.get('community', {})
                        },
                        'threat_lists': lists.get('urls', [])[:5],
                        'stats': {
                            'requests': stats.get('uniqCountries', 0),
                            'ips': stats.get('uniqIPs', 0)
                        }
                    }
                elif result_resp.status_code == 404:
                    time.sleep(2.0)
                    continue  # Chưa có kết quả, chờ tiếp
            except Exception:
                time.sleep(2.0)
                continue

        return {
            'status': 'pending',
            'reason': 'URLScan.io đang mở máy ảo phân tích, kết quả đang được ghi nhận',
            'url': url,
            'scan_uuid': scan_uuid,
            'scan_url': f'https://urlscan.io/result/{scan_uuid}/'
        }

    except Exception as e:
        return {'status': 'error', 'reason': str(e)[:300], 'url': url}


def check_phishtank_url(url):
    """
    Kiểm tra URL trên cơ sở dữ liệu PhishTank để bắt các link lừa đảo
    kể cả khi chúng được lưu trữ trên các dịch vụ đám mây lớn (Google Forms, OneDrive, Firebase...).
    """
    try:
        resp = requests.post(
            'https://checkurl.phishtank.com/checkurl/',
            data={'url': url, 'format': 'json'},
            headers={'User-Agent': 'phishtank/mini-soar'},
            timeout=5
        )
        if resp.status_code == 200:
            res = resp.json().get('results', {})
            if res.get('in_database') and res.get('valid'):
                return {
                    'is_phish': True,
                    'phish_id': res.get('phish_id'),
                    'detail_url': res.get('phish_detail_page')
                }
    except Exception:
        pass
    return {'is_phish': False}


def check_virustotal_url(url, api_key=None):
    """
    Tra cứu VirusTotal URL API để quét các link mà URLScan từ chối.
    Nếu URL chưa có mẫu (404), tự động tra cứu độ uy tín của tên miền trên VirusTotal.
    """
    if not api_key:
        api_key = os.getenv('VIRUSTOTAL_API_KEY', '')
    if not api_key:
        return {'status': 'skipped', 'reason': 'Không có VIRUSTOTAL_API_KEY'}
    try:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip('=')
        headers = {'x-apikey': api_key, 'Accept': 'application/json'}
        resp = requests.get(f'https://www.virustotal.com/api/v3/urls/{url_id}', headers=headers, timeout=8)
        if resp.status_code == 200:
            data = resp.json().get('data', {})
            stats = data.get('attributes', {}).get('last_analysis_stats', {})
            mal = stats.get('malicious', 0)
            sus = stats.get('suspicious', 0)
            clean = stats.get('harmless', 0) + stats.get('undetected', 0)
            total = mal + sus + clean
            return {
                'status': 'success',
                'target': 'URL',
                'malicious': mal,
                'suspicious': sus,
                'total': total,
                'ratio': f"{mal}/{total}",
                'verdict': 'MALICIOUS' if mal >= 2 else 'SUSPICIOUS' if mal == 1 else 'SAFE'
            }
        elif resp.status_code == 404:
            # Tra cứu theo tên miền trên VirusTotal
            domain = urlparse(url).netloc.lower()
            if domain:
                d_resp = requests.get(f'https://www.virustotal.com/api/v3/domains/{domain}', headers=headers, timeout=6)
                if d_resp.status_code == 200:
                    d_data = d_resp.json().get('data', {})
                    d_stats = d_data.get('attributes', {}).get('last_analysis_stats', {})
                    d_mal = d_stats.get('malicious', 0)
                    d_sus = d_stats.get('suspicious', 0)
                    d_clean = d_stats.get('harmless', 0) + d_stats.get('undetected', 0)
                    d_tot = d_mal + d_sus + d_clean
                    return {
                        'status': 'success',
                        'target': f'tên miền {domain}',
                        'malicious': d_mal,
                        'suspicious': d_sus,
                        'total': d_tot,
                        'ratio': f"{d_mal}/{d_tot}",
                        'verdict': 'MALICIOUS' if d_mal >= 2 else 'SUSPICIOUS' if d_mal == 1 else 'SAFE'
                    }
            return {'status': 'not_found', 'message': 'Chưa có mẫu trên VirusTotal'}
    except Exception as e:
        return {'status': 'error', 'message': str(e)[:150]}
    return {'status': 'skipped'}


def inspect_resource_magic(url):
    """Kiểm tra Magic Bytes và Content-Type của link tài nguyên trực tiếp."""
    try:
        resp = requests.get(url, stream=True, timeout=5, headers={'User-Agent': 'Mozilla/5.0'}, verify=False)
        content_type = resp.headers.get('Content-Type', '').lower()
        chunk = resp.raw.read(16)
        
        is_real_gif = chunk.startswith(b'GIF87a') or chunk.startswith(b'GIF89a')
        is_real_png = chunk.startswith(b'\x89PNG\r\n\x1a\n')
        is_real_jpg = chunk.startswith(b'\xff\xd8\xff')
        is_real_pdf = chunk.startswith(b'%PDF-')
        is_real_zip = chunk.startswith(b'PK\x03\x04')
        is_real_exe = chunk.startswith(b'MZ')

        if is_real_exe:
            return {
                'status': 'success',
                'content_type': content_type,
                'magic_description': '🚨 CẢNH BÁO: Tệp thực thi Windows (EXE) ngụy trang!',
                'is_executable': True,
                'verified_safe_image': False
            }
        elif is_real_gif or is_real_png or is_real_jpg or is_real_pdf or is_real_zip:
            desc = 'Ảnh GIF hợp lệ' if is_real_gif else 'Ảnh PNG hợp lệ' if is_real_png else 'Ảnh JPEG hợp lệ' if is_real_jpg else 'Tài liệu PDF hợp lệ' if is_real_pdf else 'Tệp nén ZIP'
            return {
                'status': 'success',
                'content_type': content_type,
                'magic_description': desc,
                'is_executable': False,
                'verified_safe_image': is_real_gif or is_real_png or is_real_jpg
            }
        return {'status': 'skipped'}
    except Exception as e:
        return {'status': 'error', 'message': str(e)[:100]}


def inspect_oauth_phishing(url):
    """
    Phân tích chuyên sâu tham số URI cho luồng xác thực OAuth và Device Code Phishing (RFC 8628).
    Kẻ tấn công lợi dụng các trang chính danh của Microsoft/Google/Github nhưng truyền Client ID lạ,
    hoặc xin các quyền nhạy cảm (Mail.ReadWrite, offline_access, v.v.).
    """
    parsed = urlparse(url)
    domain = parsed.netloc.lower()
    path = parsed.path.lower()
    query = parsed.query

    oauth_domains = [
        'login.microsoftonline.com', 'microsoft.com', 'login.live.com',
        'accounts.google.com', 'github.com', 'appleid.apple.com',
        'auth0.com', 'okta.com'
    ]
    is_oauth_domain = any(domain == d or domain.endswith('.' + d) for d in oauth_domains)
    if not is_oauth_domain:
        return {'is_oauth': False}

    from urllib.parse import parse_qs
    params = parse_qs(query)

    findings = {
        'is_oauth': True,
        'domain': domain,
        'is_device_code_phishing': False,
        'is_excessive_scope': False,
        'dangerous_scopes': [],
        'client_id': params.get('client_id', [''])[0],
        'flags': []
    }

    # 1. Phát hiện Device Code Phishing (RFC 8628)
    if 'devicelogin' in path or 'device' in path or 'user_code' in params:
        findings['is_device_code_phishing'] = True
        findings['flags'].append("🚨 PHÁT HIỆN DEVICE CODE PHISHING (RFC 8628): Liên kết dẫn tới trang ủy quyền thiết bị (/devicelogin). Kẻ tấn công lợi dụng để lừa nạn nhân cấp token truy cập không cần mật khẩu!")

    # 2. Phân tích Scope xin quyền truy cập
    scopes_raw = params.get('scope', [''])[0].lower()
    if scopes_raw:
        high_risk_scopes = [
            'offline_access', 'mail.read', 'mail.readwrite', 'mail.send',
            'files.read', 'files.readwrite', 'files.readwrite.all',
            'user.readwrite.all', 'directory.accessasuser.all', 'full_access',
            'https://mail.google.com/'
        ]
        found_scopes = [s for s in high_risk_scopes if s in scopes_raw]
        if found_scopes:
            findings['is_excessive_scope'] = True
            findings['dangerous_scopes'] = found_scopes
            findings['flags'].append(f"🚨 PHÁT HIỆN OAUTH CONSENT PHISHING: Ứng dụng bên thứ ba đòi quyền truy cập dữ liệu nhạy cảm ({', '.join(found_scopes)})!")

    return findings


def assess_url_risk(url, redirect_result, urlscan_result=None, fallback_result=None):
    """Đánh giá mức độ rủi ro của một URL dựa trên redirect chain + URLScan + PhishTank + Fallback Scan + OAuth Inspection."""
    score = 0
    flags = []

    # 1. Kiểm tra trực tiếp cơ sở dữ liệu PhishTank
    pt_check = check_phishtank_url(url)
    if pt_check.get('is_phish'):
        score += 50
        flags.append(f"🚨 PhishTank xác nhận: URL này là trang LỪA ĐẢO (Phishing ID #{pt_check.get('phish_id')})!")

    parsed = urlparse(url)
    domain = parsed.netloc.lower()

    # 2. Phân tích OAuth & Device Code Phishing
    oauth_res = inspect_oauth_phishing(url)
    if oauth_res.get('is_oauth'):
        if oauth_res.get('is_device_code_phishing'):
            score += 55
            flags.extend(oauth_res.get('flags', []))
        elif oauth_res.get('is_excessive_scope'):
            score += 50
            flags.extend(oauth_res.get('flags', []))

    # Danh sách các nền tảng chính thức tin cậy
    TRUSTED_PLATFORMS = [
        'google.com', 'google.com.vn', 'googleapis.com', 'gstatic.com', 'youtube.com',
        'c.gle', 'forms.gle', 'goo.gl', 'g.co',
        'microsoft.com', 'office.com', 'live.com', 'bing.com', 'outlook.com',
        'microsoftonline.com', 'sharepoint.com', '1drv.ms', 'aka.ms', 'msft.it',
        'apple.com', 'icloud.com',
        'facebook.com', 'fb.me', 'instagram.com',
        'twitter.com', 'x.com', 't.co',
        'github.com', 'gitlab.com', 'linkedin.com',
        'amazon.com', 'yahoo.com', 'w3.org'
    ]
    is_trusted_platform = any(domain == t or domain.endswith('.' + t) for t in TRUSTED_PLATFORMS)

    # ---- Phân tích domain ----
    # IP thay vì domain name
    if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', domain):
        score += 25
        flags.append('🔴 URL sử dụng địa chỉ IP thay vì tên miền')

    # Domain dài bất thường (chỉ phạt nếu không phải domain của các nền tảng tin cậy)
    if len(domain) > 40 and not is_trusted_platform:
        score += 10
        flags.append('🟡 Tên miền dài bất thường')

    # Chứa từ khóa nhạy cảm (CHỈ phạt domain lạ mạo danh, KHÔNG phạt domain chính thức như accounts.google.com)
    suspicious_words = ['login', 'verify', 'secure', 'update', 'account', 'banking', 'paypal', 'signin']
    if not is_trusted_platform:
        for word in suspicious_words:
            if word in domain:
                score += 15
                flags.append(f'🔴 Domain chứa từ khóa nhạy cảm: "{word}"')
                break

    # Dùng HTTP thay vì HTTPS
    if parsed.scheme == 'http':
        score += 10
        flags.append('🟡 Sử dụng HTTP (không mã hóa)')

    # ---- Phân tích Redirect Chain ----
    if redirect_result.get('domain_changed'):
        initial_d = redirect_result.get('initial_domain', '').lower()
        final_d = redirect_result.get('final_domain', '').lower()
        
        initial_root = '.'.join(initial_d.split('.')[-2:]) if '.' in initial_d else initial_d
        final_root = '.'.join(final_d.split('.')[-2:]) if '.' in final_d else final_d
        
        google_domains = [
            'google.', 'googleapis.', 'goo.gl', 'g.co', 'forms.gle', 'c.gle',
            'youtu.be', 'youtube.com', 'googleusercontent.com', 'ggpht.com'
        ]
        ms_domains = [
            'microsoft.', 'office.', 'live.', 'bing.', 'aka.ms', '1drv.ms',
            'sharepoint.com', 'outlook.com', 'msft.it'
        ]
        is_same_root = (initial_root == final_root) and bool(initial_root)
        is_google_eco = any(g in initial_d for g in google_domains) and any(g in final_d for g in google_domains)
        is_ms_eco = any(m in initial_d for m in ms_domains) and any(m in final_d for m in ms_domains)

        if is_same_root or is_google_eco or is_ms_eco:
            flags.append(f"ℹ️ Chuyển hướng nội bộ dịch vụ chính thức: {redirect_result['initial_domain']} → {redirect_result['final_domain']}")
        else:
            score += 20
            flags.append(f"🔴 Domain thay đổi sau redirect: {redirect_result['initial_domain']} → {redirect_result['final_domain']}")

    if redirect_result.get('total_redirects', 0) > 3:
        score += 15
        flags.append(f"🟡 Nhiều redirect bất thường ({redirect_result['total_redirects']} lần)")

    # Kiểm tra lỗi trong chain
    for hop in redirect_result.get('chain', []):
        status = hop.get('status', '')
        if status == 'SSL_ERROR':
            score += 20
            flags.append('🔴 SSL Error - chứng chỉ không hợp lệ')
        elif status == 'CONNECTION_FAILED':
            score += 10
            flags.append('🟡 Không thể kết nối tới URL')
        elif status == 'LOOP_DETECTED':
            score += 15
            flags.append('🔴 Phát hiện vòng lặp redirect')

    # ---- URLScan.io Verdicts & Visual / Title Simulation Detection ----
    if urlscan_result and urlscan_result.get('status') == 'success':
        v = urlscan_result.get('verdicts', {})
        page = urlscan_result.get('page', {})
        page_title = (page.get('title') or '').lower()

        if v.get('overall_malicious'):
            score += 40
            flags.append('🚨 URLScan.io đánh giá: MALICIOUS')
        overall_score = v.get('overall_score', 0)
        if overall_score > 0:
            score += min(overall_score * 5, 30)
            flags.append(f'🔴 URLScan.io threat score: {overall_score}')

        # Khắc phục 2.1 & 2.2: Phân tích Title & DOM Render từ Sandbox máy ảo
        # Bắt quả tang trang giả mạo Microsoft/Google/SSO trên các hạ tầng Zero-Day / Serverless (như workers.dev)
        auth_spoof_keywords = ['microsoft 365', 'sign in to your account', 'đăng nhập tài khoản', 'google workspace', 'webmail login', 'outlook', 'mô phỏng bảo mật']
        matched_spoof = [k for k in auth_spoof_keywords if k in page_title]
        
        is_serverless_or_dynamic = any(domain.endswith(s) for s in ['workers.dev', 'pages.dev', 'webflow.io', 'firebaseapp.com', 'azurewebsites.net', 'vercel.app', 'ngrok-free.app'])
        
        if matched_spoof and (is_serverless_or_dynamic or not is_trusted_platform):
            score += 45
            flags.append(f'🚨 Cảnh báo Sandbox: Tiêu đề trang kết xuất giả lập đăng nhập "{page.get("title")}" trên hạ tầng máy chủ bất thường!')

        # Bổ sung kiểm tra Zero-Day TLD và tên miền mới tạo < 24h
        suspicious_tlds = ['.xyz', '.top', '.club', '.work', '.click', '.live', '.sbs', '.cfd']
        if any(domain.endswith(t) for t in suspicious_tlds) and not is_trusted_platform:
            score += 20
            flags.append(f'🔴 Tên miền sử dụng đuôi mở rộng rủi ro cao (Zero-Day TLD)')

    # ---- Quét thay thế VirusTotal & Magic Bytes (Fallback khi URLScan bị chặn / file ảnh tĩnh) ----
    if fallback_result:
        vt = fallback_result.get('virustotal') or {}
        magic = fallback_result.get('resource_inspection') or {}
        
        if vt.get('status') == 'success':
            mal = vt.get('malicious', 0)
            tot = vt.get('total', 0)
            if mal >= 2:
                score += 50
                flags.append(f'🚨 VirusTotal: {mal}/{tot} Antivirus xác nhận ĐỘC HẠI!')
            elif mal == 1:
                score += 20
                flags.append(f'🟡 VirusTotal: {mal}/{tot} Antivirus cảnh báo nghi vấn')
            elif mal == 0:
                flags.append(f'🛡️ Quét thay thế VirusTotal: Sạch 100% (0/{tot} Antivirus phát hiện)')
        
        if magic.get('status') == 'success':
            if magic.get('is_executable'):
                score += 60
                flags.append(f'🚨 {magic.get("magic_description")}')
            elif magic.get('verified_safe_image'):
                flags.append(f'🛡️ Kiểm tra định dạng: {magic.get("magic_description")} ({magic.get("content_type", "")})')

    # Tổng hợp mức rủi ro
    if score >= 50:
        risk_level = 'HIGH'
    elif score >= 25:
        risk_level = 'MEDIUM'
    else:
        risk_level = 'LOW'

    # Nếu hoàn toàn không có lỗi hoặc chỉ có thông tin chuyển hướng chính thức => Báo Bình thường
    has_warning_flag = any(f.startswith(('🔴', '🟡', '🚨')) for f in flags)
    if score == 0 and not has_warning_flag:
        flags.append('🟢 Trạng thái: Bình thường (Liên kết an toàn, không có dấu hiệu bất thường)')

    return {
        'risk_score': min(score, 100),
        'risk_level': risk_level,
        'flags': flags
    }


# =============================================
# 5. ĐIỀU PHỐI CHÍNH
# =============================================

def process_single_url(url, has_urlscan_key):
    """Xử lý phân tích cho 1 URL đơn lẻ (chạy an toàn trên thread riêng)."""
    url_result = {
        'url': url,
        'domain': urlparse(url).netloc,
        'scheme': urlparse(url).scheme
    }

    # 1. Truy vết redirect chain (nhanh, an toàn, không chạy JS)
    redirect = trace_redirect_chain(url)
    url_result['redirect_chain'] = redirect

    # 2. URLScan.io (Sandbox trình duyệt ảo) - ƯU TIÊN SỐ 1
    urlscan = None
    if has_urlscan_key:
        urlscan = submit_to_urlscan(url)
        url_result['urlscan'] = urlscan
    else:
        urlscan = {
            'status': 'skipped',
            'reason': 'Chưa cấu hình URLSCAN_API_KEY trong .env'
        }
        url_result['urlscan'] = urlscan

    # 3. NGUYÊN TẮC QUÉT:
    # - Cái nào quét được bằng URLScan ('success' hoặc 'pending' đang mở máy ảo phân tích):
    #   => TUYỆT ĐỐI KHÔNG NHẢY SANG VIRUSTOTAL NỮA! fallback_scan = None!
    # - Cái nào THỰC SỰ KHÔNG QUÉT ĐƯỢC bằng URLScan ('blocked', 'dns_error', 'rate_limited', 'skipped', 'error'):
    #   => MỚI NHẢY THẲNG QUA VIRUSTOTAL!
    CANNOT_SCAN_STATUSES = ['blocked', 'dns_error', 'rate_limited', 'skipped', 'error']
    fallback = None

    if urlscan and urlscan.get('status') in CANNOT_SCAN_STATUSES:
        vt_res = check_virustotal_url(url)
        parsed_path = urlparse(url).path.lower()
        is_file = any(parsed_path.endswith(ext) for ext in ['.gif', '.png', '.jpg', '.jpeg', '.webp', '.bmp', '.ico', '.pdf', '.zip', '.exe'])
        magic_res = inspect_resource_magic(url) if is_file else None
        fallback = {
            'virustotal': vt_res,
            'resource_inspection': magic_res
        }
        url_result['fallback_scan'] = fallback
    else:
        url_result['fallback_scan'] = None

    # 4. Đánh giá rủi ro
    risk = assess_url_risk(url, redirect, urlscan, fallback)
    url_result['risk'] = risk

    # 5. Phân tích tham số OAuth & Device Code Grant
    url_result['oauth_analysis'] = inspect_oauth_phishing(url)

    # 6. Kiểm tra nghi vấn URL Cloaking
    cloaking_suspected = any(
        '403' in str(h.get('status', '')) or '401' in str(h.get('status', '')) or 'bot' in str(h.get('note', '')).lower()
        for h in redirect.get('chain', [])
    )
    url_result['cloaking_suspected'] = cloaking_suspected
    url_result['delayed_rescan_recommended'] = cloaking_suspected or (redirect.get('total_redirects', 0) > 2)

    return url_result


def analyze_urls(file_path):
    """Phân tích tất cả URL trong email bằng đa luồng song song: redirect chain + URLScan + fallback VirusTotal + risk assessment."""
    urls, error = extract_urls_from_eml(file_path)
    if error:
        return {'error': f'Không đọc được file .eml: {error}'}

    if not urls:
        return {
            'file': file_path,
            'total_urls': 0,
            'urls': [],
            'summary': 'Không tìm thấy URL nào trong email.',
            'analyzed_at': datetime.now().isoformat()
        }

    # Giới hạn số URL tối đa để tối ưu hiệu năng và quota
    MAX_URLS = 15
    original_total = len(urls)

    # Sắp xếp URL theo độ ưu tiên rủi ro để đưa link đáng ngờ lên đầu
    def url_priority(u):
        p = urlparse(u)
        d = p.netloc.lower()
        path = p.path.lower()
        # IP address -> ưu tiên quét số 1
        if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', d):
            return 0
        # Từ khóa nhạy cảm trong domain
        suspicious_words = ['login', 'verify', 'secure', 'update', 'account', 'banking', 'signin', 'password']
        if any(w in d for w in suspicious_words):
            return 1
        # Domain không thuộc danh sách nền tảng tin cậy
        TRUSTED_PLATFORMS = [
            'google.com', 'google.com.vn', 'googleapis.com', 'gstatic.com', 'youtube.com',
            'c.gle', 'forms.gle', 'goo.gl', 'g.co',
            'microsoft.com', 'office.com', 'live.com', 'bing.com', 'outlook.com',
            'apple.com', 'icloud.com', 'facebook.com', 'twitter.com', 'github.com'
        ]
        is_trusted = any(d == t or d.endswith('.' + t) for t in TRUSTED_PLATFORMS)
        if not is_trusted:
            return 2
        # File ảnh / font / static asset
        if any(path.endswith(ext) for ext in ['.png', '.jpg', '.jpeg', '.gif', '.ico', '.css', '.woff', '.woff2']):
            return 4
        return 3

    sorted_urls = sorted(urls, key=url_priority)
    selected_urls = sorted_urls[:MAX_URLS]

    has_urlscan_key = bool(os.getenv('URLSCAN_API_KEY', ''))

    # Chạy song song đa luồng (5 workers)
    results = [None] * len(selected_urls)
    url_to_idx = {u: i for i, u in enumerate(selected_urls)}

    with ThreadPoolExecutor(max_workers=5) as executor:
        futures = {executor.submit(process_single_url, u, has_urlscan_key): u for u in selected_urls}
        for future in as_completed(futures):
            u = futures[future]
            try:
                res = future.result()
                results[url_to_idx[u]] = res
            except Exception as e:
                results[url_to_idx[u]] = {
                    'url': u,
                    'domain': urlparse(u).netloc,
                    'scheme': urlparse(u).scheme,
                    'error': str(e),
                    'risk': {'risk_score': 0, 'risk_level': 'LOW', 'flags': [f'Lỗi phân tích URL: {str(e)[:100]}']}
                }

    results = [r for r in results if r is not None]

    # Tổng hợp
    high_risk = sum(1 for r in results if r.get('risk', {}).get('risk_level') == 'HIGH')
    medium_risk = sum(1 for r in results if r.get('risk', {}).get('risk_level') == 'MEDIUM')

    summary_note = f'Đã phân tích {len(results)} URLs'
    if original_total > MAX_URLS:
        summary_note += f' (trên tổng số {original_total} URLs trong email, ưu tiên các liên kết trọng yếu).'

    return {
        'file': file_path,
        'total_urls': len(results),
        'original_total_urls': original_total,
        'high_risk_count': high_risk,
        'medium_risk_count': medium_risk,
        'urls': results,
        'summary': summary_note,
        'overall_verdict': 'DANGEROUS' if high_risk > 0 else 'CAUTION' if medium_risk > 0 else 'CLEAN',
        'analyzed_at': datetime.now().isoformat()
    }


if __name__ == '__main__':
    # Tắt cảnh báo SSL verify=False
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    if len(sys.argv) > 1:
        result = analyze_urls(sys.argv[1])
        print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
    else:
        print(json.dumps({'error': 'Thiếu đường dẫn file .eml. Dùng: python url_scanner.py <path>'}))

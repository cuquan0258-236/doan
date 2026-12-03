"""
Mini SOAR - Attachment & Payload Analyzer
Bước 5: Phân tích file đính kèm và payload mã độc

Nguyên tắc an toàn:
- TUYỆT ĐỐI KHÔNG tự thực thi file đính kèm trên máy thật.
- Tách và lưu trữ an toàn trong thư mục cách ly (Quarantine).
- Tính mã băm cryptographic (MD5, SHA-1, SHA-256).
- Nhận diện định dạng thật qua Magic Bytes (phát hiện mạo danh extension như .pdf.exe).
- Kết nối Cloud Sandbox (Hybrid Analysis / VirusTotal) để tra cứu và lấy Báo cáo Hành vi (Behavior Report).
"""

import sys
import os
import email
import re
import json
import hashlib
import time
import zipfile
import tempfile
import shutil
import requests
from datetime import datetime

try:
    import pypdf
    HAS_PYPDF = True
except ImportError:
    HAS_PYPDF = False

# Đảm bảo UTF-8 trên Windows console
if sys.stdout.encoding != 'utf-8':
    try:
        sys.stdout.reconfigure(encoding='utf-8')
    except Exception:
        pass

# Thư mục gốc dự án
BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, BASE_DIR)

try:
    from dotenv import load_dotenv
    load_dotenv(os.path.join(BASE_DIR, '.env'))
except ImportError:
    pass

# Thư mục cách ly file đính kèm
QUARANTINE_DIR = os.path.join(BASE_DIR, 'uploads', 'attachments')
os.makedirs(QUARANTINE_DIR, exist_ok=True)

try:
    from scripts.vision_analyzer import analyze_image_file as vision_analyze_image
except ImportError:
    try:
        from vision_analyzer import analyze_image_file as vision_analyze_image
    except ImportError:
        vision_analyze_image = None


# ==============================================================
# 1. NHẬN DIỆN MAGIC BYTES & PHÁT HIỆN EXTENSION SPOOFING
# ==============================================================

MAGIC_SIGNATURES = [
    (b'MZ', 'Windows Executable / DLL (.exe, .dll, .scr)', 'exe'),
    (b'%PDF', 'PDF Document (.pdf)', 'pdf'),
    (b'PK\x03\x04', 'ZIP Archive / Office Open XML (.zip, .docx, .xlsx, .pptx, .jar)', 'zip'),
    (b'\xd0\xcf\x11\xe0', 'Microsoft Office Legacy Compound File (.doc, .xls, .ppt, .msi)', 'ole'),
    (b'Rar!\x1a\x07', 'RAR Archive (.rar)', 'rar'),
    (b'7z\xbc\xaf\x27\x1c', '7-Zip Archive (.7z)', '7z'),
    (b'\x1f\x8b\x08', 'GZIP Archive (.gz)', 'gz'),
    (b'{\\rtf', 'Rich Text Format (.rtf)', 'rtf'),
    (b'#!/bin/', 'Unix Shell Script (.sh)', 'sh')
]

DANGEROUS_EXTENSIONS = {
    'HIGH': ['.exe', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.jse', '.wsf', '.scr', '.pif', '.hta', '.cpl', '.msi', '.jar', '.reg', '.iso', '.img', '.vhd'],
    'MEDIUM': ['.docm', '.xlsm', '.pptm', '.dotm', '.xltm', '.zip', '.rar', '.7z', '.tar', '.gz', '.ace', '.cab', '.iso', '.rtf', '.chm', '.htm', '.html', '.svg']
}


def detect_file_type_magic(data):
    """Xác định loại file thực tế bằng cách đọc bytes đầu (Magic bytes)."""
    data_stripped = data.lstrip()
    data_lower = data_stripped[:64].lower()
    if data_lower.startswith(b'<!doctype html') or data_lower.startswith(b'<html') or data_lower.startswith(b'<head') or data_lower.startswith(b'<body') or data_lower.startswith(b'<h'):
        return 'HTML Web Document (.html, .htm)', 'html'
    if data_lower.startswith(b'<?xml') or data_lower.startswith(b'<svg'):
        return 'XML / SVG Document (.xml, .svg)', 'xml'

    for sig, desc, short_type in MAGIC_SIGNATURES:
        if data.startswith(sig):
            return desc, short_type
    return 'Unknown Binary / Plain Text', 'unknown'


def decode_mime_header(header_val):
    """Giải mã an toàn tên file từ MIME header (hỗ trợ UTF-8, base64)."""
    if not header_val:
        return ""
    try:
        decoded_fragments = email.header.decode_header(header_val)
        parts = []
        for fragment, encoding in decoded_fragments:
            if isinstance(fragment, bytes):
                try:
                    parts.append(fragment.decode(encoding or 'utf-8', errors='replace'))
                except Exception:
                    parts.append(fragment.decode('latin-1', errors='replace'))
            else:
                parts.append(str(fragment))
        return "".join(parts)
    except Exception:
        return str(header_val)


# ==============================================================
# 2. GIẢI MÃ BASE64 VÀ BÓC TÁCH FILE ĐÍNH KÈM TỪ .EML
# ==============================================================

def extract_attachments_from_eml(eml_path):
    """Trích xuất tất cả các file đính kèm từ file .eml và lưu cách ly."""
    if not os.path.exists(eml_path):
        return [], f"Không tìm thấy file: {eml_path}"

    try:
        with open(eml_path, 'rb') as f:
            msg = email.message_from_binary_file(f)
    except Exception as e:
        return [], f"Lỗi đọc email: {str(e)}"

    # Bóc tách candidate passwords từ thân thư (phục vụ tự động mở tệp nén password-protected)
    body_texts = []
    for part in msg.walk():
        content_disposition = str(part.get('Content-Disposition', ''))
        raw_filename = part.get_filename()
        content_type = part.get_content_type()
        if 'attachment' not in content_disposition.lower() and not raw_filename:
            if content_type in ['text/plain', 'text/html']:
                try:
                    p = part.get_payload(decode=True)
                    if p:
                        body_texts.append(p.decode('utf-8', errors='replace'))
                except Exception:
                    pass
    full_body = "\n".join(body_texts)
    pass_matches = re.findall(
        r'(?:pass(?:word)?|pwd|mật\s*khẩu|mã\s*giải\s*nén|key|code)\s*[:=]\s*["\']?([^\s<"\'\n\r]{2,40})["\']?',
        full_body,
        re.IGNORECASE
    )
    candidate_passwords = list(set([p.strip('.,;:\'"') for p in pass_matches if p.strip('.,;:\'"')]))

    attachments = []
    part_idx = 0

    for part in msg.walk():
        part_idx += 1
        content_disposition = str(part.get('Content-Disposition', ''))
        raw_filename = part.get_filename()
        content_type = part.get_content_type()

        # Kiểm tra xem part này có phải là file đính kèm không
        is_attachment = ('attachment' in content_disposition.lower() or 
                         bool(raw_filename) or 
                         ('inline' in content_disposition.lower() and content_type.startswith(('image/', 'application/', 'audio/'))))

        # Bỏ qua thân email text thuần hoặc html không có filename
        if not is_attachment or (not raw_filename and content_type in ['text/plain', 'text/html']):
            continue

        try:
            payload = part.get_payload(decode=True)
            if not payload:
                continue

            # Tên file đã chuẩn hóa
            filename = decode_mime_header(raw_filename) if raw_filename else f"attachment_{part_idx}.bin"
            # Làm sạch tên file để tránh Path Traversal
            safe_filename = os.path.basename(filename).replace(" ", "_")
            if not safe_filename:
                safe_filename = f"attachment_{part_idx}.bin"

            # Tính các mã băm
            md5_hash = hashlib.md5(payload).hexdigest()
            sha1_hash = hashlib.sha1(payload).hexdigest()
            sha256_hash = hashlib.sha256(payload).hexdigest()

            # Lưu an toàn vào thư mục cách ly Quarantined
            saved_filename = f"{sha256_hash[:16]}_{safe_filename}"
            saved_path = os.path.join(QUARANTINE_DIR, saved_filename)
            with open(saved_path, 'wb') as out_f:
                out_f.write(payload)

            # Phân tích Magic bytes
            magic_desc, short_type = detect_file_type_magic(payload)

            file_ext = os.path.splitext(safe_filename)[1].lower()

            attachments.append({
                'filename': safe_filename,
                'content_type': content_type,
                'file_size_bytes': len(payload),
                'file_size_formatted': format_file_size(len(payload)),
                'extension': file_ext,
                'quarantine_path': saved_path,
                'candidate_passwords': candidate_passwords,
                'hashes': {
                    'md5': md5_hash,
                    'sha1': sha1_hash,
                    'sha256': sha256_hash
                },
                'magic_bytes': {
                    'description': magic_desc,
                    'type': short_type,
                    'first_16_hex': payload[:16].hex()
                }
            })
        except Exception as err:
            continue

    return attachments, None


def format_file_size(size_bytes):
    """Định dạng dung lượng file dễ đọc."""
    if size_bytes >= 1024 * 1024:
        return f"{size_bytes / (1024 * 1024):.2f} MB"
    elif size_bytes >= 1024:
        return f"{size_bytes / 1024:.2f} KB"
    return f"{size_bytes} B"


# ==============================================================
# 3. PHÂN TÍCH TĨNH & PHÁT HIỆN KỸ THUẬT LỪA ĐẢO EXTENSION
# ==============================================================

def inspect_html_attachment(file_path):
    """
    Phân tích tĩnh mã nguồn tệp HTML/HTM/SVG/HTA đính kèm:
    - Bắt form thu thập mật khẩu (Credential Harvesting / Phishing)
    - Trích xuất URL đích (Form Action, window.location, meta refresh)
    - Phát hiện kỹ thuật HTML Smuggling (Blob, FileReader, base64 payload drop)
    - Nhận diện thương hiệu bị mạo danh (Microsoft 365, Google, Banking...)
    """
    if not file_path or not os.path.exists(file_path):
        return None

    try:
        with open(file_path, 'rb') as f:
            raw_bytes = f.read(2 * 1024 * 1024)  # Đọc tối đa 2MB
        content = raw_bytes.decode('utf-8', errors='replace')
    except Exception:
        return None

    flags = []
    risk_score = 0
    findings = {
        'has_password_field': False,
        'has_html_smuggling': False,
        'form_actions': [],
        'redirect_urls': [],
        'impersonated_brands': [],
        'flags': []
    }

    # 1. Phát hiện Form nhập mật khẩu (Credential Harvesting)
    has_pwd = bool(re.search(r'<input[^>]+type=[\'"]password[\'"]', content, re.IGNORECASE) or
                  re.search(r'<input[^>]+name=[\'"](?:password|passwd|pwd|pass)[\'"]', content, re.IGNORECASE))
    if has_pwd:
        findings['has_password_field'] = True
        risk_score += 55
        flags.append('🚨 NGUY HIỂM CAO: Tệp HTML đính kèm chứa form yêu cầu MẬT KHẨU (<input type="password">) - Dấu hiệu lừa đảo chiếm đoạt tài khoản (Credential Harvesting)!')

    # 2. Trích xuất Form Action đích gửi dữ liệu
    form_actions = re.findall(r'<form[^>]+action=[\'"]([^\'"]+)[\'"]', content, re.IGNORECASE)
    for act in form_actions:
        act_clean = act.strip()
        if act_clean and not act_clean.startswith('#'):
            findings['form_actions'].append(act_clean)
            risk_score += 20
            flags.append(f'🔴 Form Action gửi dữ liệu ra ngoài: {act_clean[:80]}')
            if act_clean.startswith('http://'):
                risk_score += 10
                flags.append('🟡 Dữ liệu form được gửi qua giao thức không mã hóa HTTP')

    # 3. Phát hiện chuyển hướng tự động (window.location, meta refresh)
    meta_refresh = re.findall(r'<meta[^>]+http-equiv=[\'"]refresh[\'"][^>]+content=[\'"][^\'"]*url=([^\'" >]+)', content, re.IGNORECASE)
    for r in meta_refresh:
        findings['redirect_urls'].append(r)
        risk_score += 25
        flags.append(f'🔴 Tự động chuyển hướng trang (Meta Refresh) tới: {r[:80]}')

    js_redirects = re.findall(r'(?:window\.location|location\.href|location\.replace)\s*=\s*[\'"]([^\'"]+)[\'"]', content, re.IGNORECASE)
    for r in js_redirects:
        findings['redirect_urls'].append(r)
        risk_score += 25
        flags.append(f'🔴 JavaScript tự động điều hướng trình duyệt tới: {r[:80]}')

    # 4. Phát hiện kỹ thuật HTML Smuggling (Tự sinh và tải file ngầm trên máy nạn nhân)
    smuggling_indicators = []
    if re.search(r'\b(?:new\s+Blob|Blob\s*\()\b', content, re.IGNORECASE):
        smuggling_indicators.append('Tạo đối tượng nhị phân Blob')
    if re.search(r'\b(?:createObjectURL|msSaveOrOpenBlob|msSaveBlob)\b', content, re.IGNORECASE):
        smuggling_indicators.append('Sinh URL tải ngầm qua createObjectURL')
    if re.search(r'\b(?:atob|base64)\b', content, re.IGNORECASE) and ('download' in content.lower() or 'blob' in content.lower()):
        smuggling_indicators.append('Giải mã payload Base64 ngầm')
    if re.search(r'<a[^>]+download=[\'"]?([^\'">\s]+)', content, re.IGNORECASE):
        down_match = re.search(r'<a[^>]+download=[\'"]?([^\'">\s]+)', content, re.IGNORECASE)
        down_file = down_match.group(1) if down_match else 'payload'
        smuggling_indicators.append(f'Thuộc tính download tự tải file: {down_file}')

    if len(smuggling_indicators) >= 2 or ('createObjectURL' in content and 'Blob' in content):
        findings['has_html_smuggling'] = True
        risk_score += 55
        flags.append(f"🚨 PHÁT HIỆN KỸ THUẬT HTML SMUGGLING: Tệp HTML chứa mã JavaScript tự tạo và thả file độc hại vào bộ nhớ ({', '.join(smuggling_indicators)})!")

    # 5. Phát hiện giả mạo thương hiệu lớn
    BRANDS = [
        ('Microsoft 365', ['microsoft 365', 'office 365', 'outlook', 'onedrive', 'sharepoint']),
        ('Google Workspace', ['google workspace', 'google drive', 'gmail']),
        ('Apple ID', ['apple id', 'icloud']),
        ('Banking / Tài chính', ['ngan hang', 'bank', 'vietcombank', 'techcombank', 'mbbank', 'tpbank', 'paypal', 'bidv', 'agribank']),
        ('Docusign / Adobe', ['docusign', 'adobe sign', 'acrobat'])
    ]
    content_lower = content.lower()
    for b_name, b_keywords in BRANDS:
        if any(kw in content_lower for kw in b_keywords):
            findings['impersonated_brands'].append(b_name)
            if has_pwd or len(form_actions) > 0:
                risk_score += 20
                flags.append(f'🚨 Giả mạo giao diện thương hiệu uy tín: "{b_name}" nhằm đánh cắp thông tin tài khoản!')
            break

    findings['risk_score'] = risk_score
    findings['flags'] = flags
    return findings


# ==============================================================
# 3B. PHÂN TÍCH TĨNH CHUYÊN SÂU (PDF, MACRO VBA, ENCRYPTED ARCHIVES)
# ==============================================================

def inspect_pdf_objects(file_path):
    """
    Phân tích tĩnh cấu trúc đối tượng bên trong file PDF (Deep PDF Object Parsing):
    - Quét các đối tượng thực thi nguy hiểm: /JavaScript, /JS, /OpenAction, /AA, /Launch, /EmbeddedFiles
    - Phát hiện kỹ thuật PDF Dropper & Exploit nhúng mã độc tự chạy khi mở tài liệu.
    """
    if not file_path or not os.path.exists(file_path):
        return None

    flags = []
    risk_score = 0
    findings = {
        'has_javascript': False,
        'has_open_action': False,
        'has_launch': False,
        'has_embedded_files': False,
        'suspicious_objects': []
    }

    try:
        with open(file_path, 'rb') as f:
            pdf_bytes = f.read(5 * 1024 * 1024)
    except Exception:
        return None

    # 1. Quét đối tượng JavaScript (/JavaScript hoặc /JS)
    if re.search(rb'/JavaScript\b|/JS\b', pdf_bytes, re.IGNORECASE):
        findings['has_javascript'] = True
        findings['suspicious_objects'].append('/JavaScript')
        risk_score += 45
        flags.append("🚨 PHÂN TÍCH TĨNH PDF: Phát hiện mã JavaScript nhúng (/JavaScript hoặc /JS) - Nguy cơ khai thác lỗ hổng Adobe Reader tự động!")

    # 2. Quét đối tượng OpenAction hoặc Additional Actions (/OpenAction hoặc /AA)
    if re.search(rb'/OpenAction\b|/AA\b', pdf_bytes, re.IGNORECASE):
        findings['has_open_action'] = True
        findings['suspicious_objects'].append('/OpenAction')
        risk_score += 35
        flags.append("🚨 PHÂN TÍCH TĨNH PDF: Phát hiện đối tượng /OpenAction - Tự động kích hoạt hành vi ngầm ngay khi mở file!")

    # 3. Quét đối tượng Launch (gọi ứng dụng ngoài / thực thi lệnh hệ thống)
    if re.search(rb'/Launch\b', pdf_bytes, re.IGNORECASE):
        findings['has_launch'] = True
        findings['suspicious_objects'].append('/Launch')
        risk_score += 55
        flags.append("🚨 PHÂN TÍCH TĨNH PDF CỰC KỲ NGUY HIỂM: Phát hiện lệnh /Launch - Có khả năng gọi thực thi tệp tin hoặc lệnh hệ thống ngoài!")

    # 4. Quét đối tượng tệp nhúng / payload ngầm (/EmbeddedFiles hoặc /Filespec)
    if re.search(rb'/EmbeddedFiles\b|/Filespec\b', pdf_bytes, re.IGNORECASE):
        findings['has_embedded_files'] = True
        findings['suspicious_objects'].append('/EmbeddedFiles')
        risk_score += 30
        flags.append("🔴 PHÂN TÍCH TĨNH PDF: Phát hiện tệp tin nhúng ngầm bên trong (/EmbeddedFiles) - Dấu hiệu của PDF Dropper!")

    findings['risk_score'] = risk_score
    findings['flags'] = flags
    return findings


def inspect_office_macro_deep(file_path, ext):
    """
    Phân tích tĩnh chuyên sâu mã Macro VBA trong tài liệu Microsoft Office (Word, Excel, PowerPoint):
    - Bóc tách cấu trúc ZIP/OpenXML tìm vbaProject.bin hoặc quét tệp OLE Compound
    - Nhận diện các điểm kích hoạt tự động (AutoOpen, Document_Open, Workbook_Open)
    - Phát hiện các hàm nguy hiểm gọi hệ điều hành (Shell, PowerShell, URLDownloadToFile, VirtualAlloc)
    """
    if not file_path or not os.path.exists(file_path):
        return None

    flags = []
    risk_score = 0
    auto_hooks = []
    dangerous_apis = []

    hooks_patterns = [
        (b'AutoOpen', 'AutoOpen'), (b'Auto_Open', 'Auto_Open'),
        (b'AutoExec', 'AutoExec'), (b'Document_Open', 'Document_Open'),
        (b'Workbook_Open', 'Workbook_Open'), (b'AutoClose', 'AutoClose'),
        (b'Document_Close', 'Document_Close')
    ]

    api_patterns = [
        (b'Shell', 'Shell Execution'), (b'WScript.Shell', 'WScript.Shell'),
        (b'PowerShell', 'PowerShell Execution'), (b'powershell', 'PowerShell Execution'),
        (b'cmd.exe', 'CMD Execution'), (b'URLDownloadToFile', 'URLDownloadToFile (Tải mã độc từ C2)'),
        (b'VirtualAlloc', 'VirtualAlloc (Cấp phát bộ nhớ Shellcode)'),
        (b'CreateObject', 'CreateObject Automation')
    ]

    vba_data = b""

    # Trường hợp 1: Tệp Office dạng OpenXML nén ZIP (.docm, .xlsm, .pptm hoặc .zip)
    if zipfile.is_zipfile(file_path):
        try:
            with zipfile.ZipFile(file_path, 'r') as zf:
                for name in zf.namelist():
                    if 'vbaProject.bin' in name or name.endswith('.bin'):
                        try:
                            vba_data += zf.read(name)
                        except Exception:
                            pass
        except Exception:
            pass

    # Trường hợp 2: Tệp Office định dạng OLE Legacy (.doc, .xls, .ppt) hoặc đọc trực tiếp
    if not vba_data:
        try:
            with open(file_path, 'rb') as f:
                vba_data = f.read(5 * 1024 * 1024)
        except Exception:
            pass

    if vba_data:
        for pat, label in hooks_patterns:
            if re.search(re.escape(pat), vba_data, re.IGNORECASE):
                auto_hooks.append(label)

        for pat, label in api_patterns:
            if re.search(re.escape(pat), vba_data, re.IGNORECASE):
                dangerous_apis.append(label)

    if auto_hooks or dangerous_apis:
        risk_score += 45
        if auto_hooks:
            flags.append(f"🚨 PHÂN TÍCH TĨNH MACRO VBA: Phát hiện điểm kích hoạt tự động ({', '.join(set(auto_hooks))}) - Mã độc tự chạy khi mở tài liệu!")
        if dangerous_apis:
            risk_score += 25
            flags.append(f"🚨 PHÂN TÍCH TĨNH MACRO VBA: Phát hiện API hệ thống nguy hiểm ({', '.join(set(dangerous_apis))})!")

    return {
        'has_macro': bool(auto_hooks or dangerous_apis or 'vba' in ext),
        'auto_hooks': list(set(auto_hooks)),
        'dangerous_apis': list(set(dangerous_apis)),
        'risk_score': risk_score,
        'flags': flags
    }


def inspect_password_protected_archive(file_path, candidate_passwords=None):
    """
    Phát hiện tệp nén có mật khẩu bảo vệ và tự động giải nén thử nghiệm bằng
    các mật khẩu trích xuất từ nội dung email (chống kỹ thuật vượt quét Gateway).
    """
    if not file_path or not os.path.exists(file_path):
        return None

    if not zipfile.is_zipfile(file_path):
        return None

    try:
        zf = zipfile.ZipFile(file_path, 'r')
    except Exception:
        return None

    # Kiểm tra xem có file nào bên trong bị khóa mật khẩu không
    is_encrypted = False
    for zinfo in zf.infolist():
        if zinfo.flag_bits & 0x1:
            is_encrypted = True
            break

    if not is_encrypted:
        zf.close()
        return {'is_encrypted': False}

    flags = ["🟡 Phát hiện tệp nén ZIP có MẬT KHẨU BẢO VỆ (Password-Protected Archive)"]
    risk_score = 25
    unlocked = False
    used_password = None
    dangerous_inner_files = []

    # Danh sách mật khẩu thử nghiệm: từ email + các mật khẩu phổ biến thường gặp trong malware
    passwords_to_try = list(candidate_passwords or [])
    common_phish_passwords = ['1234', '12345', '123456', 'password', 'pass', 'infected', 'invoice']
    for cp in common_phish_passwords:
        if cp not in passwords_to_try:
            passwords_to_try.append(cp)

    temp_extract_dir = tempfile.mkdtemp(prefix="soar_zip_sandbox_")
    try:
        for candidate_pwd in passwords_to_try:
            try:
                # Thử giải nén bằng mật khẩu
                zf.extractall(path=temp_extract_dir, pwd=candidate_pwd.encode('utf-8'))
                unlocked = True
                used_password = candidate_pwd
                break
            except Exception:
                continue

        if unlocked:
            flags.append(f"🔓 GIẢI NÉN THÀNH CÔNG: Tệp nén đã được tự động mở khóa bằng mật khẩu tìm thấy ('{used_password}')!")
            # Quét các file bên trong sau khi giải nén
            for root, _, files in os.walk(temp_extract_dir):
                for f_name in files:
                    inner_path = os.path.join(root, f_name)
                    inner_ext = os.path.splitext(f_name)[1].lower()
                    
                    # Kiểm tra đuôi thực thi
                    if inner_ext in ['.exe', '.scr', '.bat', '.vbs', '.js', '.hta', '.ps1', '.cmd', '.cpl']:
                        dangerous_inner_files.append(f"{f_name} (Tệp thực thi {inner_ext})")
                    else:
                        # Đọc magic bytes
                        try:
                            with open(inner_path, 'rb') as inf:
                                head = inf.read(4)
                                if head.startswith(b'MZ'):
                                    dangerous_inner_files.append(f"{f_name} (PE Executable ngụy trang)")
                        except Exception:
                            pass

            if dangerous_inner_files:
                risk_score += 55
                flags.append(f"🚨 CỰC KỲ NGUY HIỂM: Tệp nén có mật khẩu chứa payload độc hại ẩn giấu ({', '.join(dangerous_inner_files)})!")
        else:
            flags.append("⚠️ Tệp nén được bảo vệ bằng mật khẩu nhưng chưa giải mã được bằng mật khẩu trong thư.")
    finally:
        zf.close()
        try:
            shutil.rmtree(temp_extract_dir, ignore_errors=True)
        except Exception:
            pass

    return {
        'is_encrypted': True,
        'unlocked': unlocked,
        'used_password': used_password,
        'has_malicious_inner_file': bool(dangerous_inner_files),
        'dangerous_inner_files': dangerous_inner_files,
        'risk_score': risk_score,
        'flags': flags
    }


def analyze_attachment_heuristics(att):
    """Phân tích các đặc điểm tĩnh đáng ngờ của file đính kèm."""
    filename = att['filename'].lower()
    ext = att['extension'].lower()
    magic_type = att['magic_bytes']['type']
    flags = []
    risk_score = 0

    # 1. Phát hiện kỹ thuật Double Extension (ví dụ: Invoice_2026.pdf.exe)
    double_ext_pattern = r'\.(pdf|docx|xlsx|doc|xls|txt|jpg|png|csv)\.(exe|bat|vbs|js|scr|pif|ps1|hta|cmd|cpl|wsf)$'
    if re.search(double_ext_pattern, filename):
        risk_score += 45
        flags.append('🚨 NGUY HIỂM CAO: Phát hiện kỹ thuật Double Extension (giả dạng tài liệu văn phòng nhưng là file thực thi độc hại)')

    # 2. Định dạng file thực thi trực tiếp
    if ext in DANGEROUS_EXTENSIONS['HIGH']:
        risk_score += 40
        flags.append(f'🔴 ĐỊNH DẠNG NGUY HIỂM: Phần mở rộng có thể thực thi mã độc trực tiếp ({ext})')
    elif ext in DANGEROUS_EXTENSIONS['MEDIUM']:
        risk_score += 20
        if ext in ['.docm', '.xlsm', '.pptm']:
            flags.append(f'🟡 Macro-Enabled Document: Tệp văn phòng chứa Macro VBA ({ext}), có nguy cơ tự chạy mã độc khi mở')
        elif ext in ['.zip', '.rar', '.7z', '.iso']:
            flags.append(f'🟡 Tệp nén/Ảnh đĩa ({ext}): Hacker thường dùng để ẩn giấu payload vượt mặt bộ lọc email')
        else:
            flags.append(f'🟡 Định dạng tệp cần lưu ý ({ext})')

    # 3. Phát hiện Extension Spoofing qua Magic Bytes
    if magic_type == 'exe' and ext not in ['.exe', '.dll', '.scr', '.cpl']:
        risk_score += 50
        flags.append(f'🚨 CỰC KỲ NGUY HIỂM (Extension Spoofing): Tên file là "{ext}" nhưng nội dung bên trong thực chất là FILE THỰC THI WINDOWS (PE/EXE)!')
    elif magic_type == 'zip' and ext not in ['.zip', '.docx', '.xlsx', '.pptx', '.jar', '.apk']:
        risk_score += 25
        flags.append(f'🟡 Magic Byte Mismatch: Tên file là "{ext}" nhưng ruột file là cấu trúc ZIP/Archive')

    # 4. Tên file chứa từ khóa mồi nhử thường gặp
    phishing_keywords = ['invoice', 'receipt', 'payment', 'salary', 'bonus', 'bank', 'xac_minh', 'xac_thuc', 'hoa_don', 'thanh_toan', 'luong']
    if any(kw in filename for kw in phishing_keywords) and (risk_score > 0):
        risk_score += 10
        flags.append('🟡 Tên file dùng mồi nhử tài chính/lương bổng/xác thực để kích thích người nhận mở tệp')

    # 5. Phân tích sâu mã nguồn tệp HTML/HTM/SVG/HTA đính kèm (Phát hiện Phishing & HTML Smuggling)
    html_analysis = None
    if ext in ['.html', '.htm', '.svg', '.hta'] or att.get('content_type') == 'text/html' or magic_type in ['html', 'xml']:
        html_analysis = inspect_html_attachment(att.get('quarantine_path'))
        if html_analysis:
            att['html_analysis'] = html_analysis
            risk_score += html_analysis.get('risk_score', 0)
            flags.extend(html_analysis.get('flags', []))

    # 6. Phân tích tĩnh cấu trúc đối tượng PDF (Deep PDF Object Parsing)
    pdf_analysis = None
    if ext == '.pdf' or magic_type == 'pdf':
        pdf_analysis = inspect_pdf_objects(att.get('quarantine_path'))
        if pdf_analysis:
            att['pdf_analysis'] = pdf_analysis
            risk_score += pdf_analysis.get('risk_score', 0)
            flags.extend(pdf_analysis.get('flags', []))

    # 7. Phân tích tĩnh mã Macro VBA trong tài liệu Office
    macro_analysis = None
    if ext in ['.docm', '.xlsm', '.pptm', '.doc', '.xls', '.ppt'] or magic_type in ['ole', 'zip']:
        macro_analysis = inspect_office_macro_deep(att.get('quarantine_path'), ext)
        if macro_analysis and macro_analysis.get('has_macro'):
            att['macro_analysis'] = macro_analysis
            risk_score += macro_analysis.get('risk_score', 0)
            flags.extend(macro_analysis.get('flags', []))

    # 8. Phân tích tệp nén có mật khẩu bảo vệ & giải nén tự động (Password-Protected Archive)
    archive_analysis = None
    if ext in ['.zip'] or magic_type == 'zip':
        archive_analysis = inspect_password_protected_archive(att.get('quarantine_path'), att.get('candidate_passwords'))
        if archive_analysis and archive_analysis.get('is_encrypted'):
            att['archive_analysis'] = archive_analysis
            risk_score += archive_analysis.get('risk_score', 0)
            flags.extend(archive_analysis.get('flags', []))

    # 9. Phân tích hình ảnh đính kèm bằng Ollama Vision (Hóa đơn giả TOAD / Mã QR Quishing / Lừa đảo dạng ảnh)
    vision_analysis = None
    if vision_analyze_image and ext in ['.png', '.jpg', '.jpeg', '.webp', '.bmp', '.gif']:
        vision_analysis = vision_analyze_image(att.get('quarantine_path'))
        att['vision_analysis'] = vision_analysis
        if vision_analysis and vision_analysis.get('status') == 'success':
            vdata = vision_analysis.get('data') or {}
            v_verdict = str(vdata.get('verdict') or '').upper()
            if vdata.get('is_fake_invoice'):
                risk_score += 45
                phones = ', '.join(vdata.get('detected_phone_numbers') or [])
                flags.append(f'🚨 AI Vision: Ảnh đính kèm là HÓA ĐƠN GIẢ MẠO (TOAD/Callback Phishing){(" - Hotline: " + phones) if phones else ""}')
            if vdata.get('has_qr_code') and v_verdict in ('PHISHING', 'SUSPICIOUS'):
                risk_score += 40
                flags.append(f'🚨 AI Vision: Ảnh chứa MÃ QR LỪA ĐẢO (Quishing): {vdata.get("explanation", "")}')
            elif vdata.get('is_login_lure') or v_verdict == 'PHISHING':
                risk_score += 40
                flags.append(f'🚨 AI Vision: Phát hiện nội dung lừa đảo trong ảnh đính kèm ({vdata.get("explanation", "")})')
            elif v_verdict == 'SUSPICIOUS':
                risk_score += 15
                flags.append(f'🟡 AI Vision: Ảnh đính kèm có dấu hiệu nghi vấn ({vdata.get("explanation", "")})')

    # Xác định mức độ rủi ro
    has_critical_findings = (
        (html_analysis and (html_analysis.get('has_password_field') or html_analysis.get('has_html_smuggling'))) or
        (archive_analysis and archive_analysis.get('has_malicious_inner_file')) or
        (pdf_analysis and (pdf_analysis.get('has_launch') or (pdf_analysis.get('has_javascript') and pdf_analysis.get('has_open_action')))) or
        (macro_analysis and bool(macro_analysis.get('dangerous_apis') and macro_analysis.get('auto_hooks'))) or
        (vision_analysis and vision_analysis.get('status') == 'success' and (vision_analysis.get('data', {}).get('is_fake_invoice') or str(vision_analysis.get('data', {}).get('verdict', '')).upper() == 'PHISHING'))
    )

    if has_critical_findings or risk_score >= 50:
        level = 'HIGH'
        risk_score = max(risk_score, 85)
    elif risk_score >= 20:
        level = 'MEDIUM'
    else:
        level = 'LOW'

    return {
        'risk_score': min(risk_score, 100),
        'risk_level': level,
        'flags': flags
    }


# ==============================================================
# 4. TÍCH HỢP CLOUD SANDBOX & THREAT INTELLIGENCE (HYBRID ANALYSIS / VIRUSTOTAL)
# ==============================================================

def query_hybrid_analysis(sha256_hash, api_key):
    """
    Tra cứu báo cáo hành vi từ Hybrid Analysis (Falcon Sandbox) bằng mã băm SHA-256.
    Không cần upload file, cho kết quả tức thì nếu mẫu đã từng được phân tích.
    """
    url = f"https://www.hybrid-analysis.com/api/v2/overview/{sha256_hash}/summary"
    headers = {
        "api-key": api_key,
        "User-Agent": "Falcon Sandbox",
        "accept": "application/json"
    }

    try:
        resp = requests.get(url, headers=headers, timeout=15)
        if resp.status_code == 200:
            rep = resp.json()
            verdict = rep.get("verdict", "no specific threat")
            threat_score = rep.get("threat_score", 0)
            multiscan = rep.get("multiscan_result", 0)

            return {
                "status": "success",
                "provider": "Hybrid Analysis (Falcon Sandbox)",
                "found": True,
                "verdict": verdict,
                "threat_score": threat_score,
                "multiscan_result": multiscan,
                "report_url": f"https://www.hybrid-analysis.com/sample/{sha256_hash}"
            }
        elif resp.status_code == 404:
            return {
                "status": "not_found",
                "provider": "Hybrid Analysis",
                "message": "Mẫu mã băm này chưa có trong cơ sở dữ liệu của Hybrid Analysis"
            }
        elif resp.status_code == 403:
            return {"status": "error", "provider": "Hybrid Analysis", "message": "API Key không hợp lệ hoặc hết hạn"}
        elif resp.status_code == 429:
            return {"status": "rate_limited", "provider": "Hybrid Analysis", "message": "Vượt quá giới hạn gọi API"}
        else:
            return {"status": "error", "provider": "Hybrid Analysis", "message": f"HTTP {resp.status_code}"}
    except Exception as e:
        return {"status": "error", "provider": "Hybrid Analysis", "message": str(e)[:200]}


def query_virustotal(sha256_hash, api_key):
    """Tra cứu kết quả quét từ VirusTotal API v3 bằng SHA-256."""
    url = f"https://www.virustotal.com/api/v3/files/{sha256_hash}"
    headers = {
        "x-apikey": api_key,
        "accept": "application/json"
    }

    try:
        resp = requests.get(url, headers=headers, timeout=15)
        if resp.status_code == 200:
            data = resp.json().get("data", {}).get("attributes", {})
            stats = data.get("last_analysis_stats", {})
            malicious_count = stats.get("malicious", 0)
            total_engines = sum(stats.values()) if stats else 0

            return {
                "status": "success",
                "provider": "VirusTotal",
                "found": True,
                "malicious_count": malicious_count,
                "total_engines": total_engines,
                "detection_ratio": f"{malicious_count}/{total_engines}",
                "verdict": "MALICIOUS" if malicious_count >= 3 else "SUSPICIOUS" if malicious_count >= 1 else "CLEAN",
                "suggested_threat_label": data.get("popular_threat_classification", {}).get("suggested_threat_label", "N/A"),
                "report_url": f"https://www.virustotal.com/gui/file/{sha256_hash}"
            }
        elif resp.status_code == 404:
            return {
                "status": "not_found",
                "provider": "VirusTotal",
                "message": "Chưa có báo cáo trên VirusTotal cho mã băm này"
            }
        else:
            return {"status": "error", "provider": "VirusTotal", "message": f"HTTP {resp.status_code}"}
    except Exception as e:
        return {"status": "error", "provider": "VirusTotal", "message": str(e)[:200]}


def submit_to_hybrid_analysis(file_path, api_key):
    """
    Nổ mẫu (Detonate): Tải file lên Hybrid Analysis để chạy trong máy ảo Windows.
    Chỉ gọi khi tra cứu hash trả về 'not_found' — mẫu chưa từng có báo cáo.
    Môi trường sandbox mặc định: 160 = Windows 10 64-bit.
    Lưu ý: Domain API phải là https://hybrid-analysis.com (không có www để tránh bị redirect drop POST body).
    """
    url = "https://hybrid-analysis.com/api/v2/submit/file"
    headers = {
        "api-key": api_key,
        "User-Agent": "Falcon Sandbox",
        "accept": "application/json"
    }

    try:
        with open(file_path, 'rb') as f:
            files = {'file': (os.path.basename(file_path), f)}
            data  = {'environment_id': 160, 'no_share_third_party': 'true'}
            resp  = requests.post(url, headers=headers, files=files, data=data, timeout=30)

        if resp.status_code in (200, 201):
            job    = resp.json()
            job_id = job.get('job_id') or job.get('id') or job.get('submission_id')
            sha256 = job.get('sha256', '')
            return {
                'status': 'submitted',
                'provider': 'Hybrid Analysis (Falcon Sandbox)',
                'submitted': True,
                'job_id': job_id,
                'sha256': sha256,
                'message': 'File đã được gửi lên máy ảo để nổ mẫu. Kết quả sẽ sẵn sau ~3-5 phút.',
                'report_url': f"https://www.hybrid-analysis.com/sample/{sha256}" if sha256 else None
            }
        elif resp.status_code == 400:
            return {'status': 'error', 'provider': 'Hybrid Analysis', 'message': f'Sandbox từ chối file: {resp.text[:200]}'}
        elif resp.status_code == 403:
            return {'status': 'error', 'provider': 'Hybrid Analysis', 'message': 'API Key không hợp lệ hoặc gói miễn phí không hỗ trợ submit'}
        elif resp.status_code == 429:
            return {'status': 'rate_limited', 'provider': 'Hybrid Analysis', 'message': 'Vượt quá giới hạn submit/ngày'}
        else:
            return {'status': 'error', 'provider': 'Hybrid Analysis', 'message': f'HTTP {resp.status_code}: {resp.text[:200]}'}
    except Exception as e:
        return {'status': 'error', 'provider': 'Hybrid Analysis', 'message': f'Lỗi khi gửi file: {str(e)[:200]}'}


def submit_to_virustotal(file_path, api_key):
    """
    Nộp file lên VirusTotal để quét bằng 70+ Antivirus engine.
    Chỉ gọi khi Hash lookup trả về 404 (chưa có dữ liệu).
    """
    url = "https://www.virustotal.com/api/v3/files"
    headers = {
        "x-apikey": api_key,
        "accept": "application/json"
    }

    try:
        with open(file_path, 'rb') as f:
            files = {'file': (os.path.basename(file_path), f)}
            resp  = requests.post(url, headers=headers, files=files, timeout=30)

        if resp.status_code in (200, 201):
            data    = resp.json()
            item_id = data.get('data', {}).get('id', '')
            return {
                'status': 'submitted',
                'provider': 'VirusTotal',
                'submitted': True,
                'analysis_id': item_id,
                'message': 'File đã được nộp lên VirusTotal để quét bằng 70+ Antivirus. Kết quả sẵn sau ~1-2 phút.',
                'report_url': f"https://www.virustotal.com/gui/file-analysis/{item_id}" if item_id else None
            }
        elif resp.status_code == 400:
            return {'status': 'error', 'provider': 'VirusTotal', 'message': 'File bị từ chối (quá lớn hoặc sai định dạng)'}
        elif resp.status_code == 403:
            return {'status': 'error', 'provider': 'VirusTotal', 'message': 'API Key không hợp lệ'}
        elif resp.status_code == 429:
            return {'status': 'rate_limited', 'provider': 'VirusTotal', 'message': 'Vượt quá giới hạn upload/ngày (gói miễn phí: 4 file/phút, 500 file/ngày)'}
        else:
            return {'status': 'error', 'provider': 'VirusTotal', 'message': f'HTTP {resp.status_code}: {resp.text[:200]}'}
    except Exception as e:
        return {'status': 'error', 'provider': 'VirusTotal', 'message': f'Lỗi khi gửi file: {str(e)[:200]}'}


def poll_virustotal_analysis(analysis_id, api_key, max_wait=90):
    """
    Đợi VirusTotal hoàn tất quét và trả về kết quả.
    Vòng lặp kiểm tra mỗi 15 giây, tối đa max_wait giây.
    """
    url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
    headers = {"x-apikey": api_key, "accept": "application/json"}
    waited = 0

    while waited < max_wait:
        try:
            resp = requests.get(url, headers=headers, timeout=20)
            if resp.status_code == 200:
                data   = resp.json().get('data', {})
                attrs  = data.get('attributes', {})
                status = attrs.get('status', '')

                if status == 'completed':
                    stats     = attrs.get('stats', {})
                    malicious = stats.get('malicious', 0)
                    total     = sum(stats.values()) if stats else 0
                    sha256    = data.get('meta', {}).get('file_info', {}).get('sha256', '')
                    verdict   = 'MALICIOUS' if malicious >= 3 else 'SUSPICIOUS' if malicious >= 1 else 'CLEAN'
                    return {
                        'status': 'success',
                        'provider': 'VirusTotal',
                        'found': True,
                        'malicious_count': malicious,
                        'total_engines': total,
                        'detection_ratio': f'{malicious}/{total}',
                        'verdict': verdict,
                        'report_url': f"https://www.virustotal.com/gui/file/{sha256}" if sha256 else None
                    }
        except Exception:
            pass

        time.sleep(15)
        waited += 15

    return {
        'status': 'timeout',
        'provider': 'VirusTotal',
        'message': f'Quét chưa hoàn tất sau {max_wait}s. Vui lòng kiểm tra kết quả thủ công sau vài phút.'
    }


def fetch_sandbox_reports(sha256_hash, file_path=None):
    """
    Tổng hợp tra cứu Cloud Sandbox theo 2 bước:
    - Bước 1: Tra cứu Hash (tức thì, không upload file)
    - Bước 2: Nếu không có kết quả (not_found) VÀ file_path được cung cấp
               → Tự động nộp file lên Sandbox để nổ mẫu / quét AV
    """
    ha_key = os.getenv('HYBRID_ANALYSIS_API_KEY', '').strip()
    vt_key = os.getenv('VIRUSTOTAL_API_KEY', '').strip()

    reports = {}

    # --- Hybrid Analysis ---
    if ha_key:
        ha_result = query_hybrid_analysis(sha256_hash, ha_key)
        # Nếu không tìm thấy hash → submit file lên Sandbox
        if ha_result.get('status') == 'not_found' and file_path and os.path.isfile(file_path):
            ha_result = submit_to_hybrid_analysis(file_path, ha_key)
        reports['hybrid_analysis'] = ha_result
    else:
        reports['hybrid_analysis'] = {
            'status': 'skipped',
            'reason': 'Chưa cấu hình HYBRID_ANALYSIS_API_KEY trong .env (đăng ký miễn phí tại hybrid-analysis.com)'
        }

    # --- VirusTotal ---
    if vt_key:
        vt_result = query_virustotal(sha256_hash, vt_key)
        # Nếu không tìm thấy hash → submit file và đợi kết quả quét
        if vt_result.get('status') == 'not_found' and file_path and os.path.isfile(file_path):
            submit_result = submit_to_virustotal(file_path, vt_key)
            if submit_result.get('status') == 'submitted' and submit_result.get('analysis_id'):
                # Đợi VirusTotal quét xong (tối đa 90 giây)
                poll_result = poll_virustotal_analysis(submit_result['analysis_id'], vt_key, max_wait=90)
                vt_result = poll_result if poll_result.get('status') == 'success' else {**submit_result, 'poll_status': poll_result}
            else:
                vt_result = submit_result
        reports['virustotal'] = vt_result
    else:
        reports['virustotal'] = {
            'status': 'skipped',
            'reason': 'Chưa cấu hình VIRUSTOTAL_API_KEY trong .env'
        }

    return reports



# ==============================================================
# 5. HÀM ĐIỀU PHỐI CHÍNH
# ==============================================================

def analyze_email_attachments(eml_path):
    """Điều phối toàn bộ quy trình bóc tách và phân tích file đính kèm."""
    raw_attachments, err = extract_attachments_from_eml(eml_path)
    if err:
        return {"error": err}

    if not raw_attachments:
        return {
            "file": eml_path,
            "total_attachments": 0,
            "has_attachments": False,
            "attachments": [],
            "summary": "Email không có file đính kèm.",
            "overall_verdict": "NO_ATTACHMENTS",
            "analyzed_at": datetime.now().isoformat()
        }

    processed_attachments = []
    high_count = 0
    medium_count = 0

    for att in raw_attachments:
        sha256 = att['hashes']['sha256']

        # 1. Phân tích tĩnh & Heuristics
        heuristics = analyze_attachment_heuristics(att)
        att['heuristics'] = heuristics

        if heuristics['risk_level'] == 'HIGH':
            high_count += 1
        elif heuristics['risk_level'] == 'MEDIUM':
            medium_count += 1

        # 2. Truy vấn Cloud Sandbox / Threat Intelligence
        # Truyền quarantine_path để auto-submit nếu hash chưa có trong database
        quarantine_path = att.get('quarantine_path', None)
        sandbox_res = fetch_sandbox_reports(sha256, file_path=quarantine_path)
        att['sandbox_reports'] = sandbox_res


        # Nếu Cloud Sandbox báo Malicious, nâng điểm rủi ro
        ha_rep = sandbox_res.get('hybrid_analysis', {})
        if ha_rep.get('status') == 'success' and ha_rep.get('verdict') in ['malicious', 'suspicious']:
            heuristics['risk_score'] = max(heuristics['risk_score'], ha_rep.get('threat_score', 80))
            heuristics['risk_level'] = 'HIGH'
            heuristics['flags'].append(f"🚨 Hybrid Analysis xác nhận: {ha_rep.get('verdict').upper()} (Threat score: {ha_rep.get('threat_score')})")

        vt_rep = sandbox_res.get('virustotal', {})
        if vt_rep.get('status') == 'success' and vt_rep.get('verdict') == 'MALICIOUS':
            heuristics['risk_score'] = max(heuristics['risk_score'], 85)
            heuristics['risk_level'] = 'HIGH'
            heuristics['flags'].append(f"🚨 VirusTotal xác nhận: {vt_rep.get('detection_ratio')} Antivirus nhận diện là MÃ ĐỘC")

        processed_attachments.append(att)

    # Đánh giá tổng quan
    overall_verdict = 'DANGEROUS' if high_count > 0 else 'SUSPICIOUS' if medium_count > 0 else 'CLEAN'

    return {
        "file": eml_path,
        "total_attachments": len(processed_attachments),
        "has_attachments": True,
        "high_risk_count": high_count,
        "medium_risk_count": medium_count,
        "overall_verdict": overall_verdict,
        "attachments": processed_attachments,
        "analyzed_at": datetime.now().isoformat()
    }


if __name__ == '__main__':
    if len(sys.argv) > 1:
        result = analyze_email_attachments(sys.argv[1])
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(json.dumps({"error": "Vui lòng cung cấp đường dẫn file .eml"}))

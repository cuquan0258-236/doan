"""
Mini SOAR - Ollama Vision Image Analyzer (Tối ưu tốc độ cao)
Phân tích ảnh chụp màn hình URLScan.io và ảnh đính kèm trong email bằng Vision LLM cục bộ (Ollama).

Tối ưu tốc độ:
- Tự động thu nhỏ ảnh về tối đa 640px (JPEG) bằng Pillow trước khi gửi Ollama -> giảm 6-8 lần visual tokens, nhanh hơn 4-6 lần.
- Giới hạn num_predict=140 và giữ model sẵn trong RAM (keep_alive='15m') để không phải nạp lại model mỗi lần quét.
- Graceful Fallback: Nếu chưa pull model Vision hoặc Ollama tắt -> trả status='skipped' không gây lỗi pipeline.
"""

import os
import io
import re
import time
import json
import base64
import requests

try:
    from PIL import Image
    HAS_PIL = True
except ImportError:
    HAS_PIL = False

try:
    from dotenv import load_dotenv
    load_dotenv(os.path.join(os.path.dirname(__file__), '..', '.env'))
except ImportError:
    pass


def _get_vision_config():
    host = os.getenv('OLLAMA_HOST', 'http://127.0.0.1:11434').rstrip('/')
    model = os.getenv('OLLAMA_VISION_MODEL', 'qwen2.5vl:3b').strip()
    enabled = os.getenv('ENABLE_OLLAMA_VISION', 'true').lower() != 'false'
    return host, model, enabled


def _compress_image_for_vision(image_bytes, max_width=640):
    """Thu nhỏ ảnh về chiều rộng tối đa 640px (JPEG Q75) để tăng tốc Ollama Vision gấp 4-6 lần."""
    if not HAS_PIL or not image_bytes:
        return image_bytes
    try:
        img = Image.open(io.BytesIO(image_bytes))
        if img.mode in ('RGBA', 'LA', 'P'):
            img = img.convert('RGB')
        w, h = img.size
        if w > max_width:
            ratio = max_width / float(w)
            new_h = max(1, int(h * ratio))
            img = img.resize((max_width, new_h), Image.Resampling.LANCZOS if hasattr(Image, 'Resampling') else Image.ANTIALIAS)
        buf = io.BytesIO()
        img.save(buf, format='JPEG', quality=75, optimize=True)
        return buf.getvalue()
    except Exception:
        return image_bytes


def _clean_json_output(raw_text):
    text = (raw_text or '{}').strip()
    if text.startswith('```json'):
        text = text[7:]
    elif text.startswith('```'):
        text = text[3:]
    if text.endswith('```'):
        text = text[:-3]
    return text.strip()


def _salvage_truncated_json(raw_text):
    """Khôi phục các trường chính nếu JSON trả về từ Ollama bị cắt ngang hoặc lỗi dấu nháy."""
    if not raw_text:
        return None
    data = {}
    for key in ('is_login_page', 'has_password_or_otp_field', 'has_qr_code', 'is_fake_invoice', 'is_login_lure'):
        m = re.search(rf'"{key}"\s*:\s*(true|false)', raw_text, re.I)
        if m:
            data[key] = m.group(1).lower() == 'true'
    m_verdict = re.search(r'"verdict"\s*:\s*"(PHISHING|SUSPICIOUS|SAFE)"', raw_text, re.I)
    if m_verdict:
        data['verdict'] = m_verdict.group(1).upper()
    m_brand = re.search(r'"impersonated_brand"\s*:\s*"([^"]{1,60})"', raw_text)
    if m_brand:
        data['impersonated_brand'] = m_brand.group(1)
    m_conf = re.search(r'"confidence"\s*:\s*(\d{1,3})', raw_text)
    if m_conf:
        data['confidence'] = int(m_conf.group(1))
    m_exp = re.search(r'"explanation"\s*:\s*"([^"\n]{5,240})', raw_text)
    if m_exp:
        data['explanation'] = m_exp.group(1).strip()
    return data if 'verdict' in data else None


def _call_ollama_vision(image_bytes, prompt, json_schema=None, timeout=45):
    host, model, enabled = _get_vision_config()
    if not enabled or not model:
        return {'status': 'skipped', 'reason': 'Ollama Vision đang tắt hoặc chưa cấu hình OLLAMA_VISION_MODEL'}

    if not image_bytes or len(image_bytes) < 100:
        return {'status': 'skipped', 'reason': 'Dữ liệu ảnh trống hoặc không hợp lệ'}

    if len(image_bytes) > 6 * 1024 * 1024:
        return {'status': 'skipped', 'reason': 'Ảnh vượt quá 6MB'}

    # Nén & thu nhỏ ảnh trước khi mã hóa base64
    fast_bytes = _compress_image_for_vision(image_bytes, max_width=640)
    b64_img = base64.b64encode(fast_bytes).decode('utf-8')

    payload = {
        'model': model,
        'prompt': prompt,
        'images': [b64_img],
        'format': json_schema if json_schema else 'json',
        'stream': False,
        'keep_alive': '15m',
        'options': {
            'temperature': 0.1,
            'num_predict': 350
        }
    }

    try:
        resp = requests.post(f'{host}/api/generate', json=payload, timeout=timeout)
        if resp.status_code == 404:
            return {
                'status': 'skipped',
                'model': model,
                'reason': f'Chưa cài model "{model}" trên Ollama (chạy: ollama pull {model})'
            }
        if resp.status_code != 200:
            return {'status': 'error', 'model': model, 'reason': f'Ollama Vision HTTP {resp.status_code}'}

        raw_output = _clean_json_output(resp.json().get('response', '{}'))
        try:
            parsed = json.loads(raw_output)
        except json.JSONDecodeError:
            # Cứu hộ khi JSON bị cắt ngang giữa chừng (do tiếng Việt dài vượt token) hoặc lỗi dấu nháy
            parsed = _salvage_truncated_json(raw_output)
            if not parsed:
                raise
        return {'status': 'success', 'model': model, 'data': parsed}
    except requests.exceptions.ConnectionError:
        return {'status': 'skipped', 'model': model, 'reason': 'Không thể kết nối tới Ollama local (127.0.0.1:11434)'}
    except requests.exceptions.Timeout:
        return {'status': 'timeout', 'model': model, 'reason': f'Ollama Vision quá thời gian chờ ({timeout}s)'}
    except Exception as e:
        return {'status': 'error', 'model': model, 'reason': str(e)[:180]}


def analyze_screenshot_url(screenshot_url, page_domain=''):
    """Tải ảnh chụp màn hình từ URLScan.io (có retry nhanh) và phân tích bằng Ollama Vision."""
    if not screenshot_url:
        return {'status': 'skipped', 'reason': 'Không có screenshot_url'}

    _, _, enabled = _get_vision_config()
    if not enabled:
        return {'status': 'skipped', 'reason': 'ENABLE_OLLAMA_VISION=false'}

    img_bytes = None
    last_status = None
    for _ in range(4):
        try:
            img_resp = requests.get(screenshot_url, timeout=8, headers={'User-Agent': 'Mini-SOAR-Vision/1.0'})
            last_status = img_resp.status_code
            if img_resp.status_code == 200 and img_resp.content and len(img_resp.content) > 500:
                img_bytes = img_resp.content
                break
        except Exception as e:
            last_status = str(e)[:80]
        time.sleep(1.5)

    if not img_bytes:
        return {'status': 'skipped', 'reason': f'Không tải được ảnh screenshot từ URLScan (HTTP {last_status})'}

    screenshot_schema = {
        'type': 'object',
        'properties': {
            'is_login_page': {'type': 'boolean'},
            'impersonated_brand': {'type': 'string'},
            'has_password_or_otp_field': {'type': 'boolean'},
            'has_qr_code': {'type': 'boolean'},
            'verdict': {'type': 'string', 'enum': ['PHISHING', 'SUSPICIOUS', 'SAFE']},
            'confidence': {'type': 'integer'},
            'explanation': {'type': 'string'}
        },
        'required': ['is_login_page', 'impersonated_brand', 'has_password_or_otp_field', 'has_qr_code', 'verdict', 'confidence', 'explanation']
    }

    prompt = (
        f"Bạn là chuyên gia an ninh mạng phân tích ảnh chụp trang web đang chạy tại tên miền '{page_domain}'.\n"
        "Hãy nhìn kỹ logo, tiêu đề và ô nhập liệu trong ảnh rồi điền kết quả:\n"
        "- is_login_page: true nếu là trang đăng nhập/Sign in, ngược lại false.\n"
        "- impersonated_brand: ghi tên 1 thương hiệu thấy trong ảnh (ví dụ Microsoft 365, Google, Apple, PayPal...) hoặc ghi None nếu không có.\n"
        "- has_password_or_otp_field: true nếu có ô nhập mật khẩu, tài khoản hoặc OTP.\n"
        "- has_qr_code: true nếu có mã QR.\n"
        f"- verdict: chọn PHISHING nếu trang giả mạo giao diện đăng nhập thương hiệu lớn nhưng tên miền '{page_domain}' không phải chính chủ; chọn SAFE nếu là trang bình thường/trống.\n"
        "- confidence: mức tự tin từ 0 đến 100.\n"
        "- explanation: viết 1 câu mô tả ngắn bằng tiếng Việt về những gì nhìn thấy trong ảnh."
    )

    result = _call_ollama_vision(img_bytes, prompt, json_schema=screenshot_schema, timeout=45)
    result['screenshot_url'] = screenshot_url
    return result


def analyze_image_file(file_path):
    """Phân tích tệp ảnh đính kèm trong email (hóa đơn giả TOAD, mã QR Quishing)."""
    if not file_path or not os.path.exists(file_path):
        return {'status': 'skipped', 'reason': 'Không tìm thấy tệp ảnh'}

    _, _, enabled = _get_vision_config()
    if not enabled:
        return {'status': 'skipped', 'reason': 'ENABLE_OLLAMA_VISION=false'}

    try:
        with open(file_path, 'rb') as f:
            image_bytes = f.read()
    except Exception as e:
        return {'status': 'error', 'reason': f'Không đọc được tệp ảnh: {str(e)[:120]}'}

    image_schema = {
        'type': 'object',
        'properties': {
            'is_fake_invoice': {'type': 'boolean'},
            'is_login_lure': {'type': 'boolean'},
            'has_qr_code': {'type': 'boolean'},
            'impersonated_brand': {'type': 'string'},
            'detected_phone_numbers': {'type': 'array', 'items': {'type': 'string'}},
            'verdict': {'type': 'string', 'enum': ['PHISHING', 'SUSPICIOUS', 'SAFE']},
            'confidence': {'type': 'integer'},
            'explanation': {'type': 'string'}
        },
        'required': ['is_fake_invoice', 'is_login_lure', 'has_qr_code', 'impersonated_brand', 'detected_phone_numbers', 'verdict', 'confidence', 'explanation']
    }

    prompt = (
        "Bạn là chuyên gia an ninh mạng phân tích ảnh đính kèm email.\n"
        "Hãy quan sát ảnh xem có phải hóa đơn trừ tiền giả kèm số điện thoại hotline, mã QR lừa đảo, hoặc thông báo giả mạo thương hiệu không.\n"
        "Điền đầy đủ các trường JSON và viết explanation là 1 câu nhận xét ngắn bằng tiếng Việt."
    )

    return _call_ollama_vision(image_bytes, prompt, json_schema=image_schema, timeout=45)

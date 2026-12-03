"""
Mini SOAR - Content & Social Engineering Analyzer
Bước 3: Phân tích nội dung và kỹ thuật thao túng tâm lý (Social Engineering) bằng AI (Ollama Local)

Chức năng:
- Làm sạch nội dung email: dùng BeautifulSoup bóc tách HTML, chuẩn hóa text
- Quét nhanh từ khóa thao túng tâm lý (Urgency / Fear / Authority)
- Gọi Ollama (mô hình Qwen 2.5:3b chạy offline trên máy) với prompt chuyên gia SOC
- Đánh giá Social Engineering Score (1-100), nhận diện chiến thuật và kết luận PHISHING / SAFE
"""

import sys
import os
import email
import re
import json
import requests
from datetime import datetime

# Đảm bảo UTF-8 trên Windows console
if sys.stdout.encoding != 'utf-8':
    try:
        sys.stdout.reconfigure(encoding='utf-8')
    except Exception:
        pass

# Thêm thư mục gốc để đọc file .env
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
try:
    from dotenv import load_dotenv
    load_dotenv(os.path.join(os.path.dirname(__file__), '..', '.env'), override=True)
except ImportError:
    pass

try:
    from bs4 import BeautifulSoup
    HAS_BS4 = True
except ImportError:
    HAS_BS4 = False


def extract_and_clean_body(msg):
    """
    Trích xuất toàn bộ nội dung text và html của email,
    sau đó dùng BeautifulSoup làm sạch triệt để HTML.
    """
    text_parts = []
    html_parts = []

    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            content_disposition = str(part.get('Content-Disposition', ''))

            # Bỏ qua attachment file đính kèm
            if 'attachment' in content_disposition:
                continue

            try:
                payload = part.get_payload(decode=True)
                if not payload:
                    continue
                # Thử decode UTF-8 trước, fallback latin-1
                try:
                    decoded_str = payload.decode('utf-8', errors='replace')
                except Exception:
                    decoded_str = payload.decode('latin-1', errors='replace')

                if content_type == 'text/plain':
                    text_parts.append(decoded_str)
                elif content_type == 'text/html':
                    html_parts.append(decoded_str)
            except Exception:
                continue
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            content_type = msg.get_content_type()
            try:
                decoded_str = payload.decode('utf-8', errors='replace')
            except Exception:
                decoded_str = payload.decode('latin-1', errors='replace')

            if content_type == 'text/html':
                html_parts.append(decoded_str)
            else:
                text_parts.append(decoded_str)

    # Ưu tiên làm sạch text_plain nếu có, nếu không thì lấy HTML bóc thẻ
    raw_text = "\n".join(text_parts).strip()
    raw_html = "\n".join(html_parts).strip()

    cleaned_text = ""
    html_anomalies = []

    if raw_text:
        cleaned_text = raw_text
    
    if raw_html:
        # Nhóm 4: Bóc tách mã độc & kỹ thuật ẩn giấu trong HTML trước khi làm sạch
        if 'display:none' in raw_html.lower() or 'visibility:hidden' in raw_html.lower() or 'font-size:0' in raw_html.lower() or 'color:#ffffff' in raw_html.lower():
            html_anomalies.append('Phát hiện văn bản ngụy trang ẩn (CSS Hidden Text / Zero-Font / White-on-White)')
        
        if '<script' in raw_html.lower():
            html_anomalies.append('Phát hiện mã kịch bản JavaScript nhúng trực tiếp trong HTML email')

        if re.search(r'<img[^>]+(?:width=["\']?[01]px?["\']?|height=["\']?[01]px?["\']?)', raw_html, re.I):
            html_anomalies.append('Phát hiện Web Beacon / Tracking Pixel 1x1 theo dõi người dùng')

        if not cleaned_text:
            if HAS_BS4:
                soup = BeautifulSoup(raw_html, 'html.parser')
                # Xóa các thẻ style, script không cần thiết
                for tag in soup(['script', 'style', 'head', 'title', 'meta', 'link']):
                    tag.decompose()
                cleaned_text = soup.get_text(separator=' ', strip=True)
            else:
                # Fallback regex nếu chưa có BeautifulSoup
                cleaned_text = re.sub(r'<[^>]+>', ' ', raw_html)

    # Chuẩn hóa khoảng trắng dư thừa
    cleaned_text = re.sub(r'[ \t]+', ' ', cleaned_text)
    cleaned_text = re.sub(r'\n\s*\n', '\n', cleaned_text).strip()

    return cleaned_text, raw_html, html_anomalies


def scan_social_engineering_keywords(text):
    """Quét các từ khóa tâm lý chiến (áp lực thời gian, đe dọa, tiền bạc, tài khoản)."""
    patterns = {
        'Urgency (Khẩn cấp)': [
            r'khẩn cấp', r'khan cap', r'ngay lập tức', r'ngay lap tuc', r'trong vòng \d+ giờ',
            r'urgent', r'immediate', r'asap', r'action required', r'within \d+ hours', r'hết hạn', r'expire'
        ],
        'Fear & Threat (Đe dọa/Khóa)': [
            r'bị khóa', r'bi khoa', r'tạm ngưng', r'tam ngung', r'xóa tài khoản', r'xoa tai khoan',
            r'chặn', r'suspended', r'locked', r'terminated', r'unauthorized', r'đăng nhập lạ'
        ],
        'Credential Harvesting (Đòi mật khẩu/Xác minh)': [
            r'xác minh', r'xac minh', r'verify', r'xác thực', r'cập nhật thông tin',
            r'mật khẩu', r'password', r'click here', r'bấm vào đây', r'nhấp vào link'
        ],
        'Financial (Tài chính/Phần thưởng)': [
            r'thanh toán', r'payment', r'hóa đơn', r'invoice', r'hoàn tiền', r'refund',
            r'trúng thưởng', r'bonus', r'số dư', r'giao dịch đáng ngờ', r'subscription', r'charged'
        ]
    }

    detected_keywords = {}
    lower_text = text.lower()

    for category, regex_list in patterns.items():
        found = []
        for pat in regex_list:
            matches = re.findall(pat, lower_text)
            if matches:
                found.append(matches[0])
        if found:
            detected_keywords[category] = list(set(found))

    return detected_keywords


# ==============================================================
# BỘ BÓC TÁCH SỐ ĐIỆN THOẠI & PHÁT HIỆN CALLBACK PHISHING (TOAD)
# ==============================================================

def extract_phone_numbers(text):
    """
    Bóc tách các số điện thoại từ thân email (VoIP, Toll-free 1-800, VN hotline, số di động quốc tế).
    Phục vụ phát hiện tấn công Callback Phishing / Vishing (TOAD).
    """
    phone_patterns = [
        # Toll-free US/Canada (1-800, 888, 877, 866, 855, 844, 833)
        r'\b(?:\+?1[-.\s]?)?\(?8(?:00|33|44|55|66|77|88)\)?[-.\s]?[0-9]{3}[-.\s]?[0-9]{4}\b',
        # US/Intl standard formatted: +1 (xxx) xxx-xxxx or xxx-xxx-xxxx
        r'\b(?:\+?1[-.\s]?)?\(?[2-9][0-9]{2}\)?[-.\s]?[0-9]{3}[-.\s]?[0-9]{4}\b',
        # Hotline Việt Nam 1900 / 1800
        r'\b(?:1900|1800)[-.\s]?[0-9]{4,6}\b',
        # Số điện thoại VN (di động 10 số hoặc cố định)
        r'\b(?:\+84|0)(?:2[0-9]{1,2}|3[0-9]|5[0-9]|7[0-9]|8[0-9]|9[0-9])[0-9]{7}\b',
        # Số quốc tế tổng quát có dấu +
        r'\b\+[1-9][0-9]{0,2}[-.\s]?(?:\([0-9]{1,4}\)[-.\s]?)?[0-9]{3,4}[-.\s]?[0-9]{3,4}\b'
    ]

    found_phones = set()
    for pat in phone_patterns:
        matches = re.findall(pat, text)
        for m in matches:
            clean_m = re.sub(r'[^\d+]', '', m)
            # Loại bỏ chuỗi quá ngắn (< 8 số) hoặc quá dài (> 15 số)
            digits_only = re.sub(r'\D', '', clean_m)
            if 8 <= len(digits_only) <= 15:
                # Tránh nhầm với năm hoặc mã số thuế/zipcode
                found_phones.add(m.strip())

    return list(found_phones)


def detect_callback_phishing(text, phones, urls_count=0):
    """
    Phát hiện hình thái tấn công TOAD (Telephone-Oriented Attack Delivery) / Callback Phishing:
    - Email mạo danh hóa đơn / gia hạn dịch vụ (Geek Squad, Norton, McAfee, PayPal, Office 365, Crypto)
    - Kêu gọi nạn nhân gọi điện thoại trực tiếp vào Hotline giả mạo để hủy/khiếu nại
    - Thường KHÔNG chứa URL độc hại hoặc file thực thi nhằm vượt qua bộ lọc truyền thống.
    """
    if not phones:
        return {
            'is_toad_suspected': False,
            'phones': [],
            'confidence': 'NONE',
            'reasons': []
        }

    lower_text = text.lower()
    financial_keywords = [
        'invoice', 'subscription', 'renewal', 'billed', 'charge', 'charged',
        'geeksquad', 'geek squad', 'norton', 'mcafee', 'paypal', 'receipt',
        'order confirmation', 'bitcoin', 'crypto', 'coinbase', 'membership',
        'hóa đơn', 'gia hạn', 'thanh toán', 'trừ tiền', 'hoàn tiền', 'khiếu nại',
        'đơn hàng', 'cước phí', 'dịch vụ tự động'
    ]

    call_action_keywords = [
        'call us', 'call now', 'toll free', 'toll-free', 'helpline', 'help desk',
        'customer support', 'customer care', 'cancel your', 'dispute', 'refund department',
        'fraud department', 'contact our', 'reach us at', 'billing support',
        'liên hệ ngay', 'gọi ngay', 'tổng đài', 'hủy đơn', 'khiếu nại', 'đường dây nóng',
        'bộ phận hỗ trợ', 'phòng chăm sóc khách hàng'
    ]

    matched_financial = [k for k in financial_keywords if k in lower_text]
    matched_call_action = [k for k in call_action_keywords if k in lower_text]

    reasons = []
    is_toad = False
    confidence = 'LOW'

    if matched_financial and matched_call_action:
        is_toad = True
        confidence = 'HIGH' if urls_count == 0 else 'MEDIUM'
        reasons.append(f"Mạo danh thông báo tài chính/hóa đơn ({', '.join(matched_financial[:3])}) kết hợp số điện thoại hỗ trợ")
        reasons.append(f"Thúc ép gọi điện thoại khiếu nại/hủy đơn ({', '.join(matched_call_action[:3])})")
        if urls_count == 0:
            reasons.append("Email hoàn toàn không chứa URL độc hại (Đặc trưng cốt lõi của TOAD/Callback Phishing để qua mặt Gateway)")
    elif matched_call_action and len(phones) > 0:
        is_toad = True
        confidence = 'LOW'
        reasons.append("Chứa số điện thoại và lời kêu gọi liên hệ trực tiếp")

    return {
        'is_toad_suspected': is_toad,
        'confidence': confidence,
        'phones': phones,
        'matched_financial_keywords': matched_financial[:5],
        'matched_call_actions': matched_call_action[:5],
        'reasons': reasons
    }


def analyze_with_ollama(subject, sender, body_text):
    """
    Gửi nội dung email tới Ollama API cục bộ (http://127.0.0.1:11434).
    Mặc định sử dụng model được cấu hình trong .env (qwen2.5:3b).
    """
    ollama_host = os.getenv('OLLAMA_HOST', 'http://127.0.0.1:11434').rstrip('/')
    ollama_model = os.getenv('OLLAMA_MODEL', 'qwen2.5:3b')

    # Rút gọn body nếu quá dài để tránh vượt context và tăng tốc độ suy luận
    truncated_body = body_text[:2500] if len(body_text) > 2500 else body_text

    system_prompt = (
        "Bạn là Chuyên gia An ninh mạng (SOC Analyst) phân tích email để phát hiện tấn công Phishing và Social Engineering.\n"
        "QUY TẮC CHỐNG BÁO GIẢ (RẤT QUAN TRỌNG):\n"
        "- Email thông báo hệ thống hợp lệ, bản tin (newsletter), quảng cáo/khuyến mãi thương mại bình thường, biên lai mua hàng thật, hoặc trao đổi công việc thông thường LÀ AN TOÀN (SAFE).\n"
        "- Các cụm từ tiếp thị hoặc thông báo phổ biến như 'ưu đãi có hạn', 'xác nhận email', 'hủy đăng ký', 'cảm ơn bạn đã đặt hàng', 'tài khoản của bạn' KHÔNG ĐỦ để kết luận là PHISHING.\n"
        "- CHỈ chấm điểm cao khi có dấu hiệu thao túng rõ ràng: đe dọa khóa tài khoản gấp để ép đăng nhập link lạ, đòi mật khẩu/OTP/chuyển khoản tuyệt mật/mua thẻ cào, dụ giải nén tệp mật khẩu, dụ cấp quyền ứng dụng OAuth, hoặc hóa đơn giả ép gọi hotline.\n\n"
        "THANG ĐIỂM BẮT BUỘC (social_engineering_score từ 1 đến 100):\n"
        "- 1 đến 20  (verdict: SAFE): Email bình thường, quảng cáo/marketing hợp lệ, thông báo dịch vụ bình thường -> tactics BẮT BUỘC là mảng rỗng [].\n"
        "- 21 đến 49 (verdict: SAFE hoặc SUSPICIOUS nhẹ): Hơi thúc giục nhưng không đòi mật khẩu/tiền/link giả.\n"
        "- 50 đến 74 (verdict: SUSPICIOUS): Có dấu hiệu dẫn dụ, giả mạo hoặc tạo áp lực bất thường rõ rệt.\n"
        "- 75 đến 100 (verdict: PHISHING): Thao túng tâm lý lừa đảo rõ ràng, mức độ nguy hiểm cao.\n\n"
        "Trả về BẮT BUỘC dạng JSON thuần túy (không kèm markdown ```json):\n"
        "{\n"
        '  "social_engineering_score": <số nguyên từ 1 đến 100>,\n'
        '  "urgency_level": "<CRITICAL | HIGH | MEDIUM | LOW>",\n'
        '  "verdict": "<PHISHING | SUSPICIOUS | SAFE>",\n'
        '  "tactics": ["<Chiến thuật 1>", "<Chiến thuật 2>"],\n'
        '  "primary_target": "<Mục tiêu kẻ tấn công nhắm tới, hoặc \'Không có\' nếu SAFE>",\n'
        '  "explanation": "<Nhận xét, phân tích ngắn gọn bằng tiếng Việt (2-3 câu)>"\n'
        "}"
    )

    user_prompt = f"""
TIÊU ĐỀ: {subject}
NGƯỜI GỬI: {sender}

NỘI DUNG EMAIL:
{truncated_body}
"""

    endpoint = f"{ollama_host}/api/generate"
    payload = {
        "model": ollama_model,
        "prompt": f"{system_prompt}\n\n{user_prompt}",
        "format": "json",
        "stream": False,
        "options": {
            "temperature": 0.1,
            "top_p": 0.85
        }
    }

    try:
        response = requests.post(endpoint, json=payload, timeout=120)
        if response.status_code != 200:
            return {
                "error": f"Lỗi gọi Ollama: HTTP {response.status_code}",
                "details": response.text
            }

        res_data = response.json()
        raw_output = res_data.get('response', '{}').strip()

        # Dọn dẹp nếu model trả về bọc trong code block
        if raw_output.startswith("```json"):
            raw_output = raw_output[7:]
        elif raw_output.startswith("```"):
            raw_output = raw_output[3:]
        if raw_output.endswith("```"):
            raw_output = raw_output[:-3]
        raw_output = raw_output.strip()

        parsed_ai = json.loads(raw_output)
        return {
            "success": True,
            "model": ollama_model,
            "provider": "ollama (local)",
            "data": parsed_ai
        }
    except requests.exceptions.ConnectionError:
        return {
            "error": "Không thể kết nối tới Ollama. Hãy đảm bảo Ollama đang chạy trên máy (http://127.0.0.1:11434).",
            "provider": "ollama (local)"
        }
    except json.JSONDecodeError as je:
        return {
            "error": f"Lỗi parse JSON từ phản hồi của AI: {str(je)}",
            "raw_response": raw_output
        }
    except Exception as e:
        return {
            "error": f"Lỗi không xác định khi gọi AI: {str(e)}"
        }


def analyze_email_content(file_path):
    """Hàm điều phối phân tích nội dung email."""
    if not os.path.exists(file_path):
        return {"error": f"File không tồn tại: {file_path}"}

    try:
        with open(file_path, 'rb') as f:
            msg = email.message_from_binary_file(f)
    except Exception as e:
        return {"error": f"Không thể đọc file .eml: {str(e)}"}

    subject = str(msg.get('Subject', 'No Subject'))
    sender = str(msg.get('From', 'Unknown'))

    # 1. Trích xuất và làm sạch nội dung văn bản & bóc tách bất thường HTML
    cleaned_body, raw_html, html_anomalies = extract_and_clean_body(msg)

    # 2. Cào danh sách link/URL có trong email
    url_pattern = re.compile(r'http[s]?://[^\s<>"]+|www\.[^\s<>"]+')
    urls = list(set(re.findall(url_pattern, cleaned_body + " " + raw_html)))

    # 3. Quét từ khóa thao túng tâm lý
    keywords_detected = scan_social_engineering_keywords(f"{subject} {cleaned_body}")

    # 4. Bóc tách số điện thoại & Phát hiện Callback Phishing / TOAD
    full_text = f"{subject}\n{cleaned_body}"
    extracted_phones = extract_phone_numbers(full_text)
    toad_analysis = detect_callback_phishing(full_text, extracted_phones, urls_count=len(urls))

    # 5. Gửi AI (Ollama Local) phân tích chuyên sâu
    ai_result = analyze_with_ollama(subject, sender, cleaned_body)

    # Tổng hợp kết quả
    result = {
        "file": file_path,
        "metadata": {
            "subject": subject,
            "sender": sender,
            "body_length_chars": len(cleaned_body),
            "urls_count": len(urls),
            "phones_count": len(extracted_phones)
        },
        "clean_body": cleaned_body[:1000] + ("..." if len(cleaned_body) > 1000 else ""),
        "extracted_urls": urls,
        "extracted_phones": extracted_phones,
        "phone_analysis": toad_analysis,
        "html_anomalies": html_anomalies,
        "keywords_detected": keywords_detected,
        "ai_analysis": ai_result,
        "analyzed_at": datetime.now().isoformat()
    }

    return result


if __name__ == '__main__':
    if len(sys.argv) > 1:
        target_file = sys.argv[1]
        analysis = analyze_email_content(target_file)
        print(json.dumps(analysis, ensure_ascii=False, indent=2))
    else:
        print(json.dumps({"error": "Vui lòng cung cấp đường dẫn file .eml"}))

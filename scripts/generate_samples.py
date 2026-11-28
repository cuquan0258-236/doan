#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Bo tao email test da dang loai phishing cho he thong Mini SOAR.
An toan 100%: khong link that, khong malware that (dung EICAR test string),
chi mo phong cau truc de test rule detection.
"""

import os
import io
import random
from email.message import EmailMessage
from email.utils import formatdate
from PIL import Image, ImageDraw

OUT_DIR = "/home/claude/phishing_test_corpus/samples"
os.makedirs(OUT_DIR, exist_ok=True)

# Chuoi EICAR chuan - file test antivirus an toan, moi AV/VT deu nhan la "malicious"
EICAR = r'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'

def save(msg: EmailMessage, filename: str):
    path = os.path.join(OUT_DIR, filename)
    with open(path, "wb") as f:
        f.write(bytes(msg))
    print(f"Created: {filename}")


# ============================================================
# 1. Credential Phishing - typosquat domain, form dang nhap gia
# ============================================================
msg = EmailMessage()
msg["Subject"] = "[TEST] Tai khoan cua ban se bi khoa trong 24 gio"
msg["From"] = "Vietcombank Security <security@vietcom-bank-verify.com>"
msg["To"] = "phanquan2973@gmail.com"
msg["Date"] = formatdate(localtime=True)
msg["Reply-To"] = "no-reply@vietcom-bank-verify.com"
msg["Return-Path"] = "<bounce@totally-different-domain.ru>"
msg.set_content(
    "Kinh gui Quy khach,\n\n"
    "Tai khoan ngan hang cua Quy khach da bi tam khoa do phat hien hoat dong bat thuong.\n"
    "Vui long xac minh ngay trong 24 gio de tranh bi khoa vinh vien:\n\n"
    "https://vietcom-bank-verify.com/login?redirect=secure\n\n"
    "Tran trong,\nBo phan An ninh Vietcombank (TEST SAMPLE - KHONG PHAI LINK THAT)"
)
save(msg, "01_credential_phishing_typosquat.eml")


# ============================================================
# 2. URL dang IP thuan (khong domain)
# ============================================================
msg = EmailMessage()
msg["Subject"] = "[TEST] Ban co 1 tin nhan thoai moi"
msg["From"] = "Voicemail Service <no-reply@carrier-notice.com>"
msg["To"] = "phanquan2973@gmail.com"
msg["Date"] = formatdate(localtime=True)
msg.set_content(
    "Ban co 1 tin nhan thoai moi tu so +84*******123.\n"
    "Nghe ngay tai: http://203.0.113.45/voicemail/play?id=88231 (TEST - IP gia lap RFC5737)\n"
)
save(msg, "02_url_ip_based.eml")


# ============================================================
# 3. Redirect chain / URL rut gon
# ============================================================
msg = EmailMessage()
msg["Subject"] = "[TEST] Ban duoc chon nhan qua tang tri gia 5.000.000d"
msg["From"] = "Shopee Uu Dai <promo@shopee-uudai.info>"
msg["To"] = "phanquan2973@gmail.com"
msg["Date"] = formatdate(localtime=True)
msg.set_content(
    "Chuc mung! Ban la 1 trong 100 khach hang may man.\n"
    "Nhan qua ngay: https://bit.ly/3xTEST-fake -> redirect -> "
    "http://tinyurl.com/test-fake -> http://shopee-uudai.info/claim?id=001\n"
    "(TEST - mo phong chuoi redirect 3 buoc, link khong hoat dong)\n"
)
save(msg, "03_url_redirect_shortener.eml")


# ============================================================
# 4. BEC - khong link, khong file, chi ep chuyen tien
# ============================================================
msg = EmailMessage()
msg["Subject"] = "Gap - Can xu ly thanh toan hom nay"
msg["From"] = "Nguyen Van A (CEO) <ceo.nguyenvana@company-corp.co>"  # domain la ".co" khong phai ".com" that
msg["To"] = "phanquan2973@gmail.com"
msg["Reply-To"] = "nguyenvana.ceo2024@gmail.com"
msg["Date"] = formatdate(localtime=True)
msg.set_content(
    "Chao em,\n\n"
    "Anh dang hop voi doi tac nuoc ngoai, khong tien goi dien.\n"
    "Em chuyen gap 350,000,000 VND cho doi tac theo so tai khoan anh se gui rieng qua Zalo nhe.\n"
    "Viec nay can giu kin, chua bao ai trong cong ty, anh se giai thich sau.\n"
    "Lam ngay giup anh trong hom nay.\n\n"
    "Than,\nA. (TEST SAMPLE - mo phong BEC/CEO Fraud)"
)
save(msg, "04_bec_ceo_fraud.eml")


# ============================================================
# 5. Attachment doc hai - dung EICAR test string (an toan)
# ============================================================
msg = EmailMessage()
msg["Subject"] = "[TEST] Hoa don thanh toan thang 9 - Vui long xem file dinh kem"
msg["From"] = "Phong Ke Toan <ketoan@doi-tac-gia.com>"
msg["To"] = "phanquan2973@gmail.com"
msg["Date"] = formatdate(localtime=True)
msg.set_content("Kinh gui Anh/Chi,\n\nVui long xem hoa don dinh kem va thanh toan truoc ngay 30/9.\n\nTran trong.")
# Dat ten file .pdf nhung noi dung that la text/eicar -> test Magic Bytes mismatch
msg.add_attachment(
    EICAR.encode(),
    maintype="application",
    subtype="octet-stream",
    filename="Hoa_don_thang_9.pdf.exe",  # duoi kep - test rule ATT_DOUBLE_EXTENSION
)
save(msg, "05_attachment_eicar_double_extension.eml")


# ============================================================
# 6. Attachment - macro Office gia lap (chi la text, khong phai macro that)
# ============================================================
msg = EmailMessage()
msg["Subject"] = "[TEST] Bang luong thang 9 - Vui long kich hoat macro de xem"
msg["From"] = "HR Department <hr@noi-bo-gia.net>"
msg["To"] = "phanquan2973@gmail.com"
msg["Date"] = formatdate(localtime=True)
msg.set_content(
    "Kinh gui Anh/Chi,\n\n"
    "Dinh kem la bang luong thang 9. Vui long bat 'Enable Content' de xem day du.\n\n"
    "(TEST - noi dung file la placeholder, khong phai macro that)"
)
msg.add_attachment(
    b"PLACEHOLDER - khong phai file docm that, chi de test rule loc theo duoi file",
    maintype="application",
    subtype="vnd.ms-word.document.macroEnabled.12",
    filename="Bang_luong_T9.docm",
)
save(msg, "06_attachment_macro_office.eml")


# ============================================================
# 7. QR Code phishing (Quishing) - QR nhung trong anh dinh kem
# ============================================================
qr_url = "http://quishing-test-fake.example/scan"  # URL fake, khong hoat dong
# Khong co internet de cai thu vien qrcode that, nen ve mo phong dang luoi QR
# (KHONG phai QR that, khong quet duoc) - chi de test pipeline "phat hien anh dinh kem + OCR/QR decode"
random.seed(42)
size = 21  # kich thuoc luoi kieu QR version 1
cell = 10
img = Image.new("RGB", (size * cell, size * cell), "white")
draw = ImageDraw.Draw(img)
for y in range(size):
    for x in range(size):
        if random.random() > 0.5:
            draw.rectangle([x * cell, y * cell, (x + 1) * cell, (y + 1) * cell], fill="black")
# Ve 3 o vuong dinh vi goc kieu QR that de giong hon
for cx, cy in [(0, 0), (size - 7, 0), (0, size - 7)]:
    draw.rectangle([cx * cell, cy * cell, (cx + 7) * cell, (cy + 7) * cell], fill="black")
    draw.rectangle([(cx + 1) * cell, (cy + 1) * cell, (cx + 6) * cell, (cy + 6) * cell], fill="white")
    draw.rectangle([(cx + 2) * cell, (cy + 2) * cell, (cx + 5) * cell, (cy + 5) * cell], fill="black")
buf = io.BytesIO()
img.save(buf, format="PNG")
qr_bytes = buf.getvalue()

msg = EmailMessage()
msg["Subject"] = "[TEST] Quet ma QR de xac nhan giao hang"
msg["From"] = "Giao Hang Nhanh <thongbao@giaohang-xacnhan.info>"
msg["To"] = "phanquan2973@gmail.com"
msg["Date"] = formatdate(localtime=True)
msg.set_content(
    "Don hang cua ban dang cho xac nhan.\n"
    "Vui long quet ma QR dinh kem bang dien thoai de xac nhan dia chi giao hang.\n"
    "(TEST - QR tro toi URL gia lap khong hoat dong: " + qr_url + ")"
)
msg.add_attachment(
    qr_bytes,
    maintype="image",
    subtype="png",
    filename="ma_QR_xac_nhan.png",
)
save(msg, "07_quishing_qr_code_attachment.eml")


# ============================================================
# 8. OAuth / Consent Phishing - gia mao thong bao that cua Google
# ============================================================
msg = EmailMessage()
msg["Subject"] = "virustotalcloud-test.firebaseapp.com da nhan duoc thong tin ho so nay"
msg["From"] = "Google <no-reply@accounts.google.com>"  # header gia lap, that te se fail DKIM
msg["To"] = "phanquan2973@gmail.com"
msg["Date"] = formatdate(localtime=True)
html_body = """
<html><body>
<p><b>virustotalcloud-test.firebaseapp.com</b> da nhan duoc thong tin ho so nay</p>
<p>Ten: Nguyen Van A<br>Email: victim@example.com</p>
<p>Neu ban muon ngung su dung tinh nang Dang nhap bang Google voi virustotalcloud-test.firebaseapp.com,
hay truy cap <a href="http://consent-phishing-test.example/revoke">Tai khoan Google cua ban</a></p>
<p>(TEST SAMPLE - mo phong OAuth Consent Phishing, link khong hoat dong)</p>
</body></html>
"""
msg.set_content("Phien ban text: xem HTML de biet chi tiet. (TEST SAMPLE)")
msg.add_alternative(html_body, subtype="html")
save(msg, "08_oauth_consent_phishing.eml")


# ============================================================
# 9. HTML attachment phishing - file .html dinh kem thay vi link
# ============================================================
fake_login_html = """
<html><body>
<h2>Xac thuc lai tai khoan Microsoft 365</h2>
<form action="http://credential-harvest-test.example/submit" method="post">
Email: <input name="email"><br>
Mat khau: <input name="password" type="password"><br>
<button type="submit">Dang nhap</button>
</form>
<p>(TEST SAMPLE - form khong gui di dau, chi de test rule phat hien HTML attachment)</p>
</body></html>
"""
msg = EmailMessage()
msg["Subject"] = "[TEST] Xac thuc lai tai khoan Office 365 cua ban"
msg["From"] = "IT Support <it-support@noi-bo-gia.net>"
msg["To"] = "phanquan2973@gmail.com"
msg["Date"] = formatdate(localtime=True)
msg.set_content("Vui long mo file dinh kem va dang nhap lai de tiep tuc su dung dich vu. (TEST SAMPLE)")
msg.add_attachment(
    fake_login_html.encode(),
    maintype="text",
    subtype="html",
    filename="Xac_thuc_tai_khoan.html",
)
save(msg, "09_html_attachment_phishing.eml")


# ============================================================
# 10. Clean baseline - email hop le de test False Positive
# ============================================================
msg = EmailMessage()
msg["Subject"] = "Bien ban hop tuan - Du an ABC"
msg["From"] = "Tran Thi B <tranthib@company.com>"
msg["To"] = "phanquan2973@gmail.com"
msg["Date"] = formatdate(localtime=True)
msg.set_content(
    "Chao ca nhom,\n\n"
    "Dinh kem la bien ban hop tuan nay. Moi nguoi xem va gop y truoc thu Sau.\n\n"
    "Cam on,\nB."
)
msg.add_attachment(
    b"Noi dung bien ban hop mau, hoan toan an toan.",
    maintype="text",
    subtype="plain",
    filename="Bien_ban_hop_tuan.txt",
)
save(msg, "10_clean_baseline_legitimate.eml")

print("\nDa tao xong 10 email mau trong:", OUT_DIR)

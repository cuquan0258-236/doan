/**
 * Mini SOAR - Phishing Attack Classifier (Phiên bản Mở Rộng Chuyên Sâu)
 * Tiêu chuẩn: NIST SP 800-61 Rev. 2 & MITRE ATT&CK
 *
 * Hệ thống CHỈ phân loại 9 kỹ thuật tấn công (theo mục 1.2 của đề tài):
 *   1.2.1 Tấn công qua tệp nén đặt mật khẩu (Password-Protected Archive)     [T1027.013]
 *   1.2.2 Kỹ thuật cướp chuỗi hội thoại email (Thread Hijacking)             [T1566 / T1534]
 *   1.2.3 Lừa đảo cấp quyền ứng dụng (OAuth Consent Phishing)                [T1528]
 *   1.2.4 Tấn công lừa đảo trung gian (AiTM Phishing)                        [T1557 / T1539]
 *   1.2.5 Kỹ thuật chèn mã và lắp ráp tệp độc hại cục bộ (HTML Smuggling)    [T1027.006]
 *   1.2.6 Lừa đảo mạo danh lãnh đạo cấp cao (CEO Fraud)                      [T1566 / T1656]
 *   1.2.7 Kỹ thuật che giấu liên kết và trì hoãn kích hoạt (URL Cloaking)    [T1566.002 / T1036]
 *   1.2.8 Tấn công lừa đảo qua phản hồi cuộc gọi thoại (Callback / TOAD)     [T1566 / T1204]
 *   1.2.9 Thỏa hiệp email chuỗi cung ứng (BEC) & gian lận thanh toán (VEC)   [T1566 / T1656]
 *
 * Cơ chế: Đa nhãn (Multi-label) + Chấm điểm tin cậy (Confidence 50%-99%).
 * Không khớp 9 loại -> UNCLASSIFIED (nếu có rủi ro) hoặc BENIGN_CLEAN (an toàn).
 */

// ----------------------------------------------------------------------------
// Tiện ích chuẩn hóa dữ liệu đầu vào
// ----------------------------------------------------------------------------
function authStatus(val) {
    if (!val) return '';
    if (typeof val === 'string') return val.toLowerCase();
    return String(val.status || val.result || '').toLowerCase();
}

function hasAny(text, keywords) {
    return keywords.some(k => text.includes(k));
}

function findMatched(text, keywords) {
    return keywords.filter(k => text.includes(k));
}

function confidenceFrom(points, max) {
    const ratio = Math.min(points / max, 1);
    return Math.round(50 + ratio * 49);
}

function buildContext(email, allIOCs, ruleEvaluation) {
    const header = email.headerAnalysis || {};
    const headers = header.headers || {};
    const auth = header.authentication || {};
    const content = email.contentAnalysis || {};
    const aiData = content.ai_analysis?.data || {};

    const spf = authStatus(auth.spf);
    const dkim = authStatus(auth.dkim);
    const dmarc = authStatus(auth.dmarc);

    const anomalies = Array.isArray(header.anomalies) ? header.anomalies : [];
    const anomalyTypes = anomalies.map(a => a.type);

    const fromAddr = String(headers.from || email.sender || '').toLowerCase();
    const replyTo = String(headers.reply_to || '').toLowerCase();
    const body = String(content.clean_body || email.clean_body || email.body || '').toLowerCase();
    const subject = String(email.subject || '').toLowerCase();

    return {
        subject,
        sender: String(email.sender || '').toLowerCase(),
        fromAddr,
        replyTo,
        body,
        fullText: `${subject} ${body}`,
        aiSummary: String(content.summary || aiData.explanation || '').toLowerCase(),
        tactics: (content.tactics || aiData.tactics || []).map(t => String(t).toLowerCase()),
        htmlAnomalies: Array.isArray(content.html_anomalies) ? content.html_anomalies : [],
        attachments: email.attachmentAnalysis?.attachments || [],
        urls: email.urlAnalysis?.urls || [],
        headers,
        spf, dkim, dmarc,
        authFailed: ['fail', 'softfail'].includes(spf) || dmarc === 'fail' || dkim === 'fail',
        authNone: dmarc === 'none' && dkim === 'none',
        replyToMismatch: anomalyTypes.includes('REPLY_TO_MISMATCH'),
        domainMismatch: anomalyTypes.includes('DOMAIN_MISMATCH'),
        domainNotFound: anomalyTypes.includes('DOMAIN_NOT_FOUND'),
        typosquat: anomalyTypes.includes('TYPOSQUATTING_BRAND') || Boolean(ruleEvaluation?.typosquatInfo),
        typosquatDomain: ruleEvaluation?.typosquatInfo?.domain || '',
        brandSpoof: Boolean(ruleEvaluation?.brandSpoofInfo),
        domainAge: header.domain_analysis?.domain_age_days,
        freeMailSender: /@(gmail|yahoo|outlook|hotmail|icloud|proton|protonmail|aol|yandex|zoho|gmx)\./.test(fromAddr),
        phones: content.extracted_phones || [],
        phoneAnalysis: content.phone_analysis || {},
        mfaFatigueDetected: Boolean(email.identityAudit?.mfaFatigueDetected),
        totalScore: ruleEvaluation?.totalScore ?? (email.overallRiskScore || 0),
        verdict: ruleEvaluation?.verdict || email.riskLevel || '',
        hasMaliciousIoc: allIOCs.some(i => i.verdict === 'MALICIOUS') || (email.iocAnalysis?.maliciousCount > 0)
    };
}

// ----------------------------------------------------------------------------
// 1.2.1 Tấn công qua tệp nén đặt mật khẩu (Password-Protected Archive)
// ----------------------------------------------------------------------------
function detectPasswordArchive(ctx) {
    const ARCHIVE_EXT = ['.zip', '.rar', '.7z', '.iso', '.img', '.vhd', '.vhdx', '.tar', '.gz', '.tgz', '.cab', '.ace', '.lzh'];
    const LURE_NAMES = ['invoice', 'hóa đơn', 'hoa_don', 'salary', 'luong', 'lương', 'contract', 'hop_dong', 'payment', 'shipping', 'scan', 'document', 'report', 'order'];
    const UNZIP_LURE = ['giải nén', 'unzip', 'extract', 'nhập mật khẩu', 'enter password', 'open the attached', 'protected file', 'protected document', 'bảo vệ bằng mật khẩu', 'để mở tệp'];

    const archives = ctx.attachments.filter(a => {
        const name = String(a.filename || '').toLowerCase();
        const magic = a.magic_bytes?.type;
        return ARCHIVE_EXT.some(e => name.endsWith(e)) || ['zip', 'rar', '7z', 'gz'].includes(magic);
    });
    if (archives.length === 0) return null;

    const pwdRegex = /\b(pass(word)?|pwd|pin|mật\s*khẩu|mat\s*khau|mã\s*giải\s*nén|mã\s*mở|passcode|unlock\s*code|zip\s*pass)\b\s*[:=làis\s]+\s*['"]?[a-z0-9@#!$%^&*_-]{3,40}/i;
    const passwordInText = pwdRegex.test(ctx.body) || pwdRegex.test(ctx.subject) || pwdRegex.test(ctx.aiSummary);
    const hasCandidatePwds = archives.some(a => Array.isArray(a.candidate_passwords) && a.candidate_passwords.length > 0);
    const hasUnzipInstruction = hasAny(ctx.fullText, UNZIP_LURE);

    const evidence = [];
    let points = 0;
    let encrypted = false;

    archives.forEach(a => {
        const name = String(a.filename || '').toLowerCase();
        const arc = a.archive_analysis || {};
        const flagText = (a.heuristics?.flags || []).join(' ').toLowerCase();
        const isEnc = Boolean(arc.is_encrypted) || flagText.includes('mật khẩu bảo vệ') || flagText.includes('password-protected') || flagText.includes('encrypted');

        if (isEnc) {
            encrypted = true;
            evidence.push(`Tệp nén '${a.filename}' bị khóa mật khẩu nhằm vô hiệu hóa bộ quét Gateway/Antivirus`);
            if (arc.unlocked) {
                points += 1.5;
                evidence.push(`Sandbox đã tự động giải nén thành công bằng mật khẩu '${arc.used_password}' bóc tách từ thân thư`);
            }
            if (arc.has_malicious_inner_file || (arc.dangerous_inner_files && arc.dangerous_inner_files.length > 0)) {
                points += 2;
                const inner = (arc.dangerous_inner_files || []).join(', ');
                evidence.push(`Bên trong tệp nén chứa tệp thực thi/kịch bản nguy hiểm${inner ? ': ' + inner : ''}`);
            }
        }

        if (LURE_NAMES.some(k => name.includes(k))) {
            points += 0.5;
            evidence.push(`Tên tệp nén '${a.filename}' dùng mồi nhử tài chính/chứng từ để kích thích người nhận giải nén`);
        }

        const vtMal = a.sandbox_reports?.virustotal?.malicious_count || a.virustotal?.malicious || 0;
        const haScore = a.sandbox_reports?.hybrid_analysis?.threat_score || a.hybrid_analysis?.threat_score || 0;
        if (vtMal > 0 || haScore >= 70) {
            points += 1.5;
            evidence.push(`Tệp nén '${a.filename}' bị Threat Intel/Sandbox đánh dấu độc hại (VT: ${vtMal}, HA: ${haScore}/100)`);
        }
    });

    if (encrypted) points += 2.5;
    if (passwordInText || hasCandidatePwds) {
        points += 2;
        evidence.push('Nội dung/tiêu đề thư cung cấp trực tiếp mật khẩu giải nén cho nạn nhân');
    }
    if (hasUnzipInstruction) {
        points += 1;
        evidence.push('Thư hướng dẫn người nhận giải nén và nhập mật khẩu để xem tài liệu');
    }

    // Bắt buộc: có tệp nén VÀ (bị mã hóa HOẶC có mật khẩu trong thư)
    if (!encrypted && !passwordInText && !hasCandidatePwds) return null;

    return {
        id: 'PASSWORD_PROTECTED_ARCHIVE',
        code: '1.2.1',
        nameVi: 'Tấn công qua tệp nén đặt mật khẩu (Password-Protected Archive)',
        severity: points >= 5 ? 'CRITICAL' : 'HIGH',
        confidence: confidenceFrom(points, 8),
        icon: '🔒',
        mitre: { id: 'T1027.013', name: 'Obfuscated Files: Encrypted/Encoded File', url: 'https://attack.mitre.org/techniques/T1027/013/' },
        description: 'Kẻ tấn công nén mã độc vào tệp lưu trữ (.zip/.rar/.7z/.iso) có đặt mật khẩu và gửi kèm mật khẩu ngay trong email để vượt qua hệ thống kiểm duyệt cổng thư và Sandbox tự động.',
        indicators: Array.from(new Set(evidence)),
        remediation: 'Xóa thư ngay lập tức, không nhập mật khẩu giải nén. Chặn mã băm SHA-256 tệp nén trên EDR và mail gateway.'
    };
}

// ----------------------------------------------------------------------------
// 1.2.2 Kỹ thuật cướp chuỗi hội thoại email (Thread Hijacking)
// ----------------------------------------------------------------------------
function detectThreadHijacking(ctx) {
    const h = ctx.headers;
    const hasThreadHeader = Boolean(h.in_reply_to || h.references || h.thread_index || h.thread_topic);
    const replySubject = /^(re|fw|fwd|tr|trả lời)\s*:/i.test(ctx.subject.trim());
    const hasQuotedThread = /(-----original message-----|on .+ wrote:|vào .+ đã viết:|from:.*sent:.*subject:)/i.test(ctx.body);

    // Bắt buộc: có ít nhất 1 dấu vết chuỗi hội thoại
    if (!hasThreadHeader && !replySubject && !hasQuotedThread) return null;

    const evidence = [];
    let points = 0;

    if (hasThreadHeader) {
        points += 2;
        const hdrNames = [h.in_reply_to && 'In-Reply-To', h.references && 'References', h.thread_index && 'Thread-Index'].filter(Boolean);
        evidence.push(`Phát hiện header nối chuỗi hội thoại (${hdrNames.join(', ')})`);
    }
    if (replySubject) {
        points += 1;
        evidence.push(`Tiêu đề sử dụng tiền tố phản hồi/chuyển tiếp: '${ctx.subject}'`);
    }
    if (hasQuotedThread) {
        points += 1;
        evidence.push('Nội dung trích dẫn lại lịch sử trao đổi cũ (Quoted Thread) để tạo sự quen thuộc giả tạo');
    }

    // Các dấu hiệu bất thường của kẻ chen ngang
    const anomalies = [];
    if (ctx.authFailed) anomalies.push('Người gửi chen ngang không vượt qua xác thực SPF/DKIM/DMARC');
    else if (ctx.authNone) anomalies.push('Thiếu đồng thời chữ ký DKIM và chính sách DMARC');
    if (ctx.replyToMismatch) anomalies.push('Địa chỉ Reply-To khác địa chỉ From (cướp luồng phản hồi về hộp thư kẻ tấn công)');
    if (ctx.domainMismatch) anomalies.push('Tên miền From không khớp Return-Path');
    if (ctx.typosquat) anomalies.push(`Tên miền gửi giả mạo kiểu Typosquatting${ctx.typosquatDomain ? ': ' + ctx.typosquatDomain : ''}`);
    if (ctx.brandSpoof) anomalies.push('Tên hiển thị người gửi giả mạo thương hiệu/tổ chức');
    if (ctx.domainNotFound) anomalies.push('Tên miền người gửi không tồn tại trong DNS/WHOIS (NXDOMAIN)');
    if (typeof ctx.domainAge === 'number' && ctx.domainAge < 90) anomalies.push(`Tên miền chen ngang mới đăng ký ${ctx.domainAge} ngày`);

    const workContext = hasAny(ctx.fullText, ['invoice', 'hóa đơn', 'quote', 'báo giá', 'contract', 'hợp đồng', 'payment', 'thanh toán', 'order', 'đơn hàng', 'document', 'tài liệu']);
    if (ctx.freeMailSender && workContext) {
        anomalies.push('Dùng hộp thư miễn phí (Gmail/Yahoo/Outlook) chen ngang vào chuỗi trao đổi công việc/hóa đơn');
    }

    const hasRiskyUrl = ctx.urls.some(u => u.is_malicious || u.risk?.risk_level === 'HIGH' || (u.risk?.risk_score >= 40));
    const hasRiskyAtt = ctx.attachments.some(a => a.heuristics?.risk_level === 'HIGH' || a.archive_analysis?.is_encrypted || a.html_analysis?.has_html_smuggling);
    if (hasRiskyUrl) anomalies.push('Chèn liên kết rủi ro cao/độc hại vào giữa chuỗi hội thoại');
    if (hasRiskyAtt) anomalies.push('Đính kèm tệp nguy hiểm (mã độc/tệp nén mật khẩu/HTML Smuggling) vào chuỗi thư trả lời');
    if (ctx.hasMaliciousIoc) anomalies.push('Chứa chỉ số IOC độc hại đã được tình báo an ninh xác nhận');

    // Bắt buộc: có ít nhất 1 dấu hiệu chen ngang bất thường
    if (anomalies.length === 0) return null;

    points += anomalies.length * 1.2;
    evidence.push(...anomalies);

    if (ctx.tactics.some(t => t.includes('familiar') || t.includes('trust') || t.includes('hijack') || t.includes('impersonat'))) {
        points += 1;
        evidence.push('AI phát hiện chiến thuật lợi dụng sự quen thuộc/tin cậy từ cuộc trao đổi cũ');
    }

    return {
        id: 'THREAD_HIJACKING',
        code: '1.2.2',
        nameVi: 'Kỹ thuật cướp chuỗi hội thoại email (Thread Hijacking)',
        severity: 'CRITICAL',
        confidence: confidenceFrom(points, 8),
        icon: '🧵',
        mitre: { id: 'T1566', name: 'Phishing / Internal Spearphishing (T1534)', url: 'https://attack.mitre.org/techniques/T1534/' },
        description: 'Kẻ tấn công chèn thư vào chuỗi hội thoại công việc có sẵn (từ tài khoản bị chiếm quyền hoặc giả mạo header In-Reply-To/References/Re:) để phát tán liên kết độc hại hoặc tệp mã độc dưới vỏ bọc quen thuộc.',
        indicators: Array.from(new Set(evidence)),
        remediation: 'Xóa thư ngay lập tức, liên hệ người gửi qua điện thoại để xác minh và kiểm tra xem hộp thư đối tác có bị chiếm quyền hay không.'
    };
}

// ----------------------------------------------------------------------------
// 1.2.3 Lừa đảo cấp quyền ứng dụng (OAuth Consent Phishing)
// ----------------------------------------------------------------------------
function detectOAuthConsent(ctx) {
    const HIGH_RISK_SCOPES = [
        'offline_access', 'mail.read', 'mail.readwrite', 'mail.send', 'files.read', 'files.readwrite',
        'user.readwrite', 'directory.accessasuser', 'contacts.read', 'calendars.read',
        'full_access', 'mail.google.com', 'googleapis.com/auth/gmail', 'googleapis.com/auth/drive'
    ];
    const CONSENT_LURE = [
        'cấp quyền', 'ủy quyền', 'đồng ý truy cập', 'cho phép ứng dụng', 'grant access', 'grant permission',
        'accept permissions', 'allow access', 'review permissions', 'authorize app', 'third-party app',
        'ứng dụng bên thứ ba', 'unverified app', 'connect app', 'kết nối ứng dụng'
    ];
    const DEVICE_CODE_LURE = ['devicelogin', 'device code', 'enter the code', 'nhập mã thiết bị', 'microsoft.com/devicelogin', 'google.com/device'];

    const evidence = [];
    let points = 0;

    ctx.urls.forEach(u => {
        const url = String(u.url || '').toLowerCase();
        const oa = u.oauth_analysis || {};
        const isAuthorizeUrl = /(oauth2?\/(v2\.0\/)?authorize|\/o\/oauth2\/|common\/oauth2|response_type=(code|token)|devicelogin|google\.com\/device)/.test(url);
        const hasClientId = url.includes('client_id=') || Boolean(oa.client_id);

        if (oa.is_oauth || (isAuthorizeUrl && hasClientId) || url.includes('devicelogin')) {
            points += 2.5;
            evidence.push(`Phát hiện liên kết ủy quyền OAuth2: ${u.url}`);

            if (oa.client_id) {
                points += 1;
                evidence.push(`Ứng dụng bên thứ ba yêu cầu cấp quyền với client_id: ${oa.client_id}`);
            }

            // Kiểm tra scope nhạy cảm
            const matchedScopes = [
                ...(oa.dangerous_scopes || []),
                ...HIGH_RISK_SCOPES.filter(s => url.includes(s))
            ];
            if (oa.is_excessive_scope || matchedScopes.length > 0) {
                points += 2;
                evidence.push(`Yêu cầu cấp quyền đọc/ghi dữ liệu nhạy cảm: ${Array.from(new Set(matchedScopes)).join(', ') || 'Excessive Scope'}`);
            }

            // Kiểm tra ép màn hình consent
            if (url.includes('prompt=consent') || url.includes('approval_prompt=force')) {
                points += 1;
                evidence.push('Tham số prompt=consent cố tình ép hiển thị hộp thoại xin cấp quyền ứng dụng');
            }

            // Kiểm tra redirect_uri trỏ ra ngoài
            const redirMatch = url.match(/redirect_uri=([^&]+)/);
            if (redirMatch) {
                const redir = decodeURIComponent(redirMatch[1]);
                if (!/(microsoft\.com|google\.com|office\.com|live\.com|apple\.com)/.test(redir)) {
                    points += 1.5;
                    evidence.push(`Tham số redirect_uri chuyển mã ủy quyền (Authorization Code) về máy chủ bên ngoài: ${redir}`);
                }
            }

            // Kiểm tra Device Code Phishing (RFC 8628)
            if (oa.is_device_code_phishing || url.includes('devicelogin') || url.includes('user_code=')) {
                points += 2;
                evidence.push('Phát hiện kỹ thuật Device Code Phishing (RFC 8628) dụ nhập mã thiết bị để chiếm token không cần mật khẩu');
            }
        }
    });

    // Trường hợp Device Code Phishing chỉ gửi mã + hướng dẫn vào microsoft.com/devicelogin trong text
    const hasDeviceLure = hasAny(ctx.fullText, DEVICE_CODE_LURE);
    const hasDeviceCodeToken = /\b[A-Z0-9]{4}[-\s]?[A-Z0-9]{4,5}\b/.test(ctx.body.toUpperCase());
    if (hasDeviceLure && hasDeviceCodeToken && points === 0) {
        points += 4;
        evidence.push('Phát hiện hướng dẫn nhập mã thiết bị (Device Code Phishing - RFC 8628) trực tiếp trong nội dung thư');
    }

    if (points === 0) return null;

    if (hasAny(ctx.fullText, CONSENT_LURE)) {
        points += 1;
        evidence.push('Nội dung thư hối thúc nạn nhân nhấn "Accept / Allow / Cấp quyền" cho ứng dụng');
    }
    if (ctx.authFailed || ctx.freeMailSender) {
        points += 0.5;
        evidence.push('Người gửi có dấu hiệu bất thường danh tính (trượt xác thực hoặc hộp thư miễn phí)');
    }

    return {
        id: 'OAUTH_CONSENT_PHISHING',
        code: '1.2.3',
        nameVi: 'Lừa đảo cấp quyền ứng dụng (OAuth Consent Phishing)',
        severity: points >= 5 ? 'CRITICAL' : 'HIGH',
        confidence: confidenceFrom(points, 8),
        icon: '🔑',
        mitre: { id: 'T1528', name: 'Steal Application Access Token', url: 'https://attack.mitre.org/techniques/T1528/' },
        description: 'Kẻ tấn công lợi dụng luồng ủy quyền OAuth2 / Device Code Grant để dụ nạn nhân cấp quyền đọc thư, tệp và duy trì truy cập (offline_access) cho ứng dụng độc hại. Token vẫn còn hiệu lực ngay cả khi đổi mật khẩu.',
        indicators: Array.from(new Set(evidence)),
        remediation: 'Xóa thư, thu hồi quyền ứng dụng bên thứ ba trong Google Workspace / Microsoft Entra ID, chặn client_id và thu hồi Refresh Token.'
    };
}

// ----------------------------------------------------------------------------
// 1.2.4 Tấn công lừa đảo trung gian (Adversary-in-the-Middle Phishing - AiTM)
// ----------------------------------------------------------------------------
const TRUSTED_LOGIN_DOMAINS = [
    'microsoftonline.com', 'microsoft.com', 'live.com', 'office.com', 'outlook.com',
    'google.com', 'apple.com', 'okta.com', 'github.com', 'duo.com'
];
const PROXY_HOSTING = [
    'workers.dev', 'pages.dev', 'vercel.app', 'netlify.app', 'webflow.io', 'firebaseapp.com',
    'web.app', 'azurewebsites.net', 'ngrok-free.app', 'ngrok.io', 'trycloudflare.com',
    'duckdns.org', 'ddns.net', 'glitch.me', 'onrender.com', 'repl.co', 'r2.dev'
];
const RISKY_TLDS = ['.xyz', '.top', '.click', '.live', '.sbs', '.cfd', '.icu', '.tk', '.ml', '.ga', '.gq', '.cf', '.pw', '.buzz'];
const LOGIN_TOKENS = [
    'login', 'signin', 'sign-in', 'sso', 'auth', 'portal', 'verify', 'mfa', '2fa', 'otp',
    'session', 'account', 'office365', 'm365', 'outlook', 'microsoft', 'onedrive', 'adfs', 'webmail'
];
const LOGIN_TITLES = [
    'sign in', 'đăng nhập', 'microsoft 365', 'office 365', 'outlook', 'onedrive',
    'google account', 'google workspace', 'okta', 'single sign-on', 'webmail', 'mô phỏng bảo mật'
];
const MFA_SESSION_LURE = [
    'xác thực 2 bước', 'xác thực đa yếu tố', 'mfa', '2fa', 'otp', 'authenticator',
    'phiên đăng nhập', 'session expired', 're-authenticate', 'đăng nhập lại', 'quét mã qr', 'sso'
];

function detectAiTM(ctx) {
    const evidence = [];
    let points = 0;

    const hasMfaLure = hasAny(ctx.fullText, MFA_SESSION_LURE);

    ctx.urls.forEach(u => {
        const domain = String(u.domain || '').toLowerCase();
        const url = String(u.url || '').toLowerCase();
        if (!domain) return;
        if (TRUSTED_LOGIN_DOMAINS.some(d => domain === d || domain.endsWith('.' + d))) return;

        const htmlTitle = String(u.html_inspection?.title || '').toLowerCase();
        const urlscanTitle = String(u.urlscan?.page?.title || '').toLowerCase();
        const title = urlscanTitle || htmlTitle;
        const onProxy = PROXY_HOSTING.some(p => domain.endsWith(p));
        const riskyTld = RISKY_TLDS.some(t => domain.endsWith(t));
        const loginWord = LOGIN_TOKENS.some(t => domain.includes(t) || url.includes('/' + t));
        const loginTitle = LOGIN_TITLES.some(t => title.includes(t)) || Boolean(u.html_inspection?.impersonated_brand);
        const hasHtmlPwd = Boolean(u.html_inspection?.has_password_input);
        const isNewSslCert = Boolean(u.ssl_info?.is_newly_issued);
        const vData = u.vision_analysis?.status === 'success' ? (u.vision_analysis.data || {}) : null;
        const visionFakeLogin = Boolean(vData && vData.is_login_page && vData.impersonated_brand && String(vData.impersonated_brand).toLowerCase() !== 'none');
        const deepSubdomain = domain.split('.').length >= 4;
        const urlMalicious = Boolean(u.is_malicious) || Boolean(u.openphish?.listed) || u.risk?.risk_level === 'HIGH' || Boolean(u.urlscan?.verdicts?.overall_malicious) || (u.fallback_scan?.virustotal?.malicious > 0);
        const hasSslIssue = (u.redirect_chain?.chain || []).some(h => h.status === 'SSL_ERROR');

        let local = 0;
        const localEv = [];

        if (visionFakeLogin) {
            local += 3.5;
            localEv.push(`AI Vision nhận diện ảnh chụp màn hình giả mạo giao diện đăng nhập ${vData.impersonated_brand}${vData.has_password_or_otp_field ? ' (có ô nhập mật khẩu/OTP)' : ''}`);
        }
        if (loginTitle) {
            local += 3;
            const shownTitle = u.urlscan?.page?.title || u.html_inspection?.title || u.html_inspection?.impersonated_brand;
            localEv.push(`Ghi nhận tiêu đề cổng đăng nhập giả mạo: "${shownTitle}"`);
        }
        if (hasHtmlPwd) {
            local += 2;
            localEv.push(`HTML Inspector phát hiện ô nhập mật khẩu (<input type="password">) trên tên miền không chính chủ (${domain})`);
        }
        if (isNewSslCert) {
            local += 1;
            localEv.push(`Chứng chỉ SSL/TLS mới cấp ${u.ssl_info.cert_age_days} ngày bởi ${u.ssl_info.issuer} (dấu hiệu hạ tầng AiTM mới dựng)`);
        }
        if (onProxy) {
            local += 2;
            localEv.push(`Dựng trên hạ tầng Reverse Proxy / Serverless dễ bị lạm dụng (${domain})`);
        }
        if (loginWord) {
            local += 1.5;
            localEv.push(`Tên miền/đường dẫn chứa từ khóa mạo danh cổng xác thực SSO/Login (${domain})`);
        }
        if (deepSubdomain) {
            local += 1;
            localEv.push(`Cấu trúc tên miền phụ nhiều cấp (>= 4 cấp) đặc trưng của Evilginx/AiTM kit (${domain})`);
        }
        if (riskyTld && loginWord) {
            local += 1;
            localEv.push(`Sử dụng tên miền đuôi rủi ro cao (Zero-Day TLD) kết hợp từ khóa đăng nhập`);
        }
        if (urlMalicious && (loginWord || onProxy || loginTitle || hasHtmlPwd || visionFakeLogin)) {
            local += 1.5;
            localEv.push('Liên kết đăng nhập giả bị Sandbox/OpenPhish/Threat Intel đánh dấu rủi ro cao hoặc độc hại');
        }
        if (hasSslIssue && loginWord) {
            local += 0.5;
            localEv.push('Chứng chỉ SSL/TLS trên cổng đăng nhập giả có bất thường');
        }

        const isAiTmCandidate =
            visionFakeLogin ||
            loginTitle ||
            hasHtmlPwd ||
            (onProxy && (loginWord || hasMfaLure || isNewSslCert)) ||
            (loginWord && (deepSubdomain || riskyTld || urlMalicious || hasMfaLure || isNewSslCert));

        if (isAiTmCandidate) {
            points += local;
            evidence.push(`Liên kết giả lập cổng đăng nhập trung gian (AiTM): ${u.url}`, ...localEv);
        }
    });

    if (ctx.mfaFatigueDetected) {
        points += 3;
        evidence.push('Phát hiện dấu hiệu tấn công làm mệt mỏi xác thực 2 bước (MFA Fatigue / Push Bombing)');
    }

    if (points === 0) return null;

    if (hasMfaLure) {
        points += 1;
        evidence.push('Nội dung email yêu cầu xác thực lại phiên đăng nhập / MFA / SSO');
    }
    if (ctx.tactics.some(t => t.includes('middle') || t.includes('mfa') || t.includes('credential'))) {
        points += 1;
        evidence.push('AI nhận định mục tiêu nhằm đánh cắp phiên đăng nhập và vượt xác thực đa yếu tố');
    }
    if (typeof ctx.domainAge === 'number' && ctx.domainAge < 30) {
        points += 0.5;
        evidence.push(`Tên miền gửi mới lập (${ctx.domainAge} ngày)`);
    }

    return {
        id: 'AITM_PHISHING',
        code: '1.2.4',
        nameVi: 'Tấn công lừa đảo trung gian (Adversary-in-the-Middle Phishing - AiTM)',
        severity: 'CRITICAL',
        confidence: confidenceFrom(points, 8.5),
        icon: '🥷',
        mitre: { id: 'T1557', name: 'Adversary-in-the-Middle / Steal Web Session Cookie (T1539)', url: 'https://attack.mitre.org/techniques/T1557/' },
        description: 'Kẻ tấn công triển khai máy chủ Reverse Proxy (Evilginx, Tycoon 2FA, Serverless Workers) đứng giữa nạn nhân và trang đăng nhập thật nhằm đánh cắp đồng thời mật khẩu, mã OTP và Session Cookie để vượt qua MFA.',
        indicators: Array.from(new Set(evidence)),
        remediation: 'Xóa thư ngay lập tức, thu hồi toàn bộ phiên đăng nhập (Revoke All Sessions), đặt lại mật khẩu và triển khai MFA chống phishing (FIDO2 / Passkey).'
    };
}

// ----------------------------------------------------------------------------
// 1.2.5 Kỹ thuật chèn mã và lắp ráp tệp độc hại cục bộ (HTML Smuggling)
// ----------------------------------------------------------------------------
function detectHtmlSmuggling(ctx) {
    const htmlFiles = ctx.attachments.filter(a => {
        const name = String(a.filename || '').toLowerCase();
        return /\.(html?|svg|shtml|xhtml|hta|mht|mhtml)$/.test(name) || ['html', 'xml'].includes(a.magic_bytes?.type);
    });

    const SMUGGLE_FLAGS = ['html smuggling', 'blob', 'createobjecturl', 'mssaveoropenblob', 'atob', 'base64', 'uint8array', 'fromcharcode', 'download'];
    const bodyHasSmuggling = /(blob:|createobjecturl|mssaveoropenblob|data:application\/octet-stream|atob\s*\()/i.test(ctx.body);
    const hasScriptInHtml = ctx.htmlAnomalies.some(a => a.toLowerCase().includes('javascript') || a.toLowerCase().includes('<script'));

    const evidence = [];
    let points = 0;
    let hasCoreSmuggling = false;

    htmlFiles.forEach(a => {
        const name = String(a.filename || '').toLowerCase();
        const ha = a.html_analysis || {};
        const flagText = (a.heuristics?.flags || []).join(' ').toLowerCase();
        const matchedFlags = SMUGGLE_FLAGS.filter(f => flagText.includes(f));

        if (ha.has_html_smuggling || matchedFlags.length >= 2 || flagText.includes('html smuggling')) {
            hasCoreSmuggling = true;
            points += 4;
            evidence.push(`Tệp '${a.filename}' chứa mã JavaScript lắp ráp và thả tệp độc hại cục bộ trong trình duyệt (${matchedFlags.join(', ') || 'Blob/createObjectURL'})`);
        }

        if (/\.(pdf|docx?|xlsx?|pptx?|zip)\.(html?|svg|hta)$/.test(name)) {
            points += 1.5;
            evidence.push(`Tệp '${a.filename}' ngụy trang phần mở rộng kép (Double Extension) thành tài liệu văn phòng`);
        }
        if (ha.has_password_field) {
            points += 1;
            evidence.push(`Tệp '${a.filename}' nhúng form yêu cầu nhập mật khẩu cục bộ (<input type="password">)`);
        }
        if (Array.isArray(ha.form_actions) && ha.form_actions.length > 0) {
            points += 1;
            evidence.push(`Form trong tệp HTML gửi dữ liệu đánh cắp ra máy chủ ngoài (${ha.form_actions.slice(0, 2).join(', ')})`);
        }
        if (Array.isArray(ha.redirect_urls) && ha.redirect_urls.length > 0) {
            points += 1;
            evidence.push(`Tệp HTML chứa cơ chế tự động chuyển hướng sang liên kết ngoài`);
        }
        if (Array.isArray(ha.impersonated_brands) && ha.impersonated_brands.length > 0) {
            points += 1;
            evidence.push(`Giao diện tệp HTML mạo danh thương hiệu: ${ha.impersonated_brands.join(', ')}`);
        }
    });

    if (bodyHasSmuggling) {
        hasCoreSmuggling = true;
        points += 2.5;
        evidence.push('Nội dung email chứa lời gọi API dựng dữ liệu nhị phân cục bộ (Blob / createObjectURL / octet-stream)');
    }
    if (hasScriptInHtml && htmlFiles.length > 0) {
        points += 1;
        evidence.push('Phát hiện mã kịch bản JavaScript nhúng trực tiếp trong thân HTML email');
    }

    // Bắt buộc: có bằng chứng cốt lõi về HTML Smuggling
    if (!hasCoreSmuggling) return null;

    return {
        id: 'HTML_SMUGGLING',
        code: '1.2.5',
        nameVi: 'Kỹ thuật chèn mã và lắp ráp tệp độc hại cục bộ (HTML Smuggling)',
        severity: 'CRITICAL',
        confidence: confidenceFrom(points, 7.5),
        icon: '📦',
        mitre: { id: 'T1027.006', name: 'HTML Smuggling', url: 'https://attack.mitre.org/techniques/T1027/006/' },
        description: 'Kẻ tấn công đính kèm tệp HTML/SVG chứa mã JavaScript và dữ liệu mã hóa Base64. Khi nạn nhân mở trên trình duyệt, trình duyệt tự giải mã và tạo tệp độc hại cục bộ (Blob API), qua mặt hoàn toàn cổng lọc thư và tường lửa mạng.',
        indicators: Array.from(new Set(evidence)),
        remediation: 'Xóa thư ngay lập tức, chặn tệp đính kèm .html/.htm/.svg/.hta từ bên ngoài tại mail gateway và kiểm tra thư mục Downloads trên máy người dùng.'
    };
}

// ----------------------------------------------------------------------------
// 1.2.6 Lừa đảo mạo danh lãnh đạo cấp cao (CEO Fraud)
// ----------------------------------------------------------------------------
function detectCeoFraud(ctx) {
    const EXEC_TITLES = [
        'ceo', 'cfo', 'coo', 'cto', 'cio', 'chủ tịch', 'tổng giám đốc', 'phó tổng giám đốc', 'giám đốc',
        'president', 'vice president', 'managing director', 'executive director', 'chairman', 'founder', 'ban giám đốc', 'sếp'
    ];
    const WIRE_REQUEST = [
        'chuyển khoản', 'chuyển tiền', 'thanh toán gấp', 'chuyển gấp', 'giao dịch khẩn',
        'wire transfer', 'bank transfer', 'urgent payment', 'same day transfer', 'process a payment'
    ];
    const GIFTCARD_REQUEST = [
        'gift card', 'apple card', 'google play card', 'steam card', 'amazon gift',
        'thẻ quà tặng', 'thẻ cào', 'mã thẻ', 'mua hộ thẻ', 'mua giúp thẻ'
    ];
    const SECRECY_LURE = [
        'tuyệt mật', 'bảo mật tuyệt đối', 'confidential', 'strictly confidential', 'discreet',
        'đừng nói với ai', 'không trao đổi với ai', 'keep this between us', 'đang họp không nghe máy',
        'in a meeting', 'reply via email only', 'chỉ trả lời qua email', 'are you available', 'bạn có rảnh', 'xử lý ngay'
    ];
    const HR_DATA_REQUEST = ['danh sách lương', 'bảng lương', 'payroll', 'w-2', 'w2', 'tax form', 'thông tin nhân viên', 'employee list'];

    const displayName = ctx.sender.split('<')[0];
    const execInName = hasAny(displayName, EXEC_TITLES);
    const execInText = hasAny(ctx.fullText, EXEC_TITLES);
    if (!execInName && !execInText) return null;

    const hasWire = hasAny(ctx.fullText, WIRE_REQUEST);
    const hasGiftCard = hasAny(ctx.fullText, GIFTCARD_REQUEST);
    const hasSecrecy = hasAny(ctx.fullText, SECRECY_LURE);
    const hasHrData = hasAny(ctx.fullText, HR_DATA_REQUEST);

    // Bắt buộc: có ít nhất 1 dạng yêu cầu đặc trưng của CEO Fraud
    if (!hasWire && !hasGiftCard && !hasSecrecy && !hasHrData) return null;

    const evidence = [];
    let points = 0;

    if (execInName) {
        points += 2;
        evidence.push(`Tên hiển thị người gửi giả danh chức danh lãnh đạo cấp cao ('${displayName.trim()}')`);
    } else {
        points += 1.5;
        evidence.push('Nội dung/tiêu đề thư tự xưng là lãnh đạo cấp cao (CEO/CFO/Giám đốc/Chủ tịch)');
    }

    if (hasWire) { points += 2; evidence.push('Yêu cầu thực hiện chuyển khoản/thanh toán tài chính khẩn cấp'); }
    if (hasGiftCard) { points += 2; evidence.push('Yêu cầu mua gấp thẻ quà tặng/mã thẻ (Gift Card Scam)'); }
    if (hasHrData) { points += 1.5; evidence.push('Yêu cầu gửi dữ liệu nhân sự/bảng lương/thuế nhạy cảm (W-2/Payroll)'); }
    if (hasSecrecy) { points += 1.5; evidence.push('Áp đặt tính "tuyệt mật", cấm gọi điện hoặc yêu cầu không trao đổi với người khác'); }

    // Bất thường về danh tính (bắt buộc ít nhất 1)
    const identity = [];
    if (ctx.freeMailSender) identity.push('Gửi từ hộp thư cá nhân miễn phí (Gmail/Yahoo/Outlook) thay vì email doanh nghiệp');
    if (ctx.authFailed) identity.push('Không vượt qua xác thực SPF/DKIM/DMARC');
    else if (ctx.authNone) identity.push('Thiếu đồng thời xác thực DKIM và DMARC');
    if (ctx.replyToMismatch) identity.push('Reply-To trỏ sang địa chỉ khác người gửi');
    if (ctx.domainMismatch) identity.push('Tên miền From không khớp Return-Path');
    if (ctx.typosquat) identity.push(`Tên miền gửi giả mạo tên miền tổ chức (Typosquatting${ctx.typosquatDomain ? ': ' + ctx.typosquatDomain : ''})`);
    if (ctx.brandSpoof) identity.push('Phát hiện giả mạo tên hiển thị (Display Name Spoofing)');
    if (ctx.domainNotFound) identity.push('Tên miền người gửi không tồn tại (NXDOMAIN)');
    if (typeof ctx.domainAge === 'number' && ctx.domainAge < 90) identity.push(`Tên miền gửi mới đăng ký ${ctx.domainAge} ngày`);

    if (identity.length === 0) return null;

    points += identity.length * 1.2;
    evidence.push(...identity);

    if (ctx.tactics.some(t => t.includes('authority') || t.includes('urgency') || t.includes('secrecy'))) {
        points += 1;
        evidence.push('AI nhận diện đòn tâm lý Quyền lực (Authority) & Khẩn cấp (Urgency)');
    }
    if (ctx.urls.length === 0 && ctx.attachments.length === 0 && ctx.body.length > 0 && ctx.body.length < 600) {
        points += 0.5;
        evidence.push('Thư thuần văn bản ngắn gọn, không đính kèm link/file (đặc trưng né bộ lọc kỹ thuật của BEC)');
    }

    return {
        id: 'CEO_FRAUD',
        code: '1.2.6',
        nameVi: 'Lừa đảo mạo danh lãnh đạo cấp cao (CEO Fraud)',
        severity: 'CRITICAL',
        confidence: confidenceFrom(points, 9),
        icon: '👔',
        mitre: { id: 'T1566', name: 'Phishing / Impersonation (T1656)', url: 'https://attack.mitre.org/techniques/T1656/' },
        description: 'Kẻ tấn công giả danh CEO/Ban Giám đốc bằng email ngoài hoặc tên miền tương tự, gửi yêu cầu ngắn gọn mang tính tuyệt mật để ép nhân viên kế toán/nhân sự chuyển tiền, mua thẻ quà tặng hoặc gửi dữ liệu lương.',
        indicators: Array.from(new Set(evidence)),
        remediation: 'Tuyệt đối không thực hiện yêu cầu qua email. Gọi điện thoại trực tiếp cho lãnh đạo theo số nội bộ để xác minh và bật banner cảnh báo email ngoài giả tên nhân sự cấp cao.'
    };
}

// ----------------------------------------------------------------------------
// 1.2.7 Kỹ thuật che giấu liên kết và trì hoãn kích hoạt (URL Cloaking & Delayed Activation)
// ----------------------------------------------------------------------------
const SHORTENERS = [
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'ow.ly', 'rebrand.ly',
    'cutt.ly', 'shorturl.at', 'rb.gy', 'tiny.cc', 's.id', 'v.gd', 'buff.ly', 'lnkd.in'
];
const LEGIT_HOSTING_ABUSE = [
    'docs.google.com', 'drive.google.com', 'sites.google.com', 'canva.com', 'sharepoint.com',
    '1drv.ms', 'dropbox.com', 'notion.site', 'forms.gle', 'firebasestorage.googleapis.com',
    'storage.googleapis.com', 's3.amazonaws.com'
];

function detectUrlCloaking(ctx) {
    const evidence = [];
    let points = 0;

    ctx.urls.forEach(u => {
        const rc = u.redirect_chain || {};
        const url = String(u.url || '').toLowerCase();
        const domain = String(u.domain || '').toLowerCase();
        const redirects = rc.total_redirects || 0;
        const chain = Array.isArray(rc.chain) ? rc.chain : [];
        const local = [];

        if (redirects >= 2) {
            points += 2;
            local.push(`Chuỗi chuyển hướng nhiều bước (${redirects} lần): ${rc.initial_domain || domain} → ${rc.final_domain || '?'}`);
        } else if (redirects >= 1 && rc.domain_changed) {
            points += 1.5;
            local.push(`Chuyển hướng thay đổi tên miền đích: ${rc.initial_domain || domain} → ${rc.final_domain || '?'}`);
        }

        if (SHORTENERS.some(s => domain === s || domain.endsWith('.' + s))) {
            points += 1.5;
            local.push(`Sử dụng dịch vụ rút gọn URL (${domain}) để che giấu tên miền đích thực sự`);
        }

        if (LEGIT_HOSTING_ABUSE.some(s => domain === s || domain.endsWith('.' + s)) && (rc.domain_changed || u.risk?.risk_score >= 25)) {
            points += 1.5;
            local.push(`Lạm dụng nền tảng đám mây hợp pháp (${domain}) làm bước đệm trung gian`);
        }

        if (/[?&](url|redirect|redirect_url|next|target|dest|destination|goto|r)=https?/i.test(url) || url.includes('google.com/url?q=')) {
            points += 1.5;
            local.push('Sử dụng kỹ thuật Open Redirect trong tham số truy vấn để che giấu đích đến');
        }

        const hasLoop = chain.some(h => h.status === 'LOOP_DETECTED');
        const hasBotBlock = chain.some(h => ['401', '403', '429', '503'].includes(String(h.status)));
        if (u.cloaking_suspected || hasBotBlock) {
            points += 2;
            local.push('Máy chủ có dấu hiệu phân biệt User-Agent/chặn bot (trả 401/403/429) – nghi vấn URL Cloaking');
        }
        if (hasLoop) {
            points += 1;
            local.push('Phát hiện vòng lặp chuyển hướng bất thường (Redirect Loop)');
        }

        if (u.delayed_rescan_recommended) {
            points += 1.5;
            local.push('Gắn cờ khuyến nghị quét lại theo thời gian (Delayed Activation / Time-bomb URL)');
        }

        if (/^https?:\/\/\d{1,3}(\.\d{1,3}){3}/.test(url)) {
            points += 1.5;
            local.push('Liên kết trỏ trực tiếp tới địa chỉ IP công cộng thay vì tên miền');
        }
        if (/^https?:\/\/[^/]+@[^/]+/.test(url)) {
            points += 1.5;
            local.push('URL sử dụng ký tự "@" để đánh lừa mắt người dùng về tên miền đích');
        }

        if (u.html_inspection?.meta_refresh_url || u.html_inspection?.js_redirect_detected) {
            points += 2;
            local.push('HTML Inspector phát hiện chuyển hướng ẩn bằng thẻ Meta Refresh hoặc JavaScript (URL Cloaking)');
        }

        if (local.length > 0) {
            evidence.push(`Liên kết: ${u.url}`, ...local);
        }
    });

    // Kiểm tra thêm kỹ thuật che giấu HTML (chữ ẩn, tracking pixel 1x1) nếu đã có dấu hiệu URL cloaking
    if (points > 0 && ctx.htmlAnomalies.length > 0) {
        points += 1;
        evidence.push(...ctx.htmlAnomalies);
    }

    // Bắt buộc: có bằng chứng cloaking/delayed VÀ email/URL đạt ngưỡng nghi ngờ (>= 40đ)
    const risky = ctx.totalScore >= 40 || ['SUSPICIOUS', 'MALICIOUS'].includes(ctx.verdict) || ctx.hasMaliciousIoc || ctx.urls.some(u => ['MEDIUM', 'HIGH'].includes(u.risk?.risk_level));
    if (points === 0 || !risky) return null;

    return {
        id: 'URL_CLOAKING',
        code: '1.2.7',
        nameVi: 'Kỹ thuật che giấu liên kết và trì hoãn kích hoạt (URL Cloaking và Delayed Activation)',
        severity: points >= 4.5 ? 'CRITICAL' : 'HIGH',
        confidence: confidenceFrom(points, 7.5),
        icon: '🎭',
        mitre: { id: 'T1566.002', name: 'Spearphishing Link / Masquerading (T1036)', url: 'https://attack.mitre.org/techniques/T1566/002/' },
        description: 'Kẻ tấn công che giấu đích đến thực sự bằng link rút gọn, chuỗi chuyển hướng nhiều tầng, Open Redirect hoặc nền tảng hợp pháp; đồng thời chặn bot quét hoặc trì hoãn bật nội dung lừa đảo sau khi email đã lọt vào hộp thư đến.',
        indicators: Array.from(new Set(evidence)),
        remediation: 'Xóa thư, chặn toàn bộ chuỗi tên miền trung gian và đích cuối trên tường lửa/proxy, đồng thời lập lịch quét lại URL sau 30–60 phút.'
    };
}

// ----------------------------------------------------------------------------
// 1.2.8 Tấn công lừa đảo qua phản hồi cuộc gọi thoại (Callback Phishing / TOAD)
// ----------------------------------------------------------------------------
function detectCallbackPhishing(ctx) {
    const BILLING_LURE = [
        'invoice', 'receipt', 'subscription', 'renewal', 'auto-renew', 'charged', 'debited', 'billing',
        'order confirmation', 'geek squad', 'norton', 'mcafee', 'lifelock', 'best buy', 'paypal',
        'amazon prime', 'apple support', 'microsoft support', 'hóa đơn', 'gia hạn', 'trừ tiền',
        'tự động gia hạn', 'đơn hàng', 'thanh toán', 'cước phí', 'biên lai'
    ];
    const CALL_ACTION = [
        'call us', 'call now', 'call immediately', 'toll free', 'toll-free', 'helpline', 'help desk',
        'customer support', 'billing support', 'refund department', 'cancel your', 'dispute this charge',
        'contact us at', 'reach us at', 'gọi ngay', 'liên hệ hotline', 'hotline', 'tổng đài',
        'đường dây nóng', 'gọi để hủy', 'liên hệ bộ phận hỗ trợ', 'hủy đơn hàng'
    ];
    const RAT_KEYWORDS = ['anydesk', 'teamviewer', 'ultraviewer', 'screenconnect', 'quick assist', 'remote support', 'điều khiển từ xa'];

    const pa = ctx.phoneAnalysis || {};
    const phoneRegex = /(\+?\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}|\b1[89]00[\s.-]?\d{4,6}\b|\b(?:\+84|0)(?:3|5|7|8|9)\d[\s.-]?\d{3}[\s.-]?\d{4}\b/;
    const visionInvoiceAtt = ctx.attachments.find(a => a.vision_analysis?.status === 'success' && a.vision_analysis.data?.is_fake_invoice);
    const hasPhone = (ctx.phones && ctx.phones.length > 0) || phoneRegex.test(ctx.fullText) || Boolean(visionInvoiceAtt?.vision_analysis?.data?.detected_phone_numbers?.length);
    const hasBilling = hasAny(ctx.fullText, BILLING_LURE) || Boolean(visionInvoiceAtt);
    const hasCall = hasAny(ctx.fullText, CALL_ACTION) || Boolean(visionInvoiceAtt);

    // Bắt buộc: bộ phân tích điện thoại / AI Vision xác nhận hóa đơn giả HOẶC đủ 3 yếu tố (Số ĐT + Hóa đơn + Kêu gọi gọi điện)
    if (!(pa.is_callback_phishing || visionInvoiceAtt || (hasPhone && hasBilling && hasCall))) return null;

    const evidence = [
        'Thư giả mạo thông báo hóa đơn/gia hạn/trừ tiền dịch vụ số tiền lớn',
        'Thúc giục người nhận gọi vào số tổng đài giả mạo trong thư để hủy giao dịch'
    ];
    let points = 3;
    if (visionInvoiceAtt) {
        points += 2;
        const vPhones = (visionInvoiceAtt.vision_analysis.data.detected_phone_numbers || []).join(', ');
        evidence.push(`AI Vision phát hiện HÓA ĐƠN GIẢ MẠO trong ảnh đính kèm '${visionInvoiceAtt.filename}'${vPhones ? ' (Hotline: ' + vPhones + ')' : ''}`);
    }

    if (ctx.phones.length > 0) {
        points += 1;
        evidence.push(`Số điện thoại bóc tách từ thư: ${ctx.phones.slice(0, 3).map(p => p.number || p).join(', ')}`);
    }

    const maliciousLinks = ctx.urls.filter(u => u.is_malicious || u.risk?.risk_level === 'HIGH').length;
    if (ctx.urls.length === 0) {
        points += 2;
        evidence.push('Email hoàn toàn không chứa liên kết URL – kỹ thuật né bộ lọc link đặc trưng của TOAD');
    } else if (maliciousLinks === 0) {
        points += 1;
        evidence.push('Không chứa liên kết độc hại, trọng tâm dẫn dụ nạn nhân gọi điện thoại');
    }

    if (ctx.attachments.some(a => /\.(pdf|png|jpe?g)$/i.test(a.filename || ''))) {
        points += 1;
        evidence.push('Đính kèm hóa đơn giả dưới dạng tệp PDF/hình ảnh để giấu số điện thoại khỏi bộ lọc văn bản');
    }
    if (/(\$\s?\d{2,}|\d{1,3}[.,]\d{3}\s?(usd|vnd|đ|đồng)|\d+\s?triệu)/i.test(ctx.fullText)) {
        points += 0.5;
        evidence.push('Đề cập khoản tiền bị trừ cụ thể nhằm gây tâm lý hoang mang (Panic Scam)');
    }
    if (hasAny(ctx.fullText, RAT_KEYWORDS)) {
        points += 1;
        evidence.push('Nhắc tới phần mềm hỗ trợ/điều khiển từ xa (AnyDesk/TeamViewer/UltraViewer)');
    }
    if (ctx.freeMailSender) {
        points += 0.5;
        evidence.push('Giả danh bộ phận thanh toán thương hiệu lớn nhưng gửi từ hộp thư cá nhân miễn phí');
    }

    return {
        id: 'CALLBACK_PHISHING',
        code: '1.2.8',
        nameVi: 'Tấn công lừa đảo qua phản hồi cuộc gọi thoại (Callback Phishing / TOAD)',
        severity: 'HIGH',
        confidence: confidenceFrom(points, 8),
        icon: '📞',
        mitre: { id: 'T1566', name: 'Phishing / User Execution (T1204)', url: 'https://attack.mitre.org/techniques/T1566/' },
        description: 'Kẻ tấn công gửi hóa đơn trừ tiền giả mạo (thường không chứa URL hoặc giấu trong PDF) để ép nạn nhân gọi vào tổng đài giả. Khi nạn nhân gọi, đối tượng dụ cài phần mềm điều khiển từ xa (AnyDesk/TeamViewer) hoặc chiếm tài khoản ngân hàng.',
        indicators: Array.from(new Set(evidence)),
        remediation: 'Tuyệt đối không gọi vào số điện thoại trong email. Xóa thư, chặn số điện thoại và cảnh báo nhân viên.'
    };
}

// ----------------------------------------------------------------------------
// 1.2.9 Thỏa hiệp email chuỗi cung ứng (BEC) và gian lận thanh toán (VEC)
// ----------------------------------------------------------------------------
function detectSupplyChainBec(ctx) {
    const VENDOR_CTX = [
        'vendor', 'supplier', 'nhà cung cấp', 'đối tác', 'partner', 'contractor', 'nhà thầu',
        'invoice', 'hóa đơn', 'purchase order', 'po #', 'đơn đặt hàng', 'hợp đồng', 'contract',
        'remittance', 'aging report', 'outstanding balance', 'overdue invoice', 'công nợ',
        'thanh toán đợt', 'bảng đối chiếu', 'shipment', 'lô hàng', 'logistics'
    ];
    const BANK_CHANGE = [
        'thay đổi số tài khoản', 'đổi số tài khoản', 'tài khoản mới', 'tài khoản ngân hàng mới',
        'cập nhật thông tin ngân hàng', 'chuyển sang tài khoản', 'tài khoản cũ đang kiểm toán',
        'tài khoản cũ tạm khóa', 'new bank account', 'updated bank details', 'change of bank',
        'new account details', 'banking details have changed', 'revised banking', 'remit payment to',
        'beneficiary', 'routing number', 'sort code', 'iban', 'swift', 'bic code', 'swift/bic', 'ach transfer', 'ach payment'
    ];
    const AUDIT_URGENCY = ['kiểm toán', 'audit', 'due today', 'quá hạn', 'overdue', 'late fee', 'phí phạt trễ hạn', 'ngưng giao hàng'];

    const hasVendor = hasAny(ctx.fullText, VENDOR_CTX);
    const hasBankChange = hasAny(ctx.fullText, BANK_CHANGE);

    // Bắt buộc: ngữ cảnh nhà cung cấp/hóa đơn VÀ yêu cầu đổi thông tin thanh toán
    if (!hasVendor || !hasBankChange) return null;

    const evidence = [
        'Thư nhân danh nhà cung cấp/đối tác liên quan tới hóa đơn, công nợ hoặc hợp đồng',
        'Yêu cầu chuyển hướng thanh toán sang số tài khoản ngân hàng mới (Payment Diversion)'
    ];
    let points = 3;

    // Bất thường danh tính / dấu hiệu thỏa hiệp hộp thư (bắt buộc ít nhất 1)
    const identity = [];
    if (ctx.typosquat) identity.push(`Tên miền đối tác bị giả mạo kiểu Typosquatting${ctx.typosquatDomain ? ': ' + ctx.typosquatDomain : ''}`);
    if (ctx.brandSpoof) identity.push('Phát hiện giả mạo tên hiển thị doanh nghiệp/đối tác');
    if (ctx.authFailed) identity.push('Không vượt qua xác thực SPF/DKIM/DMARC');
    else if (ctx.authNone) identity.push('Thiếu đồng thời chữ ký DKIM và chính sách DMARC');
    if (ctx.replyToMismatch) identity.push('Reply-To trỏ sang địa chỉ khác địa chỉ người gửi');
    if (ctx.domainMismatch) identity.push('Tên miền From không khớp Return-Path');
    if (ctx.domainNotFound) identity.push('Tên miền người gửi không tồn tại trong DNS/WHOIS (NXDOMAIN)');
    if (typeof ctx.domainAge === 'number' && ctx.domainAge < 90) identity.push(`Tên miền đối tác mới đăng ký ${ctx.domainAge} ngày`);
    if (ctx.freeMailSender) identity.push('Giả danh đối tác doanh nghiệp nhưng gửi từ hộp thư miễn phí');
    if (ctx.headers.in_reply_to || ctx.headers.references) {
        identity.push('Chèn vào luồng trao đổi hóa đơn có sẵn với đối tác (nghi vấn hộp thư đối tác đã bị thỏa hiệp)');
    }

    if (identity.length === 0) return null;

    points += identity.length * 1.2;
    evidence.push(...identity);

    if (ctx.attachments.some(a => /\.(pdf|docx?|xlsx?)$/i.test(a.filename || ''))) {
        points += 1;
        evidence.push('Đính kèm tệp hóa đơn/chứng từ (PDF/Office) có thể đã bị chỉnh sửa số tài khoản nhận tiền');
    }
    if (hasAny(ctx.fullText, AUDIT_URGENCY)) {
        points += 1;
        evidence.push('Đưa ra lý do kiểm toán/quá hạn để thúc ép bộ phận kế toán thanh toán gấp');
    }

    return {
        id: 'SUPPLY_CHAIN_BEC_VEC',
        code: '1.2.9',
        nameVi: 'Thỏa hiệp email chuỗi cung ứng (BEC) và gian lận thanh toán (VEC)',
        severity: 'CRITICAL',
        confidence: confidenceFrom(points, 9),
        icon: '🚚',
        mitre: { id: 'T1566', name: 'Phishing / Impersonation (T1656)', url: 'https://attack.mitre.org/techniques/T1656/' },
        description: 'Kẻ tấn công thỏa hiệp hộp thư đối tác hoặc tạo tên miền giả gần giống nhà cung cấp để gửi hóa đơn kèm thông báo thay đổi số tài khoản ngân hàng, nhằm chiếm đoạt khoản thanh toán doanh nghiệp.',
        indicators: Array.from(new Set(evidence)),
        remediation: 'Tạm dừng ngay giao dịch thanh toán. Gọi điện thoại xác nhận lại với đối tác qua số lưu trong hợp đồng gốc (không gọi số trong email nghi vấn).'
    };
}

// ----------------------------------------------------------------------------
// HÀM PHÂN LOẠI CHÍNH (CHỈ 9 KỸ THUẬT 1.2.1 -> 1.2.9)
// ----------------------------------------------------------------------------
const DETECTORS = [
    detectPasswordArchive,  // 1.2.1
    detectThreadHijacking,  // 1.2.2
    detectOAuthConsent,     // 1.2.3
    detectAiTM,             // 1.2.4
    detectHtmlSmuggling,    // 1.2.5
    detectCeoFraud,         // 1.2.6
    detectUrlCloaking,      // 1.2.7
    detectCallbackPhishing, // 1.2.8
    detectSupplyChainBec    // 1.2.9
];

const SEVERITY_WEIGHT = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };

function evaluateAttackPatterns(email, allIOCs = [], ruleEvaluation = null) {
    const ctx = buildContext(email, allIOCs, ruleEvaluation);

    const matches = [];
    DETECTORS.forEach(fn => {
        try {
            const r = fn(ctx);
            if (r) matches.push(r);
        } catch (err) {
            console.warn(`[Classifier] Lỗi khi chạy ${fn.name}: ${err.message}`);
        }
    });

    matches.sort((a, b) =>
        (b.confidence + SEVERITY_WEIGHT[b.severity] * 5) - (a.confidence + SEVERITY_WEIGHT[a.severity] * 5)
    );
    return { ctx, matches };
}

function classifyPhishingAttack(email, allIOCs = [], ruleEvaluation = null) {
    const ctx = buildContext(email, allIOCs, ruleEvaluation);
    const isHardRule = Boolean(ruleEvaluation?.isHardRule) || (Array.isArray(ruleEvaluation?.hardRuleHits) && ruleEvaluation.hardRuleHits.length > 0);
    const verdictUpper = String(ctx.verdict || '').toUpperCase();

    // =========================================================================
    // BẢO VỆ AN TOÀN / RỦI RO THẤP (CLEAN / SAFE / LOW < 40đ):
    // Cả CLEAN (0-19đ) và LOW (20-39đ) đều thuộc nhóm AN TOÀN (giữ trong Inbox),
    // KHÔNG kích hoạt Hard Rule và KHÔNG có IOC độc hại -> TUYỆT ĐỐI KHÔNG gắn kiểu tấn công!
    // =========================================================================
    const isCleanOrLow = !isHardRule && !ctx.hasMaliciousIoc && (
        verdictUpper === 'CLEAN' ||
        verdictUpper === 'SAFE' ||
        verdictUpper === 'LOW' ||
        (ctx.totalScore < 40 && verdictUpper !== 'SUSPICIOUS' && verdictUpper !== 'MALICIOUS')
    );

    if (isCleanOrLow) {
        const isLow = verdictUpper === 'LOW' || ctx.totalScore >= 20;
        return {
            id: 'BENIGN_CLEAN',
            code: '—',
            nameVi: isLow
                ? 'Email An toàn — Rủi ro Thấp (Không phát hiện kiểu tấn công)'
                : 'Email An toàn (Không phát hiện kiểu tấn công)',
            severity: 'LOW',
            confidence: 0,
            icon: '🟢',
            mitre: { id: 'N/A', name: 'No Threat Detected', url: '#' },
            description: isLow
                ? 'Email thuộc nhóm An toàn (mức Rủi ro Thấp, điểm < 40/100). Chỉ có vài dấu hiệu nhẹ chưa đủ ngưỡng nghi ngờ, được lưu thông bình thường trong Hộp thư đến.'
                : 'Email hoàn toàn hợp lệ và nằm trong ngưỡng An toàn (CLEAN). Không phát hiện kỹ thuật tấn công nào.',
            indicators: [`Điểm Rule Engine: ${ctx.totalScore}/100 (${verdictUpper || (isLow ? 'LOW' : 'CLEAN')})`],
            remediation: 'Không cần hành động ngăn chặn. Email được giữ nguyên trong Hộp thư đến (Inbox).',
            allMatches: [],
            secondaryTactics: []
        };
    }

    const { matches } = evaluateAttackPatterns(email, allIOCs, ruleEvaluation);

    if (matches.length > 0) {
        const [primary, ...secondary] = matches;
        return {
            ...primary,
            allMatches: matches,
            secondaryTactics: secondary.map(s => ({
                id: s.id, code: s.code, nameVi: s.nameVi, mitre: s.mitre,
                severity: s.severity, confidence: s.confidence, icon: s.icon
            }))
        };
    }

    return {
        id: 'UNCLASSIFIED',
        code: '—',
        nameVi: 'Chưa xác định được kỹ thuật thuộc 9 nhóm tấn công',
        severity: ctx.totalScore >= 75 ? 'HIGH' : 'MEDIUM',
        confidence: 0,
        icon: '❔',
        mitre: { id: 'N/A', name: 'Không khớp kỹ thuật nào trong phạm vi đề tài', url: '#' },
        description: 'Email có điểm rủi ro cao theo Rule Engine nhưng không thỏa mãn đầy đủ điều kiện của bất kỳ kỹ thuật nào trong 9 nhóm (1.2.1 – 1.2.9). Kết luận rủi ro vẫn dựa trên điểm số của Rule Engine.',
        indicators: [`Điểm Rule Engine: ${ctx.totalScore}/100 (${verdictUpper || 'N/A'})`],
        remediation: 'Xử lý theo hành động Playbook của Rule Engine.',
        allMatches: [],
        secondaryTactics: []
    };
}

module.exports = {
    classifyPhishingAttack,
    evaluateAttackPatterns
};

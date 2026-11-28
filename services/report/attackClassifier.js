/**
 * Mini SOAR - Phishing Attack Classifier (Module Phân Loại Tấn Công Phishing Đa Nhãn)
 * Tiêu chuẩn: NIST SP 800-61 Rev. 2 & MITRE ATT&CK Framework
 * 
 * ĐÃ ĐƯỢC NÂNG CẤP HOÀN TOÀN:
 * 1. Multi-label Classification: Quét toàn diện TẤT CẢ các kỹ thuật tấn công, không dừng lại ở rule đầu tiên.
 * 2. Weighted Scoring (Chấm điểm trọng số tin cậy Confidence 0-100%): Kỹ thuật nào có bằng chứng mạnh nhất sẽ là Primary, các kỹ thuật còn lại được ghi nhận làm Secondary Tactics.
 * 3. Loại bỏ hoàn toàn bẫy Rule 15 Fallback: Các bằng chứng thuần kỹ thuật (VT, NXDOMAIN, SPF Fail) không bao giờ bị gán nhãn Social Engineering.
 * 4. Nhận diện mở rộng AiTM Phishing (hỗ trợ reverse proxy, workers.dev, sso-login-portal...).
 * 5. Bóc tách Title/DOM Render từ Sandbox máy ảo.
 */

function evaluateAttackPatterns(email, allIOCs = [], ruleEvaluation = null) {
    const matchedTechniques = [];
    const tactics = email.contentAnalysis?.tactics || email.contentAnalysis?.ai_analysis?.data?.tactics || [];
    const aiVerdict = email.contentVerdict || '';
    const aiSummary = email.contentAnalysis?.summary || email.contentAnalysis?.ai_analysis?.data?.explanation || '';
    const subject = (email.subject || '').toLowerCase();
    const sender = (email.sender || '').toLowerCase();
    const bodyText = (email.clean_body || email.body || email.contentAnalysis?.clean_body || '').toLowerCase();
    const attachments = email.attachmentAnalysis?.attachments || email.attachmentAnalysis?.files || [];
    const urls = email.urlAnalysis?.urls || [];
    const headerAuth = email.headerAnalysis?.authentication || {};
    const domainAge = email.headerAnalysis?.domain_analysis?.domain_age_days;
    const authFailed = (headerAuth.spf === 'fail' || headerAuth.spf === 'softfail' || headerAuth.dmarc === 'fail');
    const hasAnyMaliciousIoc = allIOCs.some(i => i.verdict === 'MALICIOUS') || (email.iocAnalysis?.maliciousCount > 0);
    const hasBrandSpoof = Boolean(ruleEvaluation?.brandSpoofInfo || ruleEvaluation?.typosquatInfo);
    const totalScoreVal = ruleEvaluation?.totalScore ?? (email.overallRiskScore || 0);

    // =========================================================================
    // 0. BẢO VỆ AN TOÀN (FAIL-SAFE / CLEAN VERDICT)
    // =========================================================================
    const isCleanScore = totalScoreVal < 25;
    const isCleanVerdict = (ruleEvaluation?.verdict === 'CLEAN' || email.riskLevel === 'CLEAN') && !hasAnyMaliciousIoc && !hasBrandSpoof;
    const isNotHardRule = !ruleEvaluation?.isHardRule && (!ruleEvaluation?.hardRuleHits || ruleEvaluation.hardRuleHits.length === 0);

    if (isCleanScore && isCleanVerdict && isNotHardRule && !hasAnyMaliciousIoc && !hasBrandSpoof) {
        return [{
            id: 'BENIGN_CLEAN',
            nameVi: 'Email Hợp lệ / An Toàn (Benign / Clean Email)',
            severity: 'LOW',
            confidence: 99,
            icon: '🟢',
            mitre: { id: 'N/A', name: 'Không phát hiện đe dọa (No Threat Detected)', url: '#' },
            description: 'Email hoàn toàn hợp lệ và an toàn. Các tiêu chuẩn xác thực danh tính người gửi (SPF/DKIM/DMARC) đều vượt qua kiểm tra, không phát hiện mã độc, liên kết lừa đảo hay đòn tâm lý bất thường.',
            indicators: [
                'Đạt chứng thực người gửi hợp lệ (SPF / DKIM / DMARC Pass)',
                'Không phát hiện liên kết độc hại trong cơ sở dữ liệu đe dọa',
                'Nội dung an toàn, không có đòn tâm lý thao túng'
            ],
            remediation: 'Không yêu cầu hành động ngăn chặn. Email được lưu thông bình thường trong Hộp thư đến (Inbox).'
        }];
    }

    // =========================================================================
    // 1. HTML SMUGGLING (T1027.006)
    // =========================================================================
    const htmlAttachments = attachments.filter(f => {
        const ext = (f.extension || '').toLowerCase();
        const fname = (f.filename || '').toLowerCase();
        return ext === '.html' || ext === '.htm' || ext === '.svg' || fname.endsWith('.html') || fname.endsWith('.htm');
    });
    const hasHtmlSmugglingFlags = htmlAttachments.some(f => {
        const flags = (f.heuristics?.flags || []).join(' ').toLowerCase();
        return flags.includes('smuggling') || flags.includes('blob') || flags.includes('javascript') || flags.includes('download');
    });
    const bodyHasSmugglingKeywords = bodyText.includes('blob:') || bodyText.includes('createobjecturl') || bodyText.includes('mssaveoropenblob');
    if (htmlAttachments.length > 0 && (hasHtmlSmugglingFlags || bodyHasSmugglingKeywords || htmlAttachments.some(f => f.heuristics?.risk_level === 'HIGH'))) {
        const inds = [];
        htmlAttachments.forEach(f => inds.push(`Tệp đính kèm '${f.filename}' sử dụng cấu trúc HTML/JavaScript ngụy tạo (HTML Smuggling)`));
        matchedTechniques.push({
            id: 'HTML_SMUGGLING',
            nameVi: 'Khai thác HTML Smuggling (HTML Smuggling Malware Delivery)',
            severity: 'CRITICAL',
            confidence: 95,
            icon: '📦',
            mitre: { id: 'T1027.006', name: 'HTML Smuggling', url: 'https://attack.mitre.org/techniques/T1027/006/' },
            description: 'Kẻ tấn công đính kèm tệp HTML/SVG chứa mã JavaScript (Blob API/Base64) để tự động lắp ráp và kích hoạt tải payload độc hại ngay trong trình duyệt của nạn nhân.',
            indicators: inds,
            remediation: 'Xóa email độc hại ngay lập tức (di chuyển vào Thùng rác Gmail) để ngăn chặn mở tệp HTML trên trình duyệt.'
        });
    }

    // =========================================================================
    // 2. PASSWORD-PROTECTED ARCHIVE (T1027)
    // =========================================================================
    const archiveExtensions = ['.zip', '.rar', '.7z', '.iso', '.tar', '.gz', '.cab'];
    const archiveFiles = attachments.filter(f => archiveExtensions.some(ext => (f.filename || '').toLowerCase().endsWith(ext)));
    const passwordPattern = /(pass(word)?|mật khẩu|mat khau|passcode|code)[\s:]*(là|la|is)?[\s:]*['"]?[A-Za-z0-9@#!$%^&*_-]{3,20}['"]?/i;
    const mentionsPassword = passwordPattern.test(bodyText) || passwordPattern.test(aiSummary) || passwordPattern.test(subject);
    if (archiveFiles.length > 0 && (mentionsPassword || archiveFiles.some(f => (f.heuristics?.flags || []).some(fl => fl.includes('Password') || fl.includes('Encrypted'))))) {
        const inds = [];
        archiveFiles.forEach(f => inds.push(`Tệp nén '${f.filename}' được khóa mật khẩu né tránh Antivirus tự động`));
        if (mentionsPassword) inds.push('Nội dung thư cung cấp trực tiếp mật khẩu giải nén');
        matchedTechniques.push({
            id: 'PASSWORD_PROTECTED_ARCHIVE',
            nameVi: 'Tệp Nén Khóa Mật Khẩu (Password-Protected Archive Evasion)',
            severity: 'HIGH',
            confidence: 90,
            icon: '🔒',
            mitre: { id: 'T1027', name: 'Obfuscated Files: Encrypted/Password-Protected Archive', url: 'https://attack.mitre.org/techniques/T1027/' },
            description: 'Kẻ tấn công nén mã độc vào file lưu trữ và đặt mật khẩu để vô hiệu hóa các máy quét Sandbox tự động.',
            indicators: inds,
            remediation: 'Di chuyển thư vào thư mục Spam của Gmail hoặc xóa vào Thùng rác. Tuyệt đối không nhập mật khẩu giải nén.'
        });
    }

    // =========================================================================
    // 3. MALWARE DELIVERY (T1566.001)
    // =========================================================================
    let hasMaliciousAttachment = false;
    const malAttInds = [];
    attachments.forEach(file => {
        const fname = (file.filename || '').toLowerCase();
        const vtMal = file.virustotal?.malicious || 0;
        const haVerdict = file.hybrid_analysis?.verdict || '';
        const haScore = file.hybrid_analysis?.threat_score || 0;
        if (fname.includes('.pdf.exe') || fname.includes('.docx.exe') || fname.includes('.xlsx.exe')) {
            hasMaliciousAttachment = true;
            malAttInds.push(`Phát hiện kỹ thuật mở rộng kép (Double Extension): ${fname}`);
        }
        if (vtMal > 0) {
            hasMaliciousAttachment = true;
            malAttInds.push(`VirusTotal phát hiện ${vtMal} Antivirus cảnh báo tệp '${fname}' là ĐỘC HẠI`);
        }
        if (haVerdict === 'malicious' || haScore >= 70) {
            hasMaliciousAttachment = true;
            malAttInds.push(`Hybrid Analysis kết luận tệp '${fname}' là độc hại (${haScore}/100)`);
        }
    });
    if (hasMaliciousAttachment) {
        matchedTechniques.push({
            id: 'MALWARE_DELIVERY',
            nameVi: 'Phát tán Mã độc qua Tệp đính kèm (Malware / Ransomware Delivery)',
            severity: 'CRITICAL',
            confidence: 95,
            icon: '☣️',
            mitre: { id: 'T1566.001', name: 'Spearphishing Attachment', url: 'https://attack.mitre.org/techniques/T1566/001/' },
            description: 'Kẻ tấn công đính kèm các tệp thực thi độc hại, tài liệu chứa macro hoặc mã khai thác nhằm chiếm quyền điều khiển máy tính.',
            indicators: malAttInds,
            remediation: 'Xóa email ngay lập tức (di chuyển vào Thùng rác Gmail) để ngăn chặn người dùng mở tệp nguy hiểm.'
        });
    }

    // =========================================================================
    // 4. THREAD HIJACKING (T1566) - Nới lỏng AND Logic theo yêu cầu 1.4
    // =========================================================================
    const rawHeaders = email.headerAnalysis?.raw_headers || {};
    const hasThreadHeaders = Boolean(rawHeaders['in-reply-to'] || rawHeaders['references'] || rawHeaders['thread-index']);
    const isReplySubject = subject.startsWith('re:') || subject.startsWith('fwd:');
    const hasThreadAnomalies = authFailed || (domainAge && domainAge < 90) || ruleEvaluation?.typosquatInfo || ruleEvaluation?.brandSpoofInfo || (totalScoreVal >= 35);
    if ((hasThreadHeaders || isReplySubject) && hasThreadAnomalies) {
        const inds = [];
        inds.push(`Email phản hồi vào luồng trao đổi cũ ('${email.subject}') có dấu hiệu chen ngang bất thường`);
        if (authFailed) inds.push(`Địa chỉ người gửi không vượt qua xác thực SPF/DKIM/DMARC`);
        if (domainAge && domainAge < 90) inds.push(`Tên miền gửi chen ngang được đăng ký mới (${domainAge} ngày)`);
        matchedTechniques.push({
            id: 'THREAD_HIJACKING',
            nameVi: 'Cướp Luồng Hội Thoại Email (Email Thread / Conversation Hijacking)',
            severity: 'CRITICAL',
            confidence: 88,
            icon: '🧵',
            mitre: { id: 'T1566', name: 'Phishing: Email Thread Hijacking', url: 'https://attack.mitre.org/techniques/T1566/' },
            description: 'Kẻ tấn công chen ngang vào giữa luồng trao đổi email công việc cũ bằng cách giả mạo Header In-Reply-To hoặc tiêu đề Re:/Fwd:.',
            indicators: inds,
            remediation: 'Xóa thư vào Thùng rác Gmail và gọi điện trực tiếp đối chất với người gửi trước khi thực hiện nội dung.'
        });
    }

    // =========================================================================
    // 5. OAUTH CONSENT PHISHING (T1528)
    // =========================================================================
    const oauthKeywords = ['oauth', 'authorize', 'consent', 'permissions', 'token', 'client_id', 'scope=mail', 'scope=user', 'scope=offline_access'];
    const isOAuthUrl = urls.some(u => {
        const uLower = (u.url || '').toLowerCase();
        return oauthKeywords.some(k => uLower.includes(k));
    });
    if (isOAuthUrl || subject.includes('cấp quyền') || subject.includes('grant permission') || bodyText.includes('đồng ý cấp quyền ứng dụng')) {
        const inds = [];
        urls.forEach(u => {
            const uLower = (u.url || '').toLowerCase();
            if (oauthKeywords.some(k => uLower.includes(k))) inds.push(`Liên kết yêu cầu cấp quyền OAuth2: ${u.url}`);
        });
        matchedTechniques.push({
            id: 'OAUTH_CONSENT_PHISHING',
            nameVi: 'Lừa Cấp Quyền Ứng Dụng (OAuth Consent / Illicit Consent Grant Phishing)',
            severity: 'HIGH',
            confidence: 90,
            icon: '🔑',
            mitre: { id: 'T1528', name: 'Steal Application Access Token', url: 'https://attack.mitre.org/techniques/T1528/' },
            description: 'Kẻ tấn công lừa nạn nhân nhấn Accept/Allow để cấp quyền truy cập tài khoản cloud qua giao thức OAuth2.',
            indicators: inds.length > 0 ? inds : ['Phát hiện liên kết ủy quyền OAuth2 đáng ngờ'],
            remediation: 'Xóa email ngay lập tức và thu hồi quyền ứng dụng bên thứ ba trên bảng điều khiển tài khoản.'
        });
    }

    // =========================================================================
    // 6. ADVERSARY-IN-THE-MIDDLE (AiTM) PHISHING (T1557) - Khắc phục mục 1.3
    // =========================================================================
    const aitmKeywords = ['login', 'live', 'signin', 'sso', 'portal', 'auth', 'oauth', 'session', 'account', 'verify'];
    const aitmHostingPlatforms = ['workers.dev', 'pages.dev', 'webflow.io', 'firebaseapp.com', 'azurewebsites.net', 'vercel.app', 'ngrok-free.app'];
    let aitmDetected = false;
    const aitmInds = [];

    urls.forEach(u => {
        const uStr = (u.url || '').toLowerCase();
        const dStr = (u.domain || '').toLowerCase();
        const pageTitle = (u.urlscan?.page?.title || u.page?.title || '').toLowerCase();
        
        const isSuspiciousHost = aitmHostingPlatforms.some(plat => dStr.endsWith(plat));
        const containsAitmWord = aitmKeywords.some(kw => dStr.includes(kw) || uStr.includes(kw));
        const isAuthPageTitle = pageTitle.includes('sign in') || pageTitle.includes('đăng nhập') || pageTitle.includes('microsoft 365') || pageTitle.includes('workspace') || pageTitle.includes('mô phỏng');
        const domainParts = dStr.split('.');
        const hasSubdomainAitm = domainParts.length >= 3 && aitmKeywords.some(kw => dStr.includes(kw));

        if ((isSuspiciousHost && (containsAitmWord || isAuthPageTitle)) || (hasSubdomainAitm && isAuthPageTitle)) {
            aitmDetected = true;
            aitmInds.push(`Phát hiện hạ tầng Reverse Proxy / AiTM: ${u.url} (Nền tảng: ${isSuspiciousHost ? 'Serverless' : 'Custom Subdomain'})`);
            if (isAuthPageTitle) aitmInds.push(`Sandbox URLScan ghi nhận tiêu đề trang giả lập cổng xác thực: "${u.urlscan?.page?.title || u.page?.title}"`);
        }
    });

    if (aitmDetected || email.identityAudit?.mfaFatigueDetected || tactics.includes('Adversary-in-the-Middle')) {
        matchedTechniques.push({
            id: 'AITM_PHISHING',
            nameVi: 'Đánh cắp Phiên & Vượt MFA (Adversary-in-the-Middle - AiTM Phishing)',
            severity: 'CRITICAL',
            confidence: 96,
            icon: '🥷',
            mitre: { id: 'T1557', name: 'Adversary-in-the-Middle (AiTM)', url: 'https://attack.mitre.org/techniques/T1557/' },
            description: 'Kẻ tấn công triển khai proxy trung gian nhằm đánh cắp đồng thời Mật khẩu, Mã OTP và Session Cookie xác thực.',
            indicators: aitmInds.length > 0 ? aitmInds : ['Phát hiện dấu hiệu tấn công trung gian vượt xác thực 2 bước MFA'],
            remediation: 'Xóa thư vào Thùng rác Gmail. Buộc đăng xuất tất cả các phiên làm việc và kích hoạt khóa bảo mật FIDO2.'
        });
    }

    // =========================================================================
    // 7. CALLBACK PHISHING (TOAD - T1204/T1566)
    // =========================================================================
    const invoiceKeywords = ['invoice', 'hóa đơn', 'subscription', 'gia hạn', 'membership', 'geek squad', 'norton', 'mcafee', 'paypal order', 'trừ tiền', 'auto-renew'];
    const phoneCallKeywords = ['call us', 'liên hệ hotline', 'gọi ngay', 'toll-free', 'hotline', 'phone support', 'call immediately', 'hủy đơn hàng', 'cancel payment'];
    const hasInvoiceKeywords = invoiceKeywords.some(k => subject.includes(k) || bodyText.includes(k));
    const hasCallKeywords = phoneCallKeywords.some(k => bodyText.includes(k) || aiSummary.toLowerCase().includes(k));
    const phoneRegex = /(\+?\d{1,3}[-.\s]?)?(\(?\d{3}\)?[-.\s]?)?\d{3}[-.\s]?\d{4}/;
    const hasPhoneNumber = phoneRegex.test(bodyText) || (email.contentAnalysis?.extracted_phones?.length > 0);
    if (hasInvoiceKeywords && hasCallKeywords && hasPhoneNumber && urls.length === 0) {
        matchedTechniques.push({
            id: 'CALLBACK_PHISHING',
            nameVi: 'Lừa Đảo Gọi Lại Tổng Đài (Callback Phishing / TOAD Attack)',
            severity: 'HIGH',
            confidence: 92,
            icon: '📞',
            mitre: { id: 'T1204', name: 'Telephone-Oriented Attack Delivery (TOAD)', url: 'https://attack.mitre.org/techniques/T1204/' },
            description: 'Email giả mạo biên lai trừ tiền và yêu cầu gọi vào số hotline trong thư để lừa cài đặt phần mềm điều khiển từ xa.',
            indicators: [
                'Thông báo hóa đơn/trừ tiền giả mạo nhưng cố tình không đính kèm liên kết web',
                'Thúc giục người nhận gọi vào số hotline hỗ trợ khách hàng giả mạo'
            ],
            remediation: 'Vứt thư vào thư mục Spam của Gmail. Tuyệt đối không gọi vào số điện thoại ghi trong email.'
        });
    }

    // =========================================================================
    // 8. URL CLOAKING & DELAYED ACTIVATION (T1566.002)
    // =========================================================================
    const isSuspiciousEmail = totalScoreVal >= 35 || email.riskLevel === 'HIGH' || email.riskLevel === 'SUSPICIOUS' || aiVerdict === 'PHISHING';
    const cloakedInds = [];
    urls.forEach(u => {
        const redirects = u.redirect_chain?.total_redirects || 0;
        const domainChanged = u.redirect_chain?.domain_changed || false;
        const isRiskyUrl = u.is_malicious || u.risk_level === 'HIGH' || u.risk_level === 'MEDIUM' || (u.risk_score >= 30);
        if ((redirects >= 2 || (redirects >= 1 && domainChanged)) && isRiskyUrl) {
            cloakedInds.push(`URL '${u.url}' sử dụng chuỗi chuyển hướng ${redirects} bước (${u.redirect_chain.initial_domain} -> ${u.redirect_chain.final_domain})`);
        }
    });
    if (isSuspiciousEmail && cloakedInds.length > 0) {
        matchedTechniques.push({
            id: 'URL_CLOAKING',
            nameVi: 'Che Giấu URL & Kích Hoạt Trễ (URL Cloaking & Delayed Activation)',
            severity: 'HIGH',
            confidence: 88,
            icon: '🎭',
            mitre: { id: 'T1566.002', name: 'Spearphishing Link (URL Cloaking)', url: 'https://attack.mitre.org/techniques/T1566/002/' },
            description: 'Kẻ tấn công dùng các dịch vụ rút gọn link hoặc trang chuyển tiếp đa tầng để ngụy trang vượt qua bộ quét ban đầu.',
            indicators: cloakedInds,
            remediation: 'Xóa thư độc hại ngay lập tức (di chuyển vào Thùng rác Gmail) để ngăn chặn truy cập liên kết ngụy trang.'
        });
    }

    // =========================================================================
    // 9. CEO FRAUD (T1566/T1598.002)
    // =========================================================================
    const ceoTitles = ['ceo', 'giám đốc', 'tổng giám đốc', 'cfo', 'president', 'chủ tịch', 'lãnh đạo', 'director'];
    const urgentPaymentKeywords = ['chuyển tiền ngay', 'thanh toán khẩn', 'strictly confidential', 'tuyệt mật', 'urgent wire transfer', 'không được bàn tán', 'tiến hành gấp'];
    const isCeoTitle = ceoTitles.some(t => subject.includes(t) || sender.includes(t) || bodyText.includes(t));
    const isUrgentMoney = urgentPaymentKeywords.some(m => subject.includes(m) || bodyText.includes(m) || aiSummary.toLowerCase().includes(m));
    if (isCeoTitle && (isUrgentMoney || authFailed || (domainAge && domainAge < 60) || tactics.includes('Authority'))) {
        const inds = ['Nội dung thư mạo danh chức danh Lãnh đạo cấp cao (CEO/CFO/Giám đốc)', 'Yêu cầu thực hiện giao dịch tài chính khẩn cấp'];
        if (authFailed) inds.push('Người gửi giả mạo không vượt qua xác thực SPF/DMARC của lãnh đạo');
        matchedTechniques.push({
            id: 'CEO_FRAUD',
            nameVi: 'Giả Mạo Lãnh Đạo Cấp Cao (Business Email Compromise: CEO Fraud)',
            severity: 'CRITICAL',
            confidence: 92,
            icon: '👔',
            mitre: { id: 'T1566', name: 'Phishing for BEC: CEO Fraud', url: 'https://attack.mitre.org/techniques/T1566/' },
            description: 'Kẻ tấn công đóng giả Lãnh đạo cấp cao gửi email trực tiếp cho nhân viên yêu cầu chuyển tiền gấp vào tài khoản lạ.',
            indicators: inds,
            remediation: 'Di chuyển thư vào Spam. Bắt buộc gọi điện thoại trực tiếp để đối chất với lãnh đạo trước khi duyệt tiền.'
        });
    }

    // =========================================================================
    // 10. VENDOR & SUPPLY-CHAIN PHISHING (VEC - T1566/T1195)
    // =========================================================================
    const vendorKeywords = ['nhà cung cấp', 'vendor', 'supplier', 'đối tác', 'đổi tài khoản ngân hàng', 'thay đổi số tài khoản', 'updated bank details', 'new banking account', 'hóa đơn điều chỉnh'];
    const isVendorIssue = vendorKeywords.some(k => subject.includes(k) || bodyText.includes(k) || aiSummary.toLowerCase().includes(k));
    if (isVendorIssue && (authFailed || (domainAge && domainAge < 90) || ruleEvaluation?.typosquatInfo)) {
        const inds = ['Nội dung thư giả danh đối tác/nhà cung cấp thông báo thay đổi số tài khoản nhận tiền'];
        if (ruleEvaluation?.typosquatInfo) inds.push(`Tên miền đối tác có dấu hiệu Typosquatting: ${ruleEvaluation.typosquatInfo.domain}`);
        matchedTechniques.push({
            id: 'VENDOR_SUPPLY_CHAIN',
            nameVi: 'Lừa Đảo Đối Tác & Chuỗi Cung Ứng (Vendor Email Compromise - VEC)',
            severity: 'CRITICAL',
            confidence: 90,
            icon: '🚚',
            mitre: { id: 'T1566', name: 'Supply Chain Compromise: Vendor Email Compromise', url: 'https://attack.mitre.org/techniques/T1566/' },
            description: 'Kẻ tấn công mạo danh nhà cung cấp thân thiết gửi hóa đơn yêu cầu chuyển tiền vào tài khoản mới.',
            indicators: inds,
            remediation: 'Di chuyển thư vào Spam. Tuyệt đối không chuyển tiền khi chưa gọi điện thoại xác nhận độc lập.'
        });
    }

    // =========================================================================
    // 11. CREDENTIAL HARVESTING (T1566.002 / T1598.003)
    // =========================================================================
    const credKeywords = ['login', 'signin', 'xác minh', 'mật khẩu', 'password', 'verify', 'account', 'security', 'cập nhật', 'portal', 'webmail', 'auth'];
    let credInds = [];
    let hasCredHarvest = false;
    urls.forEach(u => {
        const uLower = (u.url || '').toLowerCase();
        const uDomain = (u.domain || '').toLowerCase();
        const isTrustedAuth = ['google.com', 'accounts.google.com', 'microsoft.com', 'apple.com'].some(d => uDomain === d || uDomain.endsWith('.' + d));
        if (credKeywords.some(k => uLower.includes(k)) && (!isTrustedAuth || u.is_malicious || u.risk_level === 'HIGH')) {
            hasCredHarvest = true;
            credInds.push(`URL chứa đường dẫn trang xác thực/đăng nhập nghi vấn: ${u.url}`);
        }
    });
    if (hasCredHarvest) {
        matchedTechniques.push({
            id: 'CREDENTIAL_HARVESTING',
            nameVi: 'Đánh cắp Thông tin Xác thực (Credential Harvesting Phishing)',
            severity: 'HIGH',
            confidence: 89,
            icon: '🎣',
            mitre: { id: 'T1566.002', name: 'Spearphishing Link / Phishing for Information (T1598.003)', url: 'https://attack.mitre.org/techniques/T1566/002/' },
            description: 'Kẻ tấn công gửi liên kết dẫn dụ người dùng tới trang web giả mạo nhằm chiếm đoạt tài khoản, mật khẩu.',
            indicators: credInds,
            remediation: 'Xóa email ngay lập tức để ngăn chặn người nhận nhấp vào liên kết đăng nhập giả mạo.'
        });
    }

    // =========================================================================
    // 12. BRAND IMPERSONATION (T1566.002)
    // =========================================================================
    const brandSpoof = ruleEvaluation?.brandSpoofInfo;
    const typosquat = ruleEvaluation?.typosquatInfo;
    if (brandSpoof || typosquat) {
        const brandNameDisp = brandSpoof?.brand?.toUpperCase() || typosquat?.brand?.toUpperCase() || 'THƯƠNG HIỆU LỚN';
        const inds = [`Nội dung email mạo danh tổ chức / thương hiệu lớn: '${brandNameDisp}'`];
        if (brandSpoof) inds.push(`Tên hiển thị người gửi giả dạng '${brandSpoof.displayName}' nhưng gửi từ domain '${brandSpoof.senderDomain}'`);
        if (typosquat) inds.push(`Tên miền Typosquatting cố tình viết sai chính tả: ${typosquat.domain}`);
        matchedTechniques.push({
            id: 'BRAND_IMPERSONATION',
            nameVi: `Mạo Danh Thương Hiệu Uy Tín (${brandNameDisp})`,
            severity: 'HIGH',
            confidence: 91,
            icon: '🏢',
            mitre: { id: 'T1566.002', name: 'Spearphishing Link: Brand Impersonation', url: 'https://attack.mitre.org/techniques/T1566/002/' },
            description: 'Kẻ tấn công sử dụng tên hiển thị hoặc tên miền gần giống các thương hiệu uy tín để tạo lòng tin giả mạo.',
            indicators: inds,
            remediation: 'Xóa email vào Thùng rác Gmail. Kiểm tra kỹ tên miền người gửi trước khi tương tác.'
        });
    }

    // =========================================================================
    // 13. MALICIOUS INFRASTRUCTURE & LINK DELIVERY (T1566.002) - Cứu cánh bằng chứng kỹ thuật (Mục 1.2)
    // =========================================================================
    const hasTechnicalIocProof = hasAnyMaliciousIoc || (ruleEvaluation?.domainAnalysis?.is_nxdomain) || (ruleEvaluation?.urlRiskScore >= 40) || urls.some(u => (u.virustotal?.malicious > 0) || u.is_malicious || (u.risk_score >= 40));
    if (hasTechnicalIocProof) {
        const inds = [];
        if (ruleEvaluation?.domainAnalysis?.is_nxdomain) inds.push('Tên miền gửi thư không tồn tại trong hệ thống DNS/WHOIS toàn cầu (NXDOMAIN)');
        urls.forEach(u => {
            if (u.virustotal?.malicious > 0) inds.push(`VirusTotal phát hiện ${u.virustotal.malicious} Antivirus xác nhận liên kết ${u.url} là ĐỘC HẠI`);
            else if (u.is_malicious) inds.push(`Hệ thống Sandbox xác thực liên kết độc hại: ${u.url}`);
        });
        if (allIOCs.some(i => i.verdict === 'MALICIOUS')) {
            allIOCs.filter(i => i.verdict === 'MALICIOUS').forEach(i => inds.push(`Chỉ số IOC '${i.value}' bị tình báo an ninh xác nhận độc hại (${i.source})`));
        }
        matchedTechniques.push({
            id: 'MALICIOUS_IOC_DELIVERY',
            nameVi: 'Phát tán Liên kết & Hạ tầng Độc hại (Malicious Link & Infrastructure Phishing)',
            severity: 'CRITICAL',
            confidence: 97,
            icon: '☣️',
            mitre: { id: 'T1566.002', name: 'Spearphishing Link: Malicious Infrastructure', url: 'https://attack.mitre.org/techniques/T1566/002/' },
            description: 'Email chứa các liên kết, địa chỉ IP hoặc tên miền đã bị các hệ thống Tình báo Đe dọa Toàn cầu (VirusTotal, URLhaus, AbuseIPDB, DNS Sandbox) xác nhận là hạ tầng độc hại hoặc tên miền ma lưu trữ lừa đảo.',
            indicators: inds.length > 0 ? Array.from(new Set(inds)) : ['Phát hiện hạ tầng mạng độc hại đã được xác minh'],
            remediation: 'Kích hoạt lệnh xóa thư độc hại ngay lập tức (di chuyển vào Thùng rác Gmail) và cập nhật danh sách chặn tường lửa pfSense/Wazuh EDR.'
        });
    }

    // =========================================================================
    // 14. SOCIAL ENGINEERING PSYCHOLOGICAL TACTICS (T1566)
    // =========================================================================
    if (tactics.length > 0 || (email.socialEngineeringScore && email.socialEngineeringScore >= 40)) {
        matchedTechniques.push({
            id: 'SOCIAL_ENGINEERING_TACTICS',
            nameVi: 'Thao Túng Tâm Lý Xã Hội (Social Engineering Psychological Tactics)',
            severity: 'MEDIUM',
            confidence: Math.min(85, (email.socialEngineeringScore || 50)),
            icon: '🧠',
            mitre: { id: 'T1566', name: 'Phishing: Social Engineering', url: 'https://attack.mitre.org/techniques/T1566/' },
            description: 'Nội dung email sử dụng các thủ thuật tâm lý (gây hoang mang, hối thúc thời gian, mồi chài lợi ích) nhằm làm phân tâm nạn nhân.',
            indicators: tactics.map(t => `Chiến thuật tâm lý phát hiện: ${t}`),
            remediation: 'Cảnh báo nâng cao nhận thức bảo mật cho nhân viên và di chuyển email vào mục Spam.'
        });
    }

    // =========================================================================
    // NẾU CHƯA KHỚP GÌ NHƯNG ĐIỂM CAO -> CHIẾN DỊCH LỪA ĐẢO ĐA TẦNG (Không ép về Social Eng)
    // =========================================================================
    if (matchedTechniques.length === 0) {
        if (totalScoreVal >= 25 || ruleEvaluation?.verdict === 'SUSPICIOUS' || ruleEvaluation?.verdict === 'MALICIOUS') {
            matchedTechniques.push({
                id: 'SUSPICIOUS_ANOMALY',
                nameVi: 'Email Bất Thường Kỹ Thuật & Nghi Vấn (Suspicious Security Anomalies)',
                severity: totalScoreVal >= 75 ? 'CRITICAL' : 'HIGH',
                confidence: 75,
                icon: '⚠️',
                mitre: { id: 'T1566', name: 'Phishing: Technical Anomalies', url: 'https://attack.mitre.org/techniques/T1566/' },
                description: 'Email có nhiều chỉ số kỹ thuật bất thường (DMARC/SPF thất bại, cấu trúc bất thường hoặc điểm rủi ro cao).',
                indicators: [`Điểm đánh giá Rule Engine: ${totalScoreVal}/100đ (${ruleEvaluation?.verdict || 'SUSPICIOUS'})`],
                remediation: 'Vứt thư vào thư mục Spam của Gmail để cách ly kiểm tra an toàn.'
            });
        } else {
            matchedTechniques.push({
                id: 'BENIGN_CLEAN',
                nameVi: 'Email Hợp lệ / An Toàn (Benign / Clean Email)',
                severity: 'LOW',
                confidence: 90,
                icon: '🟢',
                mitre: { id: 'N/A', name: 'No Threat Detected', url: '#' },
                description: 'Không phát hiện bất kỳ dấu hiệu tấn công rõ rệt nào trong email.',
                indicators: ['Đạt các tiêu chí kiểm tra cơ bản'],
                remediation: 'Email được lưu thông bình thường.'
            });
        }
    }

    return matchedTechniques;
}

/**
 * Hàm phân loại chính: Trả về Primary Technique kèm danh sách Secondary Techniques (Multi-label)
 */
function classifyPhishingAttack(email, allIOCs = [], ruleEvaluation = null) {
    const allMatches = evaluateAttackPatterns(email, allIOCs, ruleEvaluation);

    // Sắp xếp các kỹ thuật phát hiện được theo độ ưu tiên: Confidence & Severity
    const severityWeight = { 'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1 };
    allMatches.sort((a, b) => {
        const scoreA = (severityWeight[a.severity] || 1) * 100 + (a.confidence || 0);
        const scoreB = (severityWeight[b.severity] || 1) * 100 + (b.confidence || 0);
        return scoreB - scoreA;
    });

    const primary = allMatches[0];
    const secondary = allMatches.slice(1);

    return {
        ...primary,
        allMatches: allMatches,
        secondaryTactics: secondary.map(s => ({
            id: s.id,
            nameVi: s.nameVi,
            mitre: s.mitre,
            severity: s.severity,
            confidence: s.confidence,
            icon: s.icon
        }))
    };
}

module.exports = {
    classifyPhishingAttack,
    evaluateAttackPatterns
};

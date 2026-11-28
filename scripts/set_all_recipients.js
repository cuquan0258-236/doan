const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const mongoose = require('mongoose');
require('dotenv').config({ path: path.join(__dirname, '..', '.env') });
const ruleEngineService = require('../services/ruleEngineService');
const EmailRecord = require('../models/EmailRecord');

const TARGET_RECIPIENT = 'phanquan2973@gmail.com';
const DB_URI = process.env.MONGODB_URI || 'mongodb://localhost:27017/mini_soar';

async function updateEmlFile(filePath) {
    if (!fs.existsSync(filePath)) {
        return null;
    }

    try {
        let content = fs.readFileSync(filePath, 'utf8');

        // Tìm vị trí kết thúc header
        let headerEnd = content.indexOf('\r\n\r\n');
        let sep = '\r\n\r\n';
        if (headerEnd === -1) {
            headerEnd = content.indexOf('\n\n');
            sep = '\n\n';
        }

        if (headerEnd !== -1) {
            let headers = content.substring(0, headerEnd);
            let body = content.substring(headerEnd + sep.length);

            // Regex thay thế To: header (hỗ trợ cả multiline)
            const toRegex = /^To:.*?(?=\r?\n[^\t\s]|\Z)/ms;
            if (toRegex.test(headers)) {
                headers = headers.replace(toRegex, `To: ${TARGET_RECIPIENT}`);
            } else {
                headers = headers + `\r\nTo: ${TARGET_RECIPIENT}`;
            }

            const updatedContent = headers + sep + body;
            fs.writeFileSync(filePath, updatedContent, 'utf8');

            const buffer = fs.readFileSync(filePath);
            const newHash = crypto.createHash('sha256').update(buffer).digest('hex');
            const newSize = buffer.length;
            return { hash: newHash, size: newSize };
        }
    } catch (err) {
        console.error(`[Error] Không thể sửa file ${filePath}:`, err.message);
    }
    return null;
}

async function main() {
    await mongoose.connect(DB_URI);
    console.log('[Update] Kết nối MongoDB thành công');

    const docs = await EmailRecord.find();
    console.log(`[Update] Tổng số email records trong DB: ${docs.length}`);

    let updatedCount = 0;

    for (const doc of docs) {
        let filePath = doc.emlFilePath;
        if (!path.isAbsolute(filePath)) {
            filePath = path.join(__dirname, '..', filePath);
        }

        // Cập nhật file .eml trên đĩa
        const fileInfo = await updateEmlFile(filePath);
        if (fileInfo) {
            doc.sha256Hash = fileInfo.hash;
            doc.fileSize = fileInfo.size;
        }

        // Cập nhật trường recipient trong DB
        doc.recipient = TARGET_RECIPIENT;

        // Cập nhật headerAnalysis nếu có
        if (doc.headerAnalysis) {
            if (!doc.headerAnalysis.headers) {
                doc.headerAnalysis.headers = {};
            }
            doc.headerAnalysis.headers.to = TARGET_RECIPIENT;
            doc.markModified('headerAnalysis');
        }

        // Đánh giá lại Rule Engine nếu email đã có phân tích
        const hasAnalysis = Boolean(
            doc.headerAnalysis ||
            doc.contentAnalysis ||
            doc.urlAnalysis ||
            doc.attachmentAnalysis ||
            doc.iocAnalysis
        );

        if (hasAnalysis) {
            try {
                const ruleEval = ruleEngineService.evaluateEmail(doc);
                doc.riskScore = ruleEval.totalScore;
                doc.overallRiskScore = ruleEval.totalScore;
                doc.riskLevel = ruleEval.verdict;
                doc.ruleEvaluation = ruleEval;
                if (ruleEval.verdict === 'MALICIOUS' || ruleEval.verdict === 'SUSPICIOUS') {
                    doc.responseActions = ruleEval.playbookActions || [];
                }
            } catch (evalErr) {
                console.warn(`[RuleEngine] Không thể re-evaluate email ${doc._id}:`, evalErr.message);
            }
        }

        await doc.save();
        updatedCount++;
    }

    console.log(`[Update] Đã cập nhật ${updatedCount}/${docs.length} email sang người nhận: ${TARGET_RECIPIENT}`);

    // Cập nhật tất cả file .eml còn lại trong thư mục uploads
    const uploadsDir = path.join(__dirname, '..', 'uploads');
    if (fs.existsSync(uploadsDir)) {
        const files = fs.readdirSync(uploadsDir).filter(f => f.endsWith('.eml'));
        console.log(`[Update] Kiểm tra ${files.length} file .eml trong uploads/...`);
        for (const file of files) {
            const p = path.join(uploadsDir, file);
            await updateEmlFile(p);
        }
        console.log(`[Update] Đã cập nhật toàn bộ file .eml trong uploads/ sang: ${TARGET_RECIPIENT}`);
    }

    console.log('[Update] HOÀN TẤT 100%!');
    process.exit(0);
}

main().catch(err => {
    console.error('[Update] Thất bại:', err);
    process.exit(1);
});

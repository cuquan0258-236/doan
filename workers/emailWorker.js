const { spawn } = require('child_process');
const path = require('path');
const EmailRecord = require('../models/EmailRecord');

const PYTHON_SCRIPT = path.join(__dirname, '../scripts/email_collector.py');

// Khóa chống xung đột (Concurrency Lock) ngăn 2 job chạy đè nhau
let isCollectorRunning = false;

/**
 * Chạy Python email collector worker bất đồng bộ (Non-blocking async spawn)
 * @param {string} mode - 'imap' hoặc 'test-local'
 * @param {string} [localFile] - Đường dẫn file .eml (chỉ dùng với mode test-local)
 * @returns {Promise<object>} Kết quả thu thập dạng JSON
 */
function runCollector(mode = 'imap', localFile = null) {
    return new Promise((resolve, reject) => {
        if (isCollectorRunning) {
            console.warn('[SOAR Worker] Một tiến trình thu thập đang chạy. Tự động hoãn job mới để chống xung đột tài nguyên.');
            return resolve({ status: 'skipped', message: 'Tác vụ trước đang chạy' });
        }

        isCollectorRunning = true;
        const args = mode === 'test-local' && localFile 
            ? [PYTHON_SCRIPT, '--test-local', localFile]
            : [PYTHON_SCRIPT, '--imap'];

        console.log(`[SOAR Worker] Bắt đầu thu thập email không đồng bộ (mode: ${mode})...`);

        const pyProc = spawn('python', args, {
            windowsHide: true,
            env: { ...process.env, PYTHONIOENCODING: 'utf-8' }
        });

        let stdoutData = '';
        let stderrData = '';

        // Timeout an toàn sau 90 giây để chống treo server (Hang process protection)
        const timeout = setTimeout(() => {
            try {
                pyProc.kill();
                console.error('[SOAR Worker] Quá thời gian chờ (Timeout 90s) - Đã tự hủy tiến trình Python');
            } catch (kErr) {}
        }, 90000);

        pyProc.stdout.on('data', chunk => {
            stdoutData += chunk.toString('utf-8');
        });

        pyProc.stderr.on('data', chunk => {
            stderrData += chunk.toString('utf-8');
        });

        pyProc.on('close', async (code) => {
            clearTimeout(timeout);
            isCollectorRunning = false;

            if (code !== 0 && !stdoutData.trim()) {
                console.error(`[SOAR Worker] Lỗi thực thi Python (code ${code}): ${stderrData}`);
                return reject({ error: 'Lỗi chạy Python collector', details: stderrData });
            }

            try {
                const result = JSON.parse(stdoutData);

                if (result.error) {
                    console.error(`[SOAR Worker] Lỗi từ Python: ${result.error}`);
                } else {
                    const collected = result.collected || [];
                    console.log(`[SOAR Worker] Thu thập thành công: ${collected.length} email mới`);

                    // Cập nhật an toàn vào MongoDB
                    for (const item of collected) {
                        if (item.messageId && item.emlFilePath) {
                            try {
                                await EmailRecord.updateOne(
                                    { messageId: item.messageId },
                                    {
                                        $set: {
                                            messageId: item.messageId,
                                            sender: item.sender,
                                            recipient: item.recipient,
                                            subject: item.subject,
                                            receivedAt: item.receivedAt,
                                            collectedAt: new Date().toISOString(),
                                            sha256Hash: item.sha256,
                                            emlFilePath: item.emlFilePath,
                                            fileSize: item.fileSize,
                                            status: 'collected',
                                            authResults: item.authResults
                                        }
                                    },
                                    { upsert: true }
                                );
                                item.savedToDb = true;
                            } catch (dbErr) {
                                console.error(`[SOAR Worker] Lỗi lưu Mongoose: ${dbErr.message}`);
                            }
                        }
                    }
                }

                resolve(result);
            } catch (parseError) {
                console.error(`[SOAR Worker] Lỗi parse JSON từ Python: ${stdoutData}`);
                reject({ error: 'Lỗi parse JSON từ Python', raw: stdoutData });
            }
        });

        pyProc.on('error', (err) => {
            clearTimeout(timeout);
            isCollectorRunning = false;
            console.error(`[SOAR Worker] Không thể khởi tạo Python: ${err.message}`);
            reject({ error: 'Lỗi khởi chạy Python', details: err.message });
        });
    });
}

module.exports = { runCollector };

// Content script - runs on every page

let jsFiles = new Set();
let isScanning = false;

// Scan for JavaScript files
function scanJavaScriptFiles() {
    if (isScanning) return { count: jsFiles.size };

    isScanning = true;
    jsFiles.clear();

    const currentUrl = window.location.href;

    // Helper to resolve relative URLs
    function resolveUrl(url) {
        try {
            return new URL(url, currentUrl).href;
        } catch (e) {
            return null;
        }
    }

    // 1. Extract from <script> tags with src
    document.querySelectorAll('script[src]').forEach(script => {
        const src = script.getAttribute('src');
        const resolved = resolveUrl(src);
        if (resolved && resolved.match(/\.js(\?|$)/i)) {
            jsFiles.add(resolved);
        }
    });

    // 2. Extract from inline <script> tags
    let inlineCount = 0;
    document.querySelectorAll('script:not([src])').forEach(script => {
        if (script.textContent.trim()) {
            inlineCount++;
            jsFiles.add({
                content: script.textContent,
                filename: `inline-${inlineCount}.js`,
                inline: true
            });
        }
    });

    // 3. Check network requests (Performance API)
    if (window.performance && window.performance.getEntriesByType) {
        const resources = window.performance.getEntriesByType('resource');
        resources.forEach(resource => {
            if (resource.initiatorType === 'script' || resource.name.match(/\.js(\?|$)/i)) {
                jsFiles.add(resource.name);
            }
        });
    }

    // 4. Parse HTML for additional JS references
    const htmlText = document.documentElement.outerHTML;
    const jsRegex = /(https?:)?\/\/[^\s"'<>]+\.js(\?[^\s"'<>]*)?/gi;
    const matches = htmlText.match(jsRegex);
    if (matches) {
        matches.forEach(url => {
            const resolved = resolveUrl(url);
            if (resolved) jsFiles.add(resolved);
        });
    }

    isScanning = false;
    return { count: jsFiles.size };
}

// Download all JavaScript files
async function downloadAllJavaScript() {
    const domain = window.location.hostname.replace(/[^a-zA-Z0-9]/g, '_');
    const currentUrl = window.location.href;

    // Send progress update
    function sendProgress(percent, text) {
        chrome.runtime.sendMessage({
            type: 'progress',
            percent: percent,
            text: text
        });
    }

    function sendLog(text, level = 'info') {
        chrome.runtime.sendMessage({
            type: 'log',
            text: text,
            level: level
        });
    }

    try {
        sendProgress(20, 'Initializing...');

        // Verify JSZip is loaded (it should be loaded by manifest.json)
        if (typeof JSZip === 'undefined') {
            throw new Error('JSZip library failed to load. Please reload the page and try again.');
        }

        sendProgress(30, 'Creating ZIP archive...');
        sendLog(`Found ${jsFiles.size} JavaScript files`);

        const zip = new JSZip();
        const summaryLines = [];
        let downloaded = 0;
        let failed = 0;

        // Generate safe filename from URL
        function getSafeFilename(url, index) {
            try {
                const urlObj = new URL(url);
                let path = urlObj.pathname;
                let pathParts = path.split('/').filter(p => p);
                let filename = pathParts.length > 0 ? pathParts.join('_') : `script_${index}.js`;

                filename = filename.replace(/[^a-zA-Z0-9._-]/g, '_');

                if (!filename.match(/\.js$/i)) {
                    filename += '.js';
                }

                if (urlObj.search) {
                    const hash = urlObj.search.replace(/[^a-zA-Z0-9]/g, '_').substring(1, 15);
                    filename = filename.replace('.js', `_${hash}.js`);
                }

                if (filename.length > 150) {
                    const ext = filename.substring(filename.lastIndexOf('.'));
                    filename = filename.substring(0, 140) + ext;
                }

                return filename;
            } catch (e) {
                return `script_${index}.js`;
            }
        }

        // Fetch and add files to ZIP
        let index = 0;
        const total = jsFiles.size;

        for (const item of jsFiles) {
            index++;
            const isInline = typeof item === 'object' && item.inline;
            const progressPercent = 30 + Math.floor((index / total) * 60);

            try {
                if (isInline) {
                    const filename = item.filename;
                    zip.file(filename, item.content);
                    summaryLines.push(`${filename} (inline script)`);
                    downloaded++;
                    sendProgress(progressPercent, `Added inline script ${index}/${total}`);
                } else {
                    const url = item;
                    const filename = getSafeFilename(url, index);

                    sendProgress(progressPercent, `Fetching ${index}/${total}: ${filename.substring(0, 30)}...`);

                    const response = await fetch(url, {
                        method: 'GET',
                        credentials: 'include'
                    });

                    if (response.ok) {
                        const content = await response.text();
                        zip.file(filename, content);
                        summaryLines.push(`${filename} -> ${url}`);
                        downloaded++;
                    } else {
                        summaryLines.push(`FAILED: ${filename} -> ${url} (${response.status})`);
                        failed++;
                        sendLog(`Failed: ${url} (${response.status})`, 'error');
                    }
                }
            } catch (error) {
                summaryLines.push(`ERROR: ${item} (${error.message})`);
                failed++;
                sendLog(`Error: ${error.message}`, 'error');
            }

            // Small delay every 5 files
            if (index % 5 === 0) {
                await new Promise(resolve => setTimeout(resolve, 100));
            }
        }

        // Add summary file
        zip.file('_README.txt', `JavaScript Files Archive
Downloaded from: ${currentUrl}
Date: ${new Date().toISOString()}
Domain: ${window.location.hostname}
Total files: ${downloaded}
Failed: ${failed}

File List:
${summaryLines.join('\n')}
`);

        sendProgress(90, 'Generating ZIP file...');

        // Generate ZIP blob
        const zipBlob = await zip.generateAsync({
            type: 'blob',
            compression: 'DEFLATE',
            compressionOptions: { level: 6 }
        });

        sendProgress(95, 'Downloading ZIP...');

        // Download the ZIP file
        const timestamp = new Date().toISOString().replace(/[:.]/g, '-').substring(0, 19);
        const zipFilename = `${domain}_js_files_${timestamp}.zip`;

        const url = URL.createObjectURL(zipBlob);
        const a = document.createElement('a');
        a.href = url;
        a.download = zipFilename;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);

        setTimeout(() => URL.revokeObjectURL(url), 1000);

        sendProgress(100, 'Complete!');

        return {
            success: true,
            downloaded: downloaded,
            failed: failed,
            total: jsFiles.size,
            filename: zipFilename,
            size: (zipBlob.size / 1024 / 1024).toFixed(2) + ' MB'
        };

    } catch (error) {
        sendLog(`Fatal error: ${error.message}`, 'error');
        return {
            success: false,
            error: error.message
        };
    }
}

// Message listener
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
    if (request.action === 'scanJS') {
        const result = scanJavaScriptFiles();
        sendResponse(result);
        return true;
    }

    if (request.action === 'downloadJS') {
        downloadAllJavaScript().then(result => {
            sendResponse(result);
        });
        return true; // Keep message channel open for async response
    }
});

// Auto-scan on page load
window.addEventListener('load', () => {
    setTimeout(() => {
        scanJavaScriptFiles();
    }, 1000);
});

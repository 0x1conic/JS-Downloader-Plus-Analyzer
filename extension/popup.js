let currentTab = null;

async function getCurrentTab() {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    return tab;
}

function updateLog(message, type = 'info') {
    const log = document.getElementById('log');
    log.style.display = 'block';

    const item = document.createElement('div');
    item.className = `log-item log-${type}`;
    item.textContent = `${new Date().toLocaleTimeString()} - ${message}`;

    log.appendChild(item);
    log.scrollTop = log.scrollHeight;
}

function updateProgress(percent, text) {
    const progressDiv = document.getElementById('progress');
    const progressFill = document.getElementById('progressFill');
    const progressText = document.getElementById('progressText');

    progressDiv.style.display = 'block';
    progressFill.style.width = `${percent}%`;
    progressText.textContent = text;
}

async function initPopup() {
    currentTab = await getCurrentTab();

    if (!currentTab || !currentTab.url) {
        document.getElementById('currentUrl').textContent = 'Invalid page';
        document.getElementById('downloadBtn').disabled = true;
        return;
    }

    const url = new URL(currentTab.url);
    document.getElementById('currentUrl').textContent = url.hostname;

    // Send message to content script to scan for JS files
    try {
        const response = await chrome.tabs.sendMessage(currentTab.id, { action: 'scanJS' });
        document.getElementById('scriptCount').textContent = response.count || '0';
    } catch (error) {
        console.error('Error scanning:', error);
        document.getElementById('scriptCount').textContent = 'Error';
    }
}

document.getElementById('downloadBtn').addEventListener('click', async () => {
    const btn = document.getElementById('downloadBtn');
    btn.disabled = true;
    btn.textContent = '⏳ Processing...';

    updateLog('Starting JavaScript download...', 'info');

    try {
        // Inject the downloader script
        updateProgress(10, 'Injecting downloader...');

        const response = await chrome.tabs.sendMessage(currentTab.id, {
            action: 'downloadJS'
        });

        if (response.success) {
            updateProgress(100, 'Download complete!');
            updateLog(`Successfully downloaded ${response.downloaded} files`, 'success');
            updateLog(`Failed: ${response.failed} files`, response.failed > 0 ? 'error' : 'info');
            updateLog(`ZIP file: ${response.filename}`, 'success');

            btn.textContent = '✅ Download Complete';

            setTimeout(() => {
                btn.disabled = false;
                btn.textContent = '⬇️ Download All JS Files';
                document.getElementById('progress').style.display = 'none';
            }, 3000);
        } else {
            throw new Error(response.error || 'Unknown error');
        }
    } catch (error) {
        console.error('Download error:', error);
        updateLog(`Error: ${error.message}`, 'error');

        btn.disabled = false;
        btn.textContent = '❌ Download Failed - Retry';

        setTimeout(() => {
            btn.textContent = '⬇️ Download All JS Files';
        }, 3000);
    }
});

// Message listener for progress updates
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message.type === 'progress') {
        updateProgress(message.percent, message.text);
        updateLog(message.text, 'info');
    } else if (message.type === 'log') {
        updateLog(message.text, message.level || 'info');
    }
});

// Initialize when popup opens
initPopup();

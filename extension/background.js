// Background service worker

chrome.runtime.onInstalled.addListener(() => {
    console.log('JS Downloader extension installed');
});

// Handle messages from popup and content scripts
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    // Forward progress messages to popup
    if (message.type === 'progress' || message.type === 'log') {
        chrome.runtime.sendMessage(message).catch(() => {
            // Popup might be closed, ignore error
        });
    }
});

// Context menu for quick access (right-click)
chrome.runtime.onInstalled.addListener(() => {
    chrome.contextMenus.create({
        id: 'downloadJS',
        title: 'Download All JavaScript Files',
        contexts: ['page']
    });
});

chrome.contextMenus.onClicked.addListener((info, tab) => {
    if (info.menuItemId === 'downloadJS') {
        chrome.tabs.sendMessage(tab.id, { action: 'downloadJS' });
    }
});

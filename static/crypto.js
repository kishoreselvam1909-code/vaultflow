function checkSecureContext() {
    // The Web Crypto API is blocked on insecure HTTP connections (except localhost)
    if (!window.crypto || !window.crypto.subtle) {
        alert("Security Error: Decryption is blocked by the browser.\n\nReason: You are using an insecure HTTP connection.\n\nFix for Android/Chrome:\n1. Open chrome://flags\n2. Search 'Insecure origins treated as secure'\n3. Add: http://" + location.host + "\n4. Enable and Relaunch.");
        return false;
    }
    return true;
}

async function encryptAndUpload() {
    if (!checkSecureContext()) return;
    const fileInput = document.getElementById('fileInput');
    const password = document.getElementById('encryptPass').value; // Matches dashboard ID
    const file = fileInput.files[0];

    if (!file || !password) {
        alert("Please select a file and enter a password!");
        return;
    }

    try {
        // 1. Generate Key using PBKDF2
        const enc = new TextEncoder();
        const iv = window.crypto.getRandomValues(new Uint8Array(12)); // AES-GCM IV
        const keyMaterial = await window.crypto.subtle.importKey(
            "raw", enc.encode(password), "PBKDF2", false, ["deriveKey"]
        );
        const key = await window.crypto.subtle.deriveKey(
            { name: "PBKDF2", salt: enc.encode("unique-vault-salt"), iterations: 1000, hash: "SHA-256" },
            keyMaterial, { name: "AES-GCM", length: 256 }, false, ["encrypt"]
        );

        // 2. Encrypt the file content
        const content = await file.arrayBuffer();
        const encrypted = await window.crypto.subtle.encrypt({ name: "AES-GCM", iv: iv }, key, content);

        // 3. Prepare data for the '/upload' route in app.py
        const blob = new Blob([iv, encrypted]);
        const formData = new FormData();
        formData.append('file', blob, file.name);

        const response = await fetch('/upload', { 
            method: 'POST', 
            body: formData 
        });

        if (response.ok) {
            await saveLog(`Uploaded: ${file.name}`);
            alert("File encrypted and uploaded successfully!");
            loadFiles(); // Instantly update the list without reloading page
            fileInput.value = ''; // Clear file input
            document.getElementById('encryptPass').value = ''; // Clear password
        } else {
            const errData = await response.json().catch(() => ({}));
            const errMsg = errData.message || "Server Error";
            await saveLog(`Upload Failed: ${file.name} - ${errMsg}`);
            alert(`Upload failed: ${errMsg}`);
        }
    } catch (err) {
        await saveLog(`Encryption Error: ${err.message}`);
        console.error(err);
        alert("Encryption failed. Check F12 console.");
    }
}

async function loadFiles() {
    const res = await fetch('/files'); // Calls get_file_list in app.py
    const files = await res.json();
    const list = document.getElementById('fileList');
    if (!list) return;
    
    // Switch to List Layout (Vertical Rows)
    list.className = "flex flex-col gap-4";

    list.innerHTML = files.map(fileObj => {
        const safeFile = fileObj.name.replace(/'/g, "\\'");
        
        // Thumbnail Box Content
        // Display uppercase extension as a badge inside the box
        const thumbContent = `<span class="font-bold text-indigo-400 text-xs tracking-wider">${fileObj.file_type}</span>`;

        return `
            <div class="group relative bg-white/5 backdrop-blur-2xl border border-white/10 p-4 rounded-2xl shadow-lg hover:shadow-[0_0_30px_rgba(99,102,241,0.25)] hover:border-indigo-500/50 hover:bg-white/10 transition-all duration-300 flex items-center gap-4">
                
                <!-- Left: Thumbnail Box -->
                <div class="w-14 h-14 rounded-xl bg-[#0f172a] border border-slate-700 flex items-center justify-center shrink-0 shadow-inner group-hover:border-indigo-500/30 transition-colors">
                    ${thumbContent}
                </div>

                <!-- Middle: Info -->
                <div class="min-w-0 flex-1 flex flex-col justify-center">
                    <h3 class="font-bold text-slate-100 text-sm truncate leading-tight group-hover:text-indigo-300 transition-colors" title="${fileObj.name}">${fileObj.name}</h3>
                    <div class="flex items-center gap-2 mt-1">
                        <span class="text-[10px] text-slate-500 font-mono">AES-256</span>
                        <span class="text-[10px] text-slate-600">•</span>
                        <span class="text-[10px] text-slate-400 font-mono">${fileObj.upload_date}</span>
                    </div>
                </div>

                <!-- Right: Buttons -->
                <div class="flex items-center gap-3 ml-auto pl-4 border-l border-white/10">
                    <button onclick="downloadAndDecrypt('${safeFile}')" class="bg-cyan-500/10 hover:bg-cyan-500/20 border border-cyan-500/30 text-cyan-300 px-4 py-2 rounded-lg text-xs font-bold transition-all duration-300 hover:shadow-[0_0_15px_rgba(34,211,238,0.3)] backdrop-blur-md">Download</button>
                    <button onclick="deleteFile('${safeFile}')" class="bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/30 text-rose-300 px-4 py-2 rounded-lg text-xs font-bold transition-all duration-300 hover:shadow-[0_0_15px_rgba(244,63,94,0.3)] backdrop-blur-md">Delete</button>
                </div>
            </div>`;
    }).join('');
}

async function deleteFile(filename) {
    if(!confirm("Delete this file?")) return;
    const res = await fetch(`/delete/${filename}`, { method: 'DELETE' });
    if(res.ok) {
        await saveLog(`Deleted: ${filename}`);
        loadFiles();
    }
}

async function downloadAndDecrypt(filename) {
    if (!checkSecureContext()) return;
    try {
        const res = await fetch(`/download/${encodeURIComponent(filename)}`);
        if (!res.ok) {
            alert('Failed to download file from server.');
            return;
        }

        const blob = await res.blob();
        const arrayBuf = await blob.arrayBuffer();

        // IV is first 12 bytes, rest is ciphertext
        const iv = new Uint8Array(arrayBuf.slice(0, 12));
        const ciphertext = arrayBuf.slice(12);

        const password = prompt('Enter password to decrypt this file:');
        if (!password) return;

        const enc = new TextEncoder();
        const keyMaterial = await window.crypto.subtle.importKey(
            'raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']
        );
        const key = await window.crypto.subtle.deriveKey(
            { name: 'PBKDF2', salt: enc.encode('unique-vault-salt'), iterations: 1000, hash: 'SHA-256' },
            keyMaterial, { name: 'AES-GCM', length: 256 }, false, ['decrypt']
        );

        const decrypted = await window.crypto.subtle.decrypt({ name: 'AES-GCM', iv: iv }, key, ciphertext);
        await saveLog(`Decrypted: ${filename}`);

        const outBlob = new Blob([decrypted]);
        const a = document.createElement('a');
        a.href = URL.createObjectURL(outBlob);
        a.download = filename; // preserve original filename
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(a.href);

    } catch (err) {
        await saveLog(`Decryption Failed: ${filename}`);
        console.error(err);
        alert(`Decryption failed: ${err.message}\n\nCheck if you are using the correct password.`);
    }
}

async function showLogs() {
    try {
        const res = await fetch('/logs');
        const logs = res.ok ? await res.json() : [];
        
        const overlay = document.createElement('div');
        overlay.id = 'history-overlay';
        overlay.style.cssText = "position:fixed; top:0; left:0; width:100%; height:100%; background:rgba(11,15,26,0.95); z-index:9999; display:flex; justify-content:center; align-items:center;";
        
        const content = `
            <div class="bg-slate-900/80 backdrop-blur-2xl p-6 rounded-2xl border border-white/10 w-full max-w-lg max-h-[80vh] flex flex-col shadow-2xl mx-4 relative">
                <div class="flex justify-between items-center mb-6">
                    <h2 class="text-xl font-bold text-slate-100">Activity Log</h2>
                    <button onclick="document.getElementById('history-overlay').remove()" class="text-slate-400 hover:text-white transition">✕</button>
                </div>
                <div class="overflow-y-auto space-y-3 pr-2">
                    ${logs.length ? logs.map(l => `<div class="p-3 bg-white/5 rounded-lg border border-white/5 hover:bg-white/10 transition"><div class="text-xs text-indigo-300 font-mono mb-1">${l.timestamp || new Date().toLocaleString()}</div><div class="text-slate-300 text-sm">${l.action || JSON.stringify(l)}</div></div>`).join('') : '<div class="text-slate-500 text-center">No logs found.</div>'}
                </div>
            </div>`;
            
        overlay.innerHTML = content;
        document.body.appendChild(overlay);
    } catch (e) {
        alert("Error loading logs: " + e.message);
    }
}

async function saveLog(action) {
    try {
        await fetch('/log', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ action })
        });
    } catch (e) { console.error("Logging failed", e); }
}

function injectHistoryBtn() {
    if (document.getElementById('history-btn')) return;
    const btn = document.createElement('button');
    btn.id = 'history-btn';
    btn.innerText = "History";
    btn.onclick = showLogs;
    
    const logoutBtn = Array.from(document.querySelectorAll('a, button')).find(el => 
        el.innerText.trim().toLowerCase() === 'log out' || el.innerText.trim().toLowerCase() === 'logout'
    );

    if (logoutBtn && logoutBtn.parentNode) {
        btn.className = "bg-white/5 hover:bg-white/10 text-slate-200 border border-white/10 px-4 py-2 rounded-lg text-sm font-bold shadow-lg hover:shadow-[0_0_20px_rgba(99,102,241,0.4)] hover:border-indigo-500/50 backdrop-blur-md transition-all duration-300 ml-3 flex items-center";
        logoutBtn.parentNode.insertBefore(btn, logoutBtn.nextSibling);
    } else {
        btn.className = "fixed top-4 right-24 bg-white/5 hover:bg-white/10 text-slate-200 border border-white/10 px-4 py-2 rounded-lg text-sm font-bold shadow-lg hover:shadow-[0_0_20px_rgba(99,102,241,0.4)] hover:border-indigo-500/50 backdrop-blur-md transition-all duration-300 z-50 flex items-center";
        document.body.appendChild(btn);
    }
}

function styleStaticElements() {
    // Finds the upload button (assuming it's the primary button in the main section)
    const buttons = document.querySelectorAll('button');
    buttons.forEach(btn => {
        const text = btn.innerText.toLowerCase();
        if (text.includes('upload') || text.includes('encrypt')) {
            btn.className = "w-full bg-indigo-500/20 hover:bg-indigo-500/30 border border-indigo-500/50 text-indigo-100 py-3 rounded-xl font-bold shadow-[0_0_15px_rgba(99,102,241,0.2)] hover:shadow-[0_0_25px_rgba(99,102,241,0.5)] backdrop-blur-md transition-all duration-300 mt-4";
        }
    });
}

function injectPasswordToggle() {
    const passInput = document.getElementById('encryptPass');
    // Check if input exists and hasn't been wrapped yet
    if (!passInput || passInput.parentNode.querySelector('.fa-eye')) return;

    // Create wrapper for relative positioning
    const wrapper = document.createElement('div');
    wrapper.className = "relative w-full";
    
    // Insert wrapper and move input inside
    passInput.parentNode.insertBefore(wrapper, passInput);
    wrapper.appendChild(passInput);
    passInput.classList.add('pr-10'); // Add padding so text doesn't hit icon

    // Create Eye Icon
    const icon = document.createElement('i');
    icon.style.color = '#ffffff'; // Force solid white color
    icon.className = "fa-regular fa-eye absolute right-4 top-1/2 -translate-y-1/2 text-white cursor-pointer hover:opacity-80 hover:shadow-[0_0_10px_rgba(255,255,255,0.4)] rounded-full transition-all z-50";
    
    icon.onclick = function() {
        const isPass = passInput.type === 'password';
        passInput.type = isPass ? 'text' : 'password';
        this.className = `fa-regular ${isPass ? 'fa-eye-slash' : 'fa-eye'} absolute right-4 top-1/2 -translate-y-1/2 text-white cursor-pointer hover:opacity-80 hover:shadow-[0_0_10px_rgba(255,255,255,0.4)] rounded-full transition-all z-50`;
        this.style.color = '#ffffff'; // Ensure color persists on toggle
    };
    wrapper.appendChild(icon);
}

function init() {
    injectHistoryBtn();
    styleStaticElements();
    injectPasswordToggle();
    if(document.getElementById('fileList')) loadFiles();
}

if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
} else {
    init();
}

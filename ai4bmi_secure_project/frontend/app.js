// JavaScript pour AI4BMI Secure

const API_BASE_URL = 'http://127.0.0.1:8001';

// Stockage du token
let authToken = localStorage.getItem('auth_token');
let currentUser = localStorage.getItem('current_user');
let currentRole = localStorage.getItem('current_role');

// Éléments du DOM
const loginSection = document.getElementById('login-section');
const predictionSection = document.getElementById('prediction-section');
const historySection = document.getElementById('history-section');
const loginForm = document.getElementById('login-form');
const predictionForm = document.getElementById('prediction-form');
const logoutBtn = document.getElementById('logout-btn');
const currentUserSpan = document.getElementById('current-user');
const securitySection = document.getElementById('security-section');
const btnRefreshLogs = document.getElementById('btn-refresh-logs');
const btnExportLogs = document.getElementById('btn-export-logs');
const btnSimulateBruteforce = document.getElementById('btn-simulate-bruteforce');
const btnSimulateExtraction = document.getElementById('btn-simulate-extraction');
const btnSimulatePoison = document.getElementById('btn-simulate-poison');
const securityDashboardDiv = document.getElementById('security-dashboard');
const securityLogsDiv = document.getElementById('security-logs');
const securityAlertsDiv = document.getElementById('security-alerts');
const securityInstructionsDiv = document.getElementById('security-instructions');

// Messages
const loginError = document.getElementById('login-error');
const loginSuccess = document.getElementById('login-success');
const predictionError = document.getElementById('prediction-error');
const predictionResult = document.getElementById('prediction-result');

// Historique des prédictions
let predictionHistory = [];

// Initialisation

document.addEventListener('DOMContentLoaded', () => {
    setupEventListeners();
    // Vérifie la validité du token (structure JWT minimale)
    if (authToken && currentUser && currentRole && isValidJwt(authToken)) {
        showMainUI();
    } else {
        // Nettoie le localStorage si token invalide
        localStorage.removeItem('auth_token');
        localStorage.removeItem('current_user');
        localStorage.removeItem('current_role');
        authToken = null;
        currentUser = null;
        currentRole = null;
        showLoginUI();
    }
});

function isValidJwt(token) {
    if (!token || typeof token !== 'string') return false;
    const parts = token.split('.');
    return parts.length === 3 && parts[1].length > 0;
}

function setupEventListeners() {
    // Login
    loginForm.addEventListener('submit', handleLogin);
    // Logout
    logoutBtn.addEventListener('click', handleLogout);
    // Prédiction
    predictionForm.addEventListener('submit', handlePrediction);
    if (btnRefreshLogs) btnRefreshLogs.addEventListener('click', loadSecurityLogs);
    if (btnExportLogs) btnExportLogs.addEventListener('click', exportSecurityLogsCSV);
    if (btnSimulateBruteforce) btnSimulateBruteforce.addEventListener('click', simulateBruteforce);
    if (btnSimulateExtraction) btnSimulateExtraction.addEventListener('click', simulateExtraction);
    if (btnSimulatePoison) btnSimulatePoison.addEventListener('click', simulatePoisonAttack);
}

function showLoginUI() {
    loginSection.classList.remove('hidden');
    predictionSection.classList.add('hidden');
    historySection.classList.add('hidden');
    if (securitySection) securitySection.classList.add('hidden');
}

function showMainUI() {
    loginSection.classList.add('hidden');
    predictionSection.classList.remove('hidden');
    historySection.classList.remove('hidden');
    currentUserSpan.textContent = currentUser;
    if (currentRole === 'admin' && securitySection) {
        securitySection.classList.remove('hidden');
        loadSecurityLogs();
        loadSecurityDashboard();
        showSecurityInstructions();
    } else if (securitySection) {
        securitySection.classList.add('hidden');
    }
    renderHistory();
}
// Exporter les logs de sécurité au format CSV
async function exportSecurityLogsCSV() {
    if (!authToken) return;
    try {
        const resp = await fetch(`${API_BASE_URL}/security/logs/csv`, {
            headers: { 'Authorization': `Bearer ${authToken}` }
        });
        if (!resp.ok) {
            alert('Erreur lors de l’export CSV');
            return;
        }
        const blob = await resp.blob();
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = 'security_logs.csv';
        document.body.appendChild(a);
        a.click();
        a.remove();
        window.URL.revokeObjectURL(url);
    } catch (e) {
        alert('Erreur lors de l’export CSV');
    }
}
}

// Gestion du login
async function handleLogin(e) {
    e.preventDefault();
    const username = document.getElementById('username').value;
    const password = document.getElementById('password').value;
    hideMessages();
    const submitBtn = loginForm.querySelector('button[type="submit"]');
    submitBtn.disabled = true;
    try {
        if (!username || !password) {
            showLoginError('Veuillez remplir tous les champs.');
            submitBtn.disabled = false;
            return;
        }
        const response = await fetch(`${API_BASE_URL}/login/json`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ username: username, password: password })
        });
        if (!response.ok) {
            const err = await response.json();
            showLoginError(err.detail || 'Erreur de connexion');
            submitBtn.disabled = false;
            return;
        }
        const data = await response.json();
        authToken = data.access_token;
        currentUser = username;
        // Décoder le rôle depuis le token JWT (base64url safe)
        function decodeJwtPayload(token) {
            let base64Url = token.split('.')[1];
            let base64 = base64Url.replace(/-/g, '+').replace(/_/g, '/');
            while (base64.length % 4) base64 += '=';
            try {
                return JSON.parse(atob(base64));
            } catch (e) {
                return {};
            }
        }
        const payload = decodeJwtPayload(data.access_token);
        currentRole = payload.role || 'user';
        localStorage.setItem('auth_token', authToken);
        localStorage.setItem('current_user', currentUser);
        localStorage.setItem('current_role', currentRole);
        showLoginSuccess('Connexion réussie!');
        // Rafraîchir l'état utilisateur depuis le localStorage après login
        authToken = localStorage.getItem('auth_token');
        currentUser = localStorage.getItem('current_user');
        currentRole = localStorage.getItem('current_role');
        showMainUI();
    } catch (error) {
        showLoginError(error.message);
    } finally {
        submitBtn.disabled = false;
    }
}

// Gestion du logout
function handleLogout() {
    authToken = null;
    currentUser = null;
    currentRole = null;
    localStorage.removeItem('auth_token');
    localStorage.removeItem('current_user');
    localStorage.removeItem('current_role');
    loginForm.reset();
    predictionForm.reset();
    hideResult();
    showLoginUI();
}

// Gestion de la prédiction
async function handlePrediction(e) {
    e.preventDefault();
    const temp = parseFloat(document.getElementById('temp').value);
    const vib = parseFloat(document.getElementById('vib').value);
    const curr = parseFloat(document.getElementById('curr').value);
    hideMessages();
    const submitBtn = predictionForm.querySelector('button[type="submit"]');
    submitBtn.disabled = true;
    try {
        if (isNaN(temp) || isNaN(vib) || isNaN(curr)) {
            showPredictionError('Veuillez remplir tous les champs de mesure.');
            submitBtn.disabled = false;
            return;
        }
        const response = await fetch(`${API_BASE_URL}/predict/json`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${authToken}`
            },
            body: JSON.stringify({ temp: temp, vib: vib, curr: curr })
        });
        const data = await response.json();
        if (!response.ok) {
            showPredictionError(data.detail || 'Erreur de prédiction');
            submitBtn.disabled = false;
            return;
        }
        showPredictionResult(data.prediction);
        addToHistory({ temp, vib, curr, prediction: data.prediction });
    } catch (error) {
        showPredictionError(error.message);
    } finally {
        submitBtn.disabled = false;
    }
}

// Dashboard synthétique sécurité
async function loadSecurityDashboard() {
    if (!authToken || !securityDashboardDiv) return;
    try {
        const resp = await fetch(`${API_BASE_URL}/security/logs`, {
            headers: { 'Authorization': `Bearer ${authToken}` }
        });
        if (!resp.ok) return;
        const logs = await resp.json();
        let loginOk = 0, loginFail = 0, brute = 0, extraction = 0, poison = 0, rate = 0, forbidden = 0;
        logs.forEach(e => {
            if (e.event === 'login_success') loginOk++;
            if (e.event === 'login_failed') loginFail++;
            if (e.event === 'bruteforce') brute++;
            if (e.event === 'extraction') extraction++;
            if (e.event === 'poison') poison++;
            if (e.event === 'rate_limit') rate++;
            if (e.event === 'forbidden') forbidden++;
        });
        securityDashboardDiv.innerHTML = `
            <div style="display:flex;gap:18px;flex-wrap:wrap;">
                <div style="background:#e3f2fd;padding:10px 18px;border-radius:8px;min-width:160px;">
                    <b>Connexions réussies</b><br><span style="font-size:1.3em;">${loginOk}</span>
                </div>
                <div style="background:#ffebee;padding:10px 18px;border-radius:8px;min-width:160px;">
                    <b>Connexions échouées</b><br><span style="font-size:1.3em;">${loginFail}</span>
                </div>
                <div style="background:#fff3e0;padding:10px 18px;border-radius:8px;min-width:160px;">
                    <b>Brute force détectés</b><br><span style="font-size:1.3em;">${brute}</span>
                </div>
                <div style="background:#f3e5f5;padding:10px 18px;border-radius:8px;min-width:160px;">
                    <b>Extraction détectées</b><br><span style="font-size:1.3em;">${extraction}</span>
                </div>
                <div style="background:#e8f5e9;padding:10px 18px;border-radius:8px;min-width:160px;">
                    <b>Empoisonnement IA</b><br><span style="font-size:1.3em;">${poison}</span>
                </div>
                <div style="background:#fffde7;padding:10px 18px;border-radius:8px;min-width:160px;">
                    <b>Blocages (rate limit)</b><br><span style="font-size:1.3em;">${rate}</span>
                </div>
                <div style="background:#eceff1;padding:10px 18px;border-radius:8px;min-width:160px;">
                    <b>Accès refusés</b><br><span style="font-size:1.3em;">${forbidden}</span>
                </div>
            </div>
        `;
    } catch (e) {
        securityDashboardDiv.innerHTML = '<span style="color:red">Erreur dashboard sécurité</span>';
    }
}

// Explications pour chaque fonctionnalité admin
function showSecurityInstructions() {
    if (!securityInstructionsDiv) return;
    securityInstructionsDiv.innerHTML = `
        <h4>Fonctionnalités de sécurité disponibles :</h4>
        <ul style="margin-left:18px;">
            <li><b>Logs sécurité</b> : Affiche tous les événements de sécurité récents (connexions, attaques, blocages...)</li>
            <li><b>Exporter logs (CSV)</b> : Télécharge tous les logs sécurité au format CSV</li>
            <li><b>Simuler brute force</b> : Génère des tentatives de connexion échouées pour tester la détection</li>
            <li><b>Simuler extraction</b> : Simule un flood de requêtes pour tester la limitation</li>
            <li><b>Simuler attaque empoisonnement</b> : Ajoute des événements d’empoisonnement IA dans les logs</li>
            <li><b>Dashboard synthétique</b> : Statistiques visuelles sur les attaques et la sécurité</li>
            <li><b>Alertes visuelles</b> : Affiche les alertes critiques en temps réel</li>
        </ul>
        <div style="margin-top:10px;font-size:0.97em;color:#666;">Toutes ces fonctionnalités sont réservées à l’administrateur.</div>
    `;
}

// Charger les logs de sécurité
async function loadSecurityLogs() {
    if (!authToken) return;
    securityLogsDiv.innerHTML = '<em>Chargement...</em>';
    try {
        const resp = await fetch(`${API_BASE_URL}/security/logs`, {
            headers: { 'Authorization': `Bearer ${authToken}` }
        });
        if (!resp.ok) {
            securityLogsDiv.innerHTML = '<span style="color:red">Erreur chargement logs</span>';
            return;
        }
        const logs = await resp.json();
        if (!logs.length) {
            securityLogsDiv.innerHTML = '<em>Aucun événement de sécurité récent.</em>';
            return;
        }
        securityLogsDiv.innerHTML = logs.map(e =>
            `<div style="border-bottom:1px solid #eee;padding:6px 0;">
                <b>${e.event}</b> | Utilisateur: <b>${e.username||'-'}</b> | IP: ${e.ip||'-'} | <span style="color:#888">${new Date(e.ts*1000).toLocaleString()}</span>
            </div>`
        ).join('');
        // Alertes visuelles
        const alert = logs.find(e => e.event === 'login_failed');
        if (alert) {
            securityAlertsDiv.innerHTML = '<div style="color:#b71c1c;font-weight:bold;">Alerte : Tentative de connexion échouée détectée !</div>';
        } else {
            securityAlertsDiv.innerHTML = '';
        }
    } catch (e) {
        securityLogsDiv.innerHTML = '<span style="color:red">Erreur chargement logs</span>';
    }
}

// Simuler brute force
async function simulateBruteforce() {
    securityAlertsDiv.innerHTML = '<em>Simulation brute force en cours...</em>';
    for (let i = 0; i < 5; i++) {
        await fetch(`${API_BASE_URL}/login/json`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: 'admin', password: 'wrongpass' })
        });
    }
    loadSecurityLogs();
}

// Simuler extraction (flood)
async function simulateExtraction() {
    securityAlertsDiv.innerHTML = '<em>Simulation extraction en cours...</em>';
    for (let i = 0; i < 25; i++) {
        await fetch(`${API_BASE_URL}/predict/json`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${authToken}`
            },
            body: JSON.stringify({ temp: 25, vib: 10, curr: 5 })
        });
    }
    loadSecurityLogs();
}

// Fonctions d'affichage des messages
function showLoginError(message) {
    loginError.textContent = message;
    loginError.style.display = 'block';
    loginError.style.visibility = 'visible';
    loginError.style.opacity = 1;
    loginSuccess.style.display = 'none';
    loginSuccess.style.visibility = 'hidden';
    loginSuccess.style.opacity = 0;
    console.error('Erreur de connexion:', message);
}
function showLoginSuccess(message) {
    loginSuccess.textContent = message;
    loginSuccess.style.display = 'block';
    loginSuccess.style.visibility = 'visible';
    loginSuccess.style.opacity = 1;
    loginError.style.display = 'none';
    loginError.style.visibility = 'hidden';
    loginError.style.opacity = 0;
}
function showPredictionError(message) {
    predictionError.textContent = message;
    predictionError.style.display = 'block';
    predictionResult.style.display = 'none';
}
function showPredictionResult(prediction) {
    predictionResult.innerHTML = `
        <h3>Résultat de la prédiction</h3>
        <div class="prediction-value">${prediction}</div>
    `;
    predictionResult.style.display = 'block';
    predictionError.style.display = 'none';
}
function hideResult() {
    predictionResult.style.display = 'none';
    predictionError.style.display = 'none';
}
function hideMessages() {
    loginError.style.display = 'none';
    loginSuccess.style.display = 'none';
    predictionError.style.display = 'none';
}
// Gestion de l'historique
function addToHistory(entry) {
    entry.timestamp = new Date().toLocaleString();
    predictionHistory.unshift(entry);
    if (predictionHistory.length > 10) {
        predictionHistory.pop();
    }
    renderHistory();
}
function renderHistory() {
    const historyList = document.getElementById('history-list');
    if (predictionHistory.length === 0) {
        historyList.innerHTML = '<div>Aucune prédiction récente.</div>';
        return;
    }
    historyList.innerHTML = predictionHistory.map(item => `
        <div class="history-item">
            <div class="timestamp">${item.timestamp}</div>
            <div class="data">Temp: ${item.temp}, Vib: ${item.vib}, Courant: ${item.curr}</div>
            <div class="prediction">Prédiction: ${item.prediction}</div>
        </div>
    `).join('');
}

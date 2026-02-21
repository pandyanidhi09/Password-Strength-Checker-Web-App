/**
 * Password Strength Checker - JavaScript
 * A complete solution for checking password strength
 * Uses Have I Been Pwned API with k-Anonymity model
 */

// ========================================
// DOM Elements Selection
// ========================================
const elements = {
    // Password Input
    passwordInput: document.getElementById('password'),
    togglePassword: document.getElementById('togglePassword'),
    
    // Strength Meter
    strengthBar: document.getElementById('strengthBar'),
    strengthPercentage: document.getElementById('strengthPercentage'),
    strengthLabel: document.getElementById('strengthLabel'),
    
    // Requirements
    reqLength: document.getElementById('reqLength'),
    reqUppercase: document.getElementById('reqUppercase'),
    reqLowercase: document.getElementById('reqLowercase'),
    reqNumber: document.getElementById('reqNumber'),
    reqSpecial: document.getElementById('reqSpecial'),
    reqNoPattern: document.getElementById('reqNoPattern'),
    
    // Suggestions
    suggestionsList: document.getElementById('suggestionsList'),
    
    // Generated Password
    generatedPassword: document.getElementById('generatedPassword'),
    generatePassword: document.getElementById('generatePassword'),
    copyPassword: document.getElementById('copyPassword'),
    copyMessage: document.getElementById('copyMessage'),
    
    // Breach Check
    breachCheckBtn: document.getElementById('breachCheckBtn'),
    breachResult: document.getElementById('breachResult'),
    
    // Theme Toggle
    themeToggle: document.getElementById('themeToggle'),
    toggleIcon: document.querySelector('.toggle-icon')
};

// ========================================
// Common Weak Patterns
// ========================================
const weakPatterns = [
    // Sequential numbers
    '12345', '123456', '1234567', '12345678', '123456789', '1234567890',
    // Keyboard patterns
    'qwerty', 'qwertyuiop', 'asdfgh', 'asdfghjkl', 'zxcvbn', 'zxcvbnm',
    'qazwsx', 'qweasd', '1qaz2wsx',
    // Common passwords
    'password', 'password1', 'password12', 'password123',
    'admin', 'administrator', 'root', 'superuser',
    'user', 'username', 'login', 'welcome',
    'letmein', 'abc123', 'monkey', 'master',
    'dragon', '111111', '666666', '888888',
    '000000', '654321', '012345',
    // Common words
    'hello', 'love', 'trust', 'google', 'facebook',
    'football', 'baseball', 'basketball', 'soccer',
    // Repeat patterns
    'aaaaaa', 'bbbbbb', '111111', 'aaaaaa', '888888'
];

// ========================================
// State Management
// ========================================
let state = {
    password: '',
    strength: 0,
    strengthLevel: 'none', // none, weak, medium, strong
    isDarkMode: false
};

// ========================================
// Utility Functions
// ========================================

/**
 * Check if password contains a pattern
 */
function containsPattern(password, pattern) {
    return password.toLowerCase().includes(pattern.toLowerCase());
}

/**
 * Check for repeated characters (3 or more)
 */
function hasRepeatedChars(password) {
    return /(.)\1\1/.test(password);
}

/**
 * Check for sequential characters
 */
function hasSequentialChars(password) {
    const sequences = [
        'abcdefghijklmnopqrstuvwxyz',
        'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
        '0123456789',
        'qwertyuiop',
        'asdfghjkl',
        'zxcvbnm'
    ];
    
    const lowerPassword = password.toLowerCase();
    
    for (const seq of sequences) {
        for (let i = 0; i < seq.length - 2; i++) {
            const substr = seq.substring(i, i + 3);
            if (lowerPassword.includes(substr)) {
                return true;
            }
        }
    }
    
    return false;
}

/**
 * Check for common patterns
 */
function hasCommonPatterns(password) {
    const lowerPassword = password.toLowerCase();
    
    // Check weak patterns
    for (const pattern of weakPatterns) {
        if (containsPattern(lowerPassword, pattern)) {
            return true;
        }
    }
    
    // Check repeated characters
    if (hasRepeatedChars(password)) {
        return true;
    }
    
    // Check sequential characters
    if (hasSequentialChars(password)) {
        return true;
    }
    
    return false;
}

// ========================================
// Password Strength Calculation
// ========================================

/**
 * Calculate password strength score (0-100)
 */
function calculateStrength(password) {
    if (!password) return 0;
    
    let score = 0;
    const checks = {
        length: password.length >= 8,
        hasUppercase: /[A-Z]/.test(password),
        hasLowercase: /[a-z]/.test(password),
        hasNumber: /[0-9]/.test(password),
        hasSpecial: /[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?]/.test(password),
        noCommonPatterns: !hasCommonPatterns(password)
    };
    
    // Base score from length
    if (password.length >= 8) score += 10;
    if (password.length >= 12) score += 10;
    if (password.length >= 16) score += 10;
    if (password.length >= 20) score += 10;
    
    // Character variety
    if (checks.hasUppercase) score += 15;
    if (checks.hasLowercase) score += 15;
    if (checks.hasNumber) score += 15;
    if (checks.hasSpecial) score += 20;
    
    // Penalty for common patterns
    if (!checks.noCommonPatterns) {
        score = Math.max(0, score - 30);
    }
    
    // Bonus for mixed characters
    const varietyCount = [checks.hasUppercase, checks.hasLowercase, checks.hasNumber, checks.hasSpecial]
        .filter(Boolean).length;
    if (varietyCount >= 3) score += 5;
    if (varietyCount === 4) score += 10;
    
    // Cap at 100
    return Math.min(100, score);
}

/**
 * Determine strength level based on score
 */
function getStrengthLevel(score) {
    if (score === 0) return 'none';
    if (score < 40) return 'weak';
    if (score < 70) return 'medium';
    return 'strong';
}

// ========================================
// UI Update Functions
// ========================================

/**
 * Update the strength meter display
 */
function updateStrengthMeter() {
    const { strength, strengthLevel } = state;
    
    // Update percentage
    elements.strengthPercentage.textContent = `${strength}%`;
    elements.strengthPercentage.style.color = getStrengthColor(strengthLevel);
    
    // Update progress bar
    elements.strengthBar.style.width = `${strength}%`;
    elements.strengthBar.className = 'strength-bar ' + strengthLevel;
    
    // Update label
    const labelText = elements.strengthLabel.querySelector('.label-text');
    labelText.textContent = getStrengthLabelText(strengthLevel);
    labelText.className = 'label-text ' + strengthLevel;
}

/**
 * Get color for strength level
 */
function getStrengthColor(level) {
    switch (level) {
        case 'weak': return 'var(--strength-weak)';
        case 'medium': return 'var(--strength-medium)';
        case 'strong': return 'var(--strength-strong)';
        default: return 'var(--text-muted)';
    }
}

/**
 * Get text for strength level
 */
function getStrengthLabelText(level) {
    switch (level) {
        case 'weak': return '⚠️ Weak';
        case 'medium': return '⚡ Medium';
        case 'strong': return '✅ Strong';
        default: return 'Enter a password';
    }
}

/**
 * Update requirement indicators
 */
function updateRequirements() {
    const password = state.password;
    
    // Length check
    const hasLength = password.length >= 8;
    updateRequirement(elements.reqLength, hasLength);
    
    // Uppercase check
    const hasUppercase = /[A-Z]/.test(password);
    updateRequirement(elements.reqUppercase, hasUppercase);
    
    // Lowercase check
    const hasLowercase = /[a-z]/.test(password);
    updateRequirement(elements.reqLowercase, hasLowercase);
    
    // Number check
    const hasNumber = /[0-9]/.test(password);
    updateRequirement(elements.reqNumber, hasNumber);
    
    // Special character check
    const hasSpecial = /[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?]/.test(password);
    updateRequirement(elements.reqSpecial, hasSpecial);
    
    // No common patterns
    const noPatterns = !hasCommonPatterns(password);
    updateRequirement(elements.reqNoPattern, noPatterns);
}

/**
 * Update a single requirement indicator
 */
function updateRequirement(element, isMet) {
    const icon = element.querySelector('.requirement-icon');
    icon.textContent = isMet ? '✅' : '❌';
    element.className = isMet ? 'requirement met' : 'requirement unmet';
}

// ========================================
// Suggestions Generation
// ========================================

/**
 * Generate improvement suggestions
 */
function generateSuggestions() {
    const password = state.password;
    const suggestions = [];
    
    if (!password) {
        suggestions.push('Enter a password to get suggestions');
        renderSuggestions(suggestions);
        return;
    }
    
    if (password.length < 8) {
        suggestions.push('Increase password length to at least 8 characters');
    } else if (password.length < 12) {
        suggestions.push('Consider using 12+ characters for better security');
    }
    
    if (!/[A-Z]/.test(password)) {
        suggestions.push('Add uppercase letters (A-Z)');
    }
    
    if (!/[a-z]/.test(password)) {
        suggestions.push('Add lowercase letters (a-z)');
    }
    
    if (!/[0-9]/.test(password)) {
        suggestions.push('Add numbers (0-9)');
    }
    
    if (!/[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?]/.test(password)) {
        suggestions.push('Add special characters (!@#$%^&*)');
    }
    
    if (hasRepeatedChars(password)) {
        suggestions.push('Avoid repeating characters');
    }
    
    if (hasSequentialChars(password)) {
        suggestions.push('Avoid sequential characters (abc, 123)');
    }
    
    // Check for common patterns
    for (const pattern of weakPatterns) {
        if (containsPattern(password.toLowerCase(), pattern)) {
            suggestions.push(`Avoid common pattern: "${pattern}"`);
            break;
        }
    }
    
    // Add positive feedback if password is good
    if (suggestions.length === 0 && state.strengthLevel === 'strong') {
        suggestions.push('🎉 Great password! Very secure.');
    } else if (suggestions.length === 0) {
        suggestions.push('Your password looks good. Add more variety for extra security.');
    }
    
    renderSuggestions(suggestions);
}

/**
 * Render suggestions to the DOM
 */
function renderSuggestions(suggestions) {
    elements.suggestionsList.innerHTML = suggestions
        .map(suggestion => `<li>${suggestion}</li>`)
        .join('');
}

// ========================================
// Random Password Generator
// ========================================

/**
 * Generate a random strong password
 */
function generateRandomPassword() {
    const length = 16;
    const uppercase = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    const lowercase = 'abcdefghijklmnopqrstuvwxyz';
    const numbers = '0123456789';
    const special = '!@#$%^&*()_+-=[]{}|;:,.<>?';
    
    const allChars = uppercase + lowercase + numbers + special;
    
    let password = '';
    
    // Ensure at least one of each type
    password += uppercase[Math.floor(Math.random() * uppercase.length)];
    password += lowercase[Math.floor(Math.random() * lowercase.length)];
    password += numbers[Math.floor(Math.random() * numbers.length)];
    password += special[Math.floor(Math.random() * special.length)];
    
    // Fill the rest randomly
    for (let i = password.length; i < length; i++) {
        password += allChars[Math.floor(Math.random() * allChars.length)];
    }
    
    // Shuffle the password
    password = password.split('').sort(() => Math.random() - 0.5).join('');
    
    return password;
}

// ========================================
// Copy to Clipboard
// ========================================

/**
 * Copy text to clipboard
 */
async function copyToClipboard(text) {
    try {
        await navigator.clipboard.writeText(text);
        showCopyMessage();
        return true;
    } catch (err) {
        console.error('Failed to copy:', err);
        // Fallback for older browsers
        const textArea = document.createElement('textarea');
        textArea.value = text;
        document.body.appendChild(textArea);
        textArea.select();
        document.execCommand('copy');
        document.body.removeChild(textArea);
        showCopyMessage();
        return true;
    }
}

/**
 * Show copy success message
 */
function showCopyMessage() {
    elements.copyMessage.classList.add('show');
    setTimeout(() => {
        elements.copyMessage.classList.remove('show');
    }, 2000);
}

// ========================================
// Have I Been Pwned API Integration
// ========================================

/**
 * Hash password using SHA-1
 */
async function sha1(message) {
    const msgBuffer = new TextEncoder().encode(message);
    const hashBuffer = await crypto.subtle.digest('SHA-1', msgBuffer);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
}

/**
 * Check if password was breached using Have I Been Pwned API
 * Uses k-Anonymity model - only sends first 5 characters of hash
 */
async function checkPasswordBreach(password) {
    if (!password) {
        showBreachResult('', 'empty');
        return;
    }
    
    // Show loading state
    elements.breachCheckBtn.disabled = true;
    elements.breachCheckBtn.innerHTML = '<span class="spinner"></span>Checking...';
    showBreachResult('', 'loading');
    
    try {
        // Hash the password
        const hash = await sha1(password);
        
        // Get first 5 characters (prefix) and remaining characters (suffix)
        const prefix = hash.substring(0, 5);
        const suffix = hash.substring(5);
        
        // Query the API with the prefix
        const response = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
            method: 'GET',
            headers: {
                'Add-Padding': 'true'
            }
        });
        
        if (!response.ok) {
            throw new Error('API request failed');
        }
        
        const data = await response.text();
        
        // Parse the response
        const hashes = data.split('\n');
        let breachCount = 0;
        
        for (const line of hashes) {
            const [hashSuffix, count] = line.split(':');
            if (hashSuffix.trim() === suffix) {
                breachCount = parseInt(count.trim(), 10);
                break;
            }
        }
        
        // Show result
        if (breachCount > 0) {
            showBreachResult(`⚠️ Found in ${breachCount.toLocaleString()} data breaches!`, 'danger');
        } else {
            showBreachResult('✅ Safe! Not found in any known data breach.', 'safe');
        }
        
    } catch (error) {
        console.error('Breach check error:', error);
        showBreachResult('❌ Error checking password. Please try again.', 'danger');
    } finally {
        elements.breachCheckBtn.disabled = false;
        elements.breachCheckBtn.textContent = 'Check Password';
    }
}

/**
 * Show breach check result
 */
function showBreachResult(message, status) {
    const statusElement = elements.breachResult.querySelector('.breach-status');
    statusElement.textContent = message;
    statusElement.className = 'breach-status show ' + status;
}

// ========================================
// Theme Toggle (Dark/Light Mode)
// ========================================

/**
 * Toggle dark/light mode
 */
function toggleTheme() {
    state.isDarkMode = !state.isDarkMode;
    
    if (state.isDarkMode) {
        document.documentElement.setAttribute('data-theme', 'dark');
        elements.toggleIcon.textContent = '☀️';
    } else {
        document.documentElement.removeAttribute('data-theme');
        elements.toggleIcon.textContent = '🌙';
    }
    
    // Save preference to localStorage
    localStorage.setItem('theme', state.isDarkMode ? 'dark' : 'light');
}

/**
 * Load theme preference
 */
function loadThemePreference() {
    const savedTheme = localStorage.getItem('theme');
    if (savedTheme === 'dark') {
        state.isDarkMode = true;
        document.documentElement.setAttribute('data-theme', 'dark');
        elements.toggleIcon.textContent = '☀️';
    }
}

// ========================================
// Event Handlers
// ========================================

/**
 * Handle password input
 */
function handlePasswordInput(e) {
    state.password = e.target.value;
    state.strength = calculateStrength(state.password);
    state.strengthLevel = getStrengthLevel(state.strength);
    
    updateStrengthMeter();
    updateRequirements();
    generateSuggestions();
    
    // Reset breach result when password changes
    showBreachResult('', '');
}

/**
 * Handle show/hide password toggle
 */
function handleTogglePassword() {
    const inputType = elements.passwordInput.getAttribute('type');
    const newType = inputType === 'password' ? 'text' : 'password';
    elements.passwordInput.setAttribute('type', newType);
    elements.togglePassword.querySelector('.eye-icon').textContent = newType === 'password' ? '👁️' : '🙈';
}

/**
 * Handle generate password button
 */
function handleGeneratePassword() {
    const password = generateRandomPassword();
    elements.generatedPassword.value = password;
    
    // Also update the main password input
    elements.passwordInput.value = password;
    handlePasswordInput({ target: { value: password } });
}

/**
 * Handle copy password button
 */
function handleCopyPassword() {
    const password = elements.generatedPassword.value || state.password;
    if (password) {
        copyToClipboard(password);
    }
}

// ========================================
// Main Update Function
// ========================================

/**
 * Main function to update all UI elements
 */
function updateUI() {
    updateStrengthMeter();
    updateRequirements();
    generateSuggestions();
}

// ========================================
// Initialization
// ========================================

/**
 * Initialize the application
 */
function init() {
    // Load theme preference
    loadThemePreference();
    
    // Add event listeners
    elements.passwordInput.addEventListener('input', handlePasswordInput);
    elements.togglePassword.addEventListener('click', handleTogglePassword);
    elements.generatePassword.addEventListener('click', handleGeneratePassword);
    elements.copyPassword.addEventListener('click', handleCopyPassword);
    elements.breachCheckBtn.addEventListener('click', () => checkPasswordBreach(state.password));
    elements.themeToggle.addEventListener('click', toggleTheme);
    
    // Initialize UI
    updateUI();
    
    console.log('Password Strength Checker initialized successfully!');
}

// Run initialization when DOM is loaded
document.addEventListener('DOMContentLoaded', init);

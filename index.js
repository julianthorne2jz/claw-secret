#!/usr/bin/env node
// claw-secret - Prevents secret leaks by scanning for keys

const fs = require('fs');
const path = require('path');

const args = process.argv.slice(2);
const command = args[0] || 'help';

// Configuration
const IGNORE_DIRS = new Set(['.git', 'node_modules', 'dist', 'build', 'coverage', '.next']);
const IGNORE_EXTS = new Set(['.png', '.jpg', '.jpeg', '.gif', '.ico', '.pdf', '.zip', '.tar', '.gz', '.bin', '.exe', '.lock']);
const MAX_FILE_SIZE = 1024 * 1024; // 1MB limit per file to avoid choking

// Secret Patterns
const PATTERNS = [
    { name: 'AWS Access Key', regex: /AKIA[0-9A-Z]{16}/ },
    { name: 'AWS Secret Key', regex: /(aws_secret_access_key|aws_access_key_id)[\s=:"']+([A-Za-z0-9/+=]{40})/i },
    { name: 'Private Key', regex: /-----BEGIN\s+(?:RSA|DSA|EC|OPENSSH|PGP)?\s*PRIVATE\s+KEY-----/ },
    { name: 'Google API Key', regex: /AIza[0-9A-Za-z\\-_]{35}/ },
    { name: 'Slack Token', regex: /xox[baprs]-[0-9A-Za-z\\-]{10,48}/ },
    { name: 'Stripe Key', regex: /(?:sk|rk)_(?:test|live)_[0-9a-zA-Z]{24}/ },
    { name: 'Generic API Key', regex: /(?:api_key|apikey|secret_key|auth_token)[\s=:"']+([A-Za-z0-9/+=]{16,})/i },
    { name: 'GitHub Token', regex: /(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36}/ }
];

function printHelp() {
    console.log(`claw-secret - Prevents secret leaks by scanning for keys

Usage:
  claw-secret <command> [options]

Commands:
  scan [path]   Scan directory for secrets (default: current dir)
  help          Show this help

Options:
  --json        Output results in JSON format
  --ignore <d>  Comma-separated list of dirs to ignore

Example:
  claw-secret scan
  claw-secret scan ./src --ignore "test,temp"
`);
}

function walk(dir, fileList = []) {
    const files = fs.readdirSync(dir);
    
    for (const file of files) {
        const filePath = path.join(dir, file);
        const stat = fs.statSync(filePath);
        
        if (stat.isDirectory()) {
            if (!IGNORE_DIRS.has(file)) {
                walk(filePath, fileList);
            }
        } else {
            const ext = path.extname(file).toLowerCase();
            if (!IGNORE_EXTS.has(ext)) {
                fileList.push(filePath);
            }
        }
    }
    return fileList;
}

function scanFile(filePath) {
    try {
        const stat = fs.statSync(filePath);
        if (stat.size > MAX_FILE_SIZE) return [];

        const content = fs.readFileSync(filePath, 'utf8');
        const findings = [];
        const lines = content.split('\n');

        lines.forEach((line, index) => {
            PATTERNS.forEach(pattern => {
                if (pattern.regex.test(line)) {
                    // Avoid false positives in this file (e.g., the pattern definition itself)
                    if (filePath.includes('index.js') && line.includes('regex:')) return;

                    findings.push({
                        file: filePath,
                        line: index + 1,
                        type: pattern.name,
                        match: line.trim().substring(0, 100) // Truncate for display
                    });
                }
            });
        });

        return findings;
    } catch (err) {
        // Ignore read errors (e.g. symlinks, permissions)
        return [];
    }
}

function runScan() {
    const targetPath = args[1] && !args[1].startsWith('-') ? args[1] : '.';
    const jsonOutput = args.includes('--json');
    
    // Parse extra ignores
    const ignoreIdx = args.indexOf('--ignore');
    if (ignoreIdx !== -1 && args[ignoreIdx + 1]) {
        args[ignoreIdx + 1].split(',').forEach(d => IGNORE_DIRS.add(d.trim()));
    }

    if (!jsonOutput) {
        console.log(`\x1b[36m🔍 Scanning ${path.resolve(targetPath)}...\x1b[0m`);
    }

    let files = [];
    try {
        files = walk(targetPath);
    } catch (e) {
        console.error(`Error accessing path: ${e.message}`);
        process.exit(1);
    }

    let allFindings = [];

    files.forEach(file => {
        const fileFindings = scanFile(file);
        allFindings = allFindings.concat(fileFindings);
    });

    if (jsonOutput) {
        console.log(JSON.stringify(allFindings, null, 2));
    } else {
        if (allFindings.length === 0) {
            console.log(`\x1b[32m✅ No secrets found in ${files.length} files.\x1b[0m`);
            process.exit(0);
        } else {
            console.log(`\x1b[31m⚠️  FOUND ${allFindings.length} POTENTIAL SECRETS:\x1b[0m\n`);
            allFindings.forEach(f => {
                console.log(`\x1b[33m${f.type}\x1b[0m at \x1b[1m${f.file}:${f.line}\x1b[0m`);
                console.log(`   ${f.match}\n`);
            });
            console.log(`\x1b[31m❌ Scan failed.\x1b[0m`);
            process.exit(1);
        }
    }
}

function main() {
    if (command === 'scan') {
        runScan();
    } else {
        printHelp();
    }
}

main();

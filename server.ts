import express from 'express';
import path from 'path';
import dns from 'dns';
import tls from 'tls';
import { createServer as createViteServer } from 'vite';
import { GoogleGenAI, Type } from '@google/genai';
import dotenv from 'dotenv';

// Load environment variables
dotenv.config();

const app = express();
const PORT = 3000;

app.use(express.json());

// Initialize Gemini AI
const geminiApiKey = process.env.GEMINI_API_KEY;
let ai: GoogleGenAI | null = null;

if (geminiApiKey) {
  ai = new GoogleGenAI({
    apiKey: geminiApiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
  console.log('Gemini AI successfully initialized server-side.');
} else {
  console.warn('GEMINI_API_KEY is not defined. The scanner will run in Rule-Based High-Quality Fallback Mode.');
}

// SSRF prevention: Check if URL host resolves to a private IP
async function isSafeHost(hostname: string): Promise<boolean> {
  // Simple regex check for localhost, private IPs, loopback, and broadcast
  if (/^(localhost|127\.\d+\.\d+\.\d+|0\.\d+\.\d+\.\d+|255\.\d+\.\d+\.\d+|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+)$/.test(hostname)) {
    return false;
  }
  
  // Also check 172.16.x.x - 172.31.x.x
  const private172Match = hostname.match(/^172\.(\d+)\.\d+\.\d+$/);
  if (private172Match) {
    const secondOctet = parseInt(private172Match[1], 10);
    if (secondOctet >= 16 && secondOctet <= 31) {
      return false;
    }
  }

  try {
    const ipAddresses = await dns.promises.resolve4(hostname).catch(() => []);
    if (ipAddresses.length === 0) return true; // Let the fetch fail naturally or handle it

    for (const ip of ipAddresses) {
      if (/^(127\.|10\.|192\.168\.|0\.|255\.)/.test(ip)) {
        return false;
      }
      const parts = ip.split('.');
      if (parts[0] === '172') {
        const sec = parseInt(parts[1], 10);
        if (sec >= 16 && sec <= 31) {
          return false;
        }
      }
    }
  } catch (e) {
    // DNS resolution failure is safe (won't result in SSRF)
  }
  return true;
}

// Clean and parse the URL
function cleanUrl(inputUrl: string): { hostname: string; protocol: string; normalizedUrl: string } | null {
  try {
    let clean = inputUrl.trim();
    if (!/^https?:\/\//i.test(clean)) {
      clean = 'https://' + clean;
    }
    const parsed = new URL(clean);
    return {
      hostname: parsed.hostname,
      protocol: parsed.protocol,
      normalizedUrl: parsed.origin,
    };
  } catch (e) {
    return null;
  }
}

// Perform DNS checks
async function performDnsCheck(hostname: string) {
  const records: {
    a: string[];
    mx: string[];
    ns: string[];
    txt: string[];
  } = { a: [], mx: [], ns: [], txt: [] };

  try {
    const ips = await dns.promises.resolve4(hostname).catch(() => []);
    records.a = ips;
  } catch (e) {}

  try {
    const mxs = await dns.promises.resolveMx(hostname).catch(() => []);
    records.mx = mxs.map(m => `${m.exchange} (Priority: ${m.priority})`);
  } catch (e) {}

  try {
    const nss = await dns.promises.resolveNs(hostname).catch(() => []);
    records.ns = nss;
  } catch (e) {}

  try {
    const txts = await dns.promises.resolveTxt(hostname).catch(() => []);
    records.txt = txts.map(t => t.join(' '));
  } catch (e) {}

  return records;
}

// Check SSL Certificate details
function checkSsl(hostname: string): Promise<{
  valid: boolean;
  issuer: string;
  validFrom: string;
  validTo: string;
  daysRemaining: number;
  error?: string;
}> {
  return new Promise((resolve) => {
    const options = {
      host: hostname,
      port: 443,
      servername: hostname, // Required for SNI
      rejectUnauthorized: false, // Do not throw error on self-signed/expired certs so we can parse them
      timeout: 6000,
    };

    const socket = tls.connect(options, () => {
      const cert = socket.getPeerCertificate(true);
      if (!cert || Object.keys(cert).length === 0) {
        resolve({
          valid: false,
          issuer: 'None detected',
          validFrom: 'N/A',
          validTo: 'N/A',
          daysRemaining: 0,
          error: 'No valid peer certificate received from host'
        });
        socket.end();
        return;
      }

      const validFrom = cert.valid_from || 'N/A';
      const validTo = cert.valid_to || 'N/A';
      
      let issuerName = 'Unknown Issuer';
      if (cert.issuer) {
        const o = cert.issuer.O;
        const cn = cert.issuer.CN;
        const ou = cert.issuer.OU;
        
        issuerName = (Array.isArray(o) ? o[0] : o) || 
                     (Array.isArray(cn) ? cn[0] : cn) || 
                     (Array.isArray(ou) ? ou[0] : ou) || 
                     'Unknown Issuer';
      }

      const expiryDate = new Date(validTo);
      const now = new Date();
      const diffTime = expiryDate.getTime() - now.getTime();
      const daysRemaining = Math.max(0, Math.floor(diffTime / (1000 * 60 * 60 * 24)));
      const isAuthorized = socket.authorized;

      resolve({
        valid: isAuthorized && diffTime > 0,
        issuer: issuerName,
        validFrom,
        validTo,
        daysRemaining
      });
      socket.end();
    });

    socket.on('error', (err) => {
      resolve({
        valid: false,
        issuer: 'None detected',
        validFrom: 'N/A',
        validTo: 'N/A',
        daysRemaining: 0,
        error: err.message
      });
    });

    socket.on('timeout', () => {
      socket.destroy();
      resolve({
        valid: false,
        issuer: 'None detected',
        validFrom: 'N/A',
        validTo: 'N/A',
        daysRemaining: 0,
        error: 'SSL connection handshake timed out'
      });
    });
  });
}

// Check HTTPS redirect
async function checkHttpsRedirect(hostname: string): Promise<{ hasRedirect: boolean; redirectUrl: string }> {
  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 4000);
    const res = await fetch(`http://${hostname}`, {
      method: 'GET',
      redirect: 'manual',
      headers: {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) CyberShield/1.0',
      },
      signal: controller.signal,
    });
    clearTimeout(timeoutId);

    if ([301, 302, 307, 308].includes(res.status)) {
      const location = res.headers.get('location') || '';
      if (location.startsWith('https://')) {
        return { hasRedirect: true, redirectUrl: location };
      }
    }
  } catch (e) {}
  return { hasRedirect: false, redirectUrl: '' };
}

// Technology signature detection based on HTML body and response headers
function detectTechnologies(html: string, headers: Record<string, string>, serverHeader: string): string[] {
  const techs: string[] = [];
  const htmlLower = html.toLowerCase();
  const serverLower = serverHeader.toLowerCase();

  // WordPress
  if (htmlLower.includes('/wp-content/') || htmlLower.includes('/wp-includes/') || htmlLower.includes('generator" content="wordpress')) {
    techs.push('WordPress');
  }
  // React
  if (htmlLower.includes('react-root') || htmlLower.includes('_reactrootcontainer') || htmlLower.includes('react.production') || htmlLower.includes('react.development')) {
    techs.push('React');
  }
  // Angular
  if (htmlLower.includes('ng-version') || htmlLower.includes('ng-app') || htmlLower.includes('ng-scope')) {
    techs.push('Angular');
  }
  // Vue
  if (htmlLower.includes('data-v-') || htmlLower.includes('vue.global') || htmlLower.includes('vue.runtime')) {
    techs.push('Vue');
  }
  // Bootstrap
  if (htmlLower.includes('bootstrap.min.css') || htmlLower.includes('bootstrap.css') || htmlLower.includes('bootstrap.js')) {
    techs.push('Bootstrap');
  }
  // Apache
  if (serverLower.includes('apache')) {
    techs.push('Apache');
  }
  // Nginx
  if (serverLower.includes('nginx')) {
    techs.push('Nginx');
  }
  // Cloudflare
  if (serverLower.includes('cloudflare') || headers['cf-ray'] || headers['cf-cache-status'] || headers['server'] === 'cloudflare') {
    techs.push('Cloudflare');
  }
  // PHP
  if (htmlLower.includes('.php') || (headers['x-powered-by'] || '').toLowerCase().includes('php')) {
    techs.push('PHP');
  }
  // Node.js / Express
  if ((headers['x-powered-by'] || '').toLowerCase().includes('express') || (headers['x-powered-by'] || '').toLowerCase().includes('koa')) {
    techs.push('Node.js');
  }

  return techs;
}

// Get modern WHOIS details via RDAP (HTTPS-based, port 443 friendly!)
async function getRdapInfo(domain: string) {
  try {
    const parts = domain.split('.');
    const rootDomain = parts.slice(-2).join('.'); // Extract domain name e.g., google.com
    
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 4000);
    
    const res = await fetch(`https://rdap.org/domain/${rootDomain}`, {
      headers: { 'Accept': 'application/json' },
      signal: controller.signal
    });
    clearTimeout(timeoutId);

    if (res.status === 200) {
      const data = await res.json();
      
      // Attempt to extract registrar
      const registrarEntity = data.entities?.find((e: any) => e.roles?.includes('registrar'));
      let registrar = registrarEntity?.vcardArray?.[1]?.find((prop: any) => prop[0] === 'fn')?.[3] || registrarEntity?.handle || 'Unknown';
      if (registrar === 'Unknown' && data.port43) {
        registrar = data.port43;
      }

      // Extract registration events
      const events = data.events || [];
      const registrationEvent = events.find((e: any) => e.eventAction === 'registration');
      const expirationEvent = events.find((e: any) => e.eventAction === 'expiration');
      
      const creationDate = registrationEvent ? registrationEvent.eventDate : null;
      const expirationDate = expirationEvent ? expirationEvent.eventDate : null;
      
      let domainAge = 'Unknown';
      if (creationDate) {
        const years = (Date.now() - new Date(creationDate).getTime()) / (1000 * 60 * 60 * 24 * 365.25);
        domainAge = `${Math.max(0, parseFloat(years.toFixed(1)))} years`;
      }

      return {
        registrar: registrar || 'Protected / Private',
        creationDate: creationDate ? new Date(creationDate).toLocaleDateString() : 'Protected / Unknown',
        expirationDate: expirationDate ? new Date(expirationDate).toLocaleDateString() : 'Protected / Unknown',
        domainAge,
      };
    }
  } catch (e) {}

  // Graceful default fallback for WHOIS
  return {
    registrar: 'Protected / WHOIS Query Blocked',
    creationDate: 'N/A',
    expirationDate: 'N/A',
    domainAge: 'N/A',
  };
}

// API endpoint for security scan
app.post('/api/scan', async (req, res) => {
  const { url: inputUrl } = req.body;

  if (!inputUrl) {
    return res.status(400).json({ error: 'Website URL is required' });
  }

  const cleaned = cleanUrl(inputUrl);
  if (!cleaned) {
    return res.status(400).json({ error: 'Invalid URL format provided' });
  }

  const { hostname, normalizedUrl } = cleaned;

  // SSRF Protection check
  const isSafe = await isSafeHost(hostname);
  if (!isSafe) {
    return res.status(400).json({ error: 'Security Exception: Scanning local, private, or broadcast IP ranges is forbidden.' });
  }

  try {
    console.log(`Starting passive security check for: ${hostname}`);
    const scanStartTime = Date.now();

    // 1. DNS check (parallel)
    const dnsPromise = performDnsCheck(hostname);

    // 2. SSL certificate check (parallel)
    const sslPromise = checkSsl(hostname);

    // 3. HTTP redirect check (parallel)
    const redirectPromise = checkHttpsRedirect(hostname);

    // 4. Main fetch to inspect headers, content-type, robots.txt, sitemap and get HTML response
    let responseTimeMs = 0;
    let headers: Record<string, string> = {};
    let serverHeader = 'Unknown';
    let contentType = 'Unknown';
    let htmlContent = '';
    let isReachable = false;
    let mainStatus = 0;

    const startFetch = Date.now();
    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 8000);
      const mainRes = await fetch(`https://${hostname}`, {
        method: 'GET',
        headers: {
          'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) CyberShield/1.0',
        },
        signal: controller.signal,
      });
      clearTimeout(timeoutId);
      isReachable = true;
      mainStatus = mainRes.status;
      responseTimeMs = Date.now() - startFetch;

      mainRes.headers.forEach((value, key) => {
        headers[key] = value;
      });

      serverHeader = mainRes.headers.get('server') || 'Unknown';
      contentType = mainRes.headers.get('content-type') || 'Unknown';
      htmlContent = await mainRes.text().catch(() => '');
    } catch (e) {
      // Fallback to HTTP if HTTPS fails
      try {
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), 8000);
        const mainRes = await fetch(`http://${hostname}`, {
          method: 'GET',
          headers: {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) CyberShield/1.0',
          },
          signal: controller.signal,
        });
        clearTimeout(timeoutId);
        isReachable = true;
        mainStatus = mainRes.status;
        responseTimeMs = Date.now() - startFetch;

        mainRes.headers.forEach((value, key) => {
          headers[key] = value;
        });

        serverHeader = mainRes.headers.get('server') || 'Unknown';
        contentType = mainRes.headers.get('content-type') || 'Unknown';
        htmlContent = await mainRes.text().catch(() => '');
      } catch (err) {
        responseTimeMs = Date.now() - startFetch;
        // Host unreachable
      }
    }

    if (!isReachable) {
      return res.status(404).json({ error: `Could not reach target host '${hostname}'. Make sure it is active and the spelling is correct.` });
    }

    // Resolve parallel check promises
    const [dnsInfo, sslInfo, redirectInfo] = await Promise.all([dnsPromise, sslPromise, redirectPromise]);

    // Check for Robots.txt and Sitemap.xml
    let robotsTxtExists = false;
    let sitemapExists = false;

    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 3000);
      const res = await fetch(`https://${hostname}/robots.txt`, { method: 'HEAD', signal: controller.signal });
      clearTimeout(timeoutId);
      robotsTxtExists = res.status === 200;
    } catch (e) {}

    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 3000);
      const res = await fetch(`https://${hostname}/sitemap.xml`, { method: 'HEAD', signal: controller.signal });
      clearTimeout(timeoutId);
      sitemapExists = res.status === 200;
    } catch (e) {}

    // WHOIS / RDAP Info
    const whoisInfo = await getRdapInfo(hostname);

    // Tech detection
    const detectedTech = detectTechnologies(htmlContent, headers, serverHeader);

    // Calculate deterministic scores
    let sslScore = sslInfo.valid ? 20 : (sslInfo.daysRemaining > 0 ? 10 : 0);
    let redirectScore = redirectInfo.hasRedirect ? 10 : 0;
    
    // Header checks (Strict-Transport-Security, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy)
    const securityHeadersList = [
      { key: 'content-security-policy', score: 5 },
      { key: 'strict-transport-security', score: 5 },
      { key: 'x-frame-options', score: 5 },
      { key: 'x-content-type-options', score: 5 },
      { key: 'referrer-policy', score: 5 },
      { key: 'permissions-policy', score: 5 }
    ];

    let headersScore = 0;
    const headerStatus: Record<string, boolean> = {};
    securityHeadersList.forEach(header => {
      const hasHeader = !!headers[header.key];
      headerStatus[header.key] = hasHeader;
      if (hasHeader) {
        headersScore += header.score;
      }
    });

    // DNS Scores (A: 4 pts, MX: 2 pts, NS: 2 pts, TXT: 2 pts)
    let dnsScore = 0;
    if (dnsInfo.a.length > 0) dnsScore += 4;
    if (dnsInfo.mx.length > 0) dnsScore += 2;
    if (dnsInfo.ns.length > 0) dnsScore += 2;
    if (dnsInfo.txt.length > 0) dnsScore += 2;

    // Performance rating and score
    let performanceScore = 0;
    let performanceRating = 'Slow';
    if (responseTimeMs < 250) {
      performanceScore = 10;
      performanceRating = 'Excellent';
    } else if (responseTimeMs < 500) {
      performanceScore = 8;
      performanceRating = 'Good';
    } else if (responseTimeMs < 1000) {
      performanceScore = 5;
      performanceRating = 'Average';
    } else {
      performanceScore = 2;
      performanceRating = 'Slow';
    }

    // Tech score (Default 10, penalize if standard server headers reveal too much info or outdated PHP/Nginx headers)
    let techScore = 10;
    if (detectedTech.includes('PHP') && (headers['x-powered-by'] || '').includes('PHP/5')) {
      techScore -= 5; // Major vulnerability for legacy PHP version
    }
    if (detectedTech.includes('Cloudflare')) {
      techScore = 10; // Extra solid WAF
    }

    // Other checks (Sitemap: 5 pts, Robots.txt: 5 pts)
    let otherScore = 0;
    if (robotsTxtExists) otherScore += 5;
    if (sitemapExists) otherScore += 5;

    // Total Score
    const totalScore = sslScore + redirectScore + headersScore + dnsScore + performanceScore + techScore + otherScore;

    // Determine Risk Level
    let riskLevel: 'Low' | 'Medium' | 'High' = 'High';
    if (totalScore >= 80) {
      riskLevel = 'Low';
    } else if (totalScore >= 50) {
      riskLevel = 'Medium';
    }

    const scanDurationSec = ((Date.now() - scanStartTime) / 1000).toFixed(2);

    // AI SECURITY ANALYSIS using Gemini API
    let aiAnalysis = null;
    if (ai) {
      try {
        console.log(`Querying Gemini AI for analysis of: ${hostname}`);
        const prompt = `
          Analyze the security of the website: ${hostname}.
          Here are the passive security metrics gathered:
          - Overall Score: ${totalScore}/100
          - SSL Valid: ${sslInfo.valid} (Issuer: ${sslInfo.issuer}, Days Remaining: ${sslInfo.daysRemaining}, Expiry: ${sslInfo.validTo})
          - HTTPS Redirect: ${redirectInfo.hasRedirect}
          - Security Headers Presence:
            - Content-Security-Policy (CSP): ${headerStatus['content-security-policy'] ? 'FOUND (' + headers['content-security-policy']?.substring(0, 50) + '...)' : 'MISSING'}
            - Strict-Transport-Security (HSTS): ${headerStatus['strict-transport-security'] ? 'FOUND' : 'MISSING'}
            - X-Frame-Options: ${headerStatus['x-frame-options'] ? 'FOUND (' + headers['x-frame-options'] + ')' : 'MISSING'}
            - X-Content-Type-Options: ${headerStatus['x-content-type-options'] ? 'FOUND (' + headers['x-content-type-options'] + ')' : 'MISSING'}
            - Referrer-Policy: ${headerStatus['referrer-policy'] ? 'FOUND (' + headers['referrer-policy'] + ')' : 'MISSING'}
            - Permissions-Policy: ${headerStatus['permissions-policy'] ? 'FOUND' : 'MISSING'}
          - DNS Records Count: A (${dnsInfo.a.length}), MX (${dnsInfo.mx.length}), NS (${dnsInfo.ns.length}), TXT (${dnsInfo.txt.length})
          - Response Time: ${responseTimeMs}ms (${performanceRating})
          - Server Header: ${serverHeader}
          - Robots.txt Found: ${robotsTxtExists}
          - Sitemap.xml Found: ${sitemapExists}
          - Technologies Detected: ${detectedTech.join(', ') || 'None found'}

          Generate a detailed cybersecurity report in JSON format. Your response MUST be valid JSON only. Do not wrap it in markdown code blocks.
          JSON Schema:
          {
            "overview": "A 2-3 sentence executive summary of the security posture of the domain.",
            "findings": [
              {
                "category": "SSL" | "HTTPS" | "Headers" | "DNS" | "Performance" | "Other",
                "status": "secure" | "warning" | "critical",
                "title": "Title of the finding",
                "description": "Simple English explanation of the finding.",
                "risk": "Explain the security risk, e.g., 'Allows clickjacking attempts' or 'Subject to eavesdropping'.",
                "recommendation": "Concrete recommendation on how the administrator should resolve the issue."
              }
            ],
            "complianceGrade": "A" | "B" | "C" | "D" | "F",
            "customAdvices": [
              "Advice string 1",
              "Advice string 2",
              "Advice string 3"
            ]
          }
        `;

        const response = await ai.models.generateContent({
          model: 'gemini-3.5-flash',
          contents: prompt,
          config: {
            responseMimeType: 'application/json',
          },
        });

        const textResponse = response.text || '';
        aiAnalysis = JSON.parse(textResponse.trim());
      } catch (geminiError) {
        console.error('Failed to parse or fetch Gemini response:', geminiError);
      }
    }

    // Rule-Based High Quality Fallback if Gemini is not available or fails
    if (!aiAnalysis) {
      console.log('Generating high-quality deterministic analysis report as fallback.');
      
      const findings: any[] = [];
      const customAdvices: string[] = [];

      // SSL finding
      if (sslInfo.valid) {
        findings.push({
          category: 'SSL',
          status: 'secure',
          title: 'SSL Certificate Valid',
          description: `The website serves a valid SSL certificate issued by ${sslInfo.issuer}.`,
          risk: 'Low risk. Traffic to this website is encrypted in transit.',
          recommendation: `No action needed. Monitor expiry on ${sslInfo.validTo} (${sslInfo.daysRemaining} days remaining).`
        });
      } else {
        findings.push({
          category: 'SSL',
          status: 'critical',
          title: 'SSL Certificate Invalid or Expired',
          description: sslInfo.error || 'The SSL certificate is invalid, mismatched, or expired.',
          risk: 'Critical risk. Allows man-in-the-middle attacks and eavesdropping. Modern browsers will display scary warnings.',
          recommendation: 'Acquire and bind a valid, authorized certificate immediately. Let\'s Encrypt provides free certificates.'
        });
        customAdvices.push('Secure your connection with a valid SSL certificate immediately to prevent eavesdropping.');
      }

      // HTTPS Redirect finding
      if (redirectInfo.hasRedirect) {
        findings.push({
          category: 'HTTPS',
          status: 'secure',
          title: 'HTTPS Forced Redirection Active',
          description: 'HTTP requests automatically redirect to HTTPS, enforcing encryption.',
          risk: 'None. Plaintext requests are automatically protected.',
          recommendation: 'Maintain current webserver redirection settings.'
        });
      } else {
        findings.push({
          category: 'HTTPS',
          status: 'warning',
          title: 'HTTP to HTTPS Redirection Missing',
          description: 'The website does not automatically redirect plain HTTP requests to HTTPS.',
          risk: 'Users might inadvertently communicate in plaintext, making credentials or sessions vulnerable to sniffers.',
          recommendation: 'Configure your webserver (Nginx/Apache/IIS) or CDN to automatically redirect all port 80 (HTTP) traffic to port 443 (HTTPS).'
        });
        customAdvices.push('Configure server-wide redirection to force HTTPS on all visits.');
      }

      // Header findings
      if (!headerStatus['content-security-policy']) {
        findings.push({
          category: 'Headers',
          status: 'critical',
          title: 'Missing Content Security Policy (CSP)',
          description: 'The Content-Security-Policy header is absent.',
          risk: 'High risk. Allows Cross-Site Scripting (XSS), data injection, and malicious script executions in the user\'s browser.',
          recommendation: 'Define and configure a robust Content-Security-Policy header to control which assets are allowed to load.'
        });
        customAdvices.push('Implement a basic Content-Security-Policy to protect your web application from malicious XSS injection.');
      } else {
        findings.push({
          category: 'Headers',
          status: 'secure',
          title: 'Content Security Policy (CSP) Configured',
          description: 'Content-Security-Policy header is active and parsed.',
          risk: 'Protected against raw script injections.',
          recommendation: 'Review policy directives periodically to maintain peak restrictions.'
        });
      }

      if (!headerStatus['strict-transport-security']) {
        findings.push({
          category: 'Headers',
          status: 'warning',
          title: 'Missing HTTP Strict Transport Security (HSTS)',
          description: 'Strict-Transport-Security header is missing.',
          risk: 'Enables SSL stripping and browser protocol degradation attacks.',
          recommendation: 'Add the Strict-Transport-Security header with max-age=31536000 and includeSubDomains directives.'
        });
      } else {
        findings.push({
          category: 'Headers',
          status: 'secure',
          title: 'Strict-Transport-Security Active',
          description: 'HSTS is configured, instructing browsers to strictly use HTTPS connections.',
          risk: 'Enforces strong browser encryption policies.',
          recommendation: 'Ensure all subdomains are also included in your HSTS directives.'
        });
      }

      if (!headerStatus['x-frame-options']) {
        findings.push({
          category: 'Headers',
          status: 'warning',
          title: 'Missing X-Frame-Options Header',
          description: 'The X-Frame-Options header is absent.',
          risk: 'The site can be loaded in an iframe on third-party sites, exposing users to clickjacking attacks.',
          recommendation: 'Configure X-Frame-Options: SAMEORIGIN or DENY on your webserver.'
        });
      }

      if (!headerStatus['x-content-type-options']) {
        findings.push({
          category: 'Headers',
          status: 'warning',
          title: 'Missing X-Content-Type-Options Header',
          description: 'X-Content-Type-Options header is not present.',
          risk: 'Allows browsers to sniff MIME types away from the declared Content-Type, potentially leading to drive-by malware execution.',
          recommendation: 'Configure the X-Content-Type-Options header to value "nosniff".'
        });
      }

      // DNS findings
      if (dnsInfo.txt.length === 0) {
        findings.push({
          category: 'DNS',
          status: 'warning',
          title: 'Missing SPF/DMARC DNS Records',
          description: 'No TXT records found. Likely missing email authentication records (SPF, DKIM, DMARC).',
          risk: 'Allows bad actors to spoof emails pretending to come from your domain, harming domain reputation.',
          recommendation: 'Generate and publish TXT records for SPF, DKIM, and DMARC.'
        });
      } else {
        findings.push({
          category: 'DNS',
          status: 'secure',
          title: 'DNS Zone Records Active',
          description: `Resolved ${dnsInfo.a.length} A, ${dnsInfo.mx.length} MX, ${dnsInfo.ns.length} NS, and ${dnsInfo.txt.length} TXT records successfully.`,
          risk: 'None. Records are well-advertised.',
          recommendation: 'Verify DNSSEC is active on your registrar to prevent DNS cache poisoning.'
        });
      }

      // Robots and Sitemap
      if (!robotsTxtExists || !sitemapExists) {
        findings.push({
          category: 'Other',
          status: 'warning',
          title: 'Sitemap.xml or Robots.txt Missing',
          description: `Robots.txt exists: ${robotsTxtExists}, Sitemap.xml exists: ${sitemapExists}.`,
          risk: 'Adversely affects Search Engine Optimization (SEO) and may cause spider crawl errors.',
          recommendation: 'Create a sitemap.xml listing all main pages and a robots.txt instructing crawler bots which pages to scan.'
        });
      } else {
        findings.push({
          category: 'Other',
          status: 'secure',
          title: 'Sitemap.xml and Robots.txt Configured',
          description: 'Both index files are discoverable and active.',
          risk: 'Optimized search indexing.',
          recommendation: 'Regularly audit robots.txt to ensure private administration directories are blacklisted.'
        });
      }

      // Performance
      if (performanceRating === 'Slow') {
        findings.push({
          category: 'Performance',
          status: 'warning',
          title: 'Slow Server Response Time',
          description: `Target host took ${responseTimeMs}ms to respond.`,
          risk: 'Poorer user experience and potential vulnerability to slow-rate Denial of Service (DoS) attacks.',
          recommendation: 'Implement caching layers, compression, or use CDN caches like Cloudflare to edge-cache responses.'
        });
      } else {
        findings.push({
          category: 'Performance',
          status: 'secure',
          title: 'Excellent Host Response Time',
          description: `Target host responded in ${responseTimeMs}ms.`,
          risk: 'Optimal user experience.',
          recommendation: 'Maintain lightweight page bundles and keep caching assets optimized.'
        });
      }

      let complianceGrade = 'F';
      if (totalScore >= 90) complianceGrade = 'A+';
      else if (totalScore >= 80) complianceGrade = 'A';
      else if (totalScore >= 70) complianceGrade = 'B';
      else if (totalScore >= 60) complianceGrade = 'C';
      else if (totalScore >= 50) complianceGrade = 'D';

      if (customAdvices.length === 0) {
        customAdvices.push('Your security posture is exceptionally clean! Continue scanning regularly.');
        customAdvices.push('Ensure DNSSEC is enabled to prevent cache poisoning.');
        customAdvices.push('Establish a regular patching schedule for Nginx/Apache/IIS.');
      }

      aiAnalysis = {
        overview: `Executive Scan Report for ${hostname}. This domain has a security index of ${totalScore}/100, indicating a ${riskLevel.toLowerCase()}-risk security profile. Fundamental encryption protocols are parsed.`,
        findings,
        complianceGrade,
        customAdvices
      };
    }

    // Respond with full integrated report
    res.json({
      url: hostname,
      score: totalScore,
      scoreBreakdown: {
        ssl: sslScore,
        redirect: redirectScore,
        headers: headersScore,
        dns: dnsScore,
        performance: performanceScore,
        tech: techScore,
        other: otherScore
      },
      riskLevel,
      responseTimeMs,
      performanceRating,
      scanTime: new Date().toLocaleString(),
      scanDurationSec,
      sslInfo,
      redirectInfo,
      dnsInfo,
      whoisInfo,
      detectedTech,
      robotsTxtExists,
      sitemapExists,
      headers,
      serverHeader,
      contentType,
      aiAnalysis
    });

  } catch (error: any) {
    console.error('Scan system error:', error);
    res.status(500).json({ error: `Internal scanning pipeline crash: ${error.message}` });
  }
});

// Serve frontend assets in production and Vite middleware in development
async function startServer() {
  const isProd = process.env.NODE_ENV === 'production';

  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`CyberShield Full Stack server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Server startup failed:', err);
});

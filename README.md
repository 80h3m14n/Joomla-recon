**Joomla-recon**

A browser extension that detects Joomla CMS websites and scans for leaked usernames, software version, enumeration risks, etc so defenders can fix leaks before attackers exploit them.

> Version 0.0.1 15th March 2026

💡Even with the declining in Joomla popularity, many high-value or legacy Joomla sites remain in use, often running outdated, vulnerable components that are overlooked by generic tools, making them prime targets for attackers

## Features

### Core Extension

- [x] Manifest.json created (Chrome MV3)
- [x] Content script for page detection
- [x] Background service worker
- [x] Popup UI (HTML/CSS/JS)
- [x] Core detector class

### 🔍 Detection Methods

- [x] Meta tag scanning
- [x] JavaScript file analysis
- [x] Path enumeration
- [x] HTML pattern detection
- [x] XML-RPC detection
- [x] Scanning exposed usernames, APIs, backup files, misconfigs, potential MFA bypass indicators, WAF detection, and links to live CVEs.
- [x] Version detection
- [x] Component detection
- [x] Fingerprint installed Plugins, themes, modules
- [x] Cookie analysis
- [x] Web.config detection
- [ ] Enumerate Joomla API routes:  unauthenticated verbs, inspect schema exposure, detect overly verbose error messages, leaked data
- [ ] Server Headers: `X-Powered-By: Joomla!`
- [ ] Error page analysis
- [ ] Admin panel detection
- [ ] Database version detection
- [ ] Vulnerability database crawling (e.g. Joomla security feed, GitHub repos)

### Additional tools

- [ ] Detect hosting provider
- [ ] SSL/TLS misconfigurations
- [ ] Public IP detection
- [ ] Subdomain enumeration
- [ ] Server software detection



### ⚙️ Features

- [x] Findings sorted by severity
- [x] Detailed remediation recommendations
- [x] Confidence scoring
- [x] Rescan button
- [x] JSON export
- [x] Badge indicator
- [x] Scan history tracking (100 scans)
- [x] Statistics collection
- [x] Session-based caching
- [x] Configuration options
- [x] Settings page
- [x] Filter/search findings
- [x] Dynamic vulnerability database — bundled JSON (updated via one-click GitHub fetch or official Joomla security feed).
- [ ] Aggressive mode toggle with clear warnings about potential false positives and performance impact.
- [ ] Theme toggling (light/dark)
- [ ] Remediation timeline
- [ ] Advanced logging modes
- [ ] Optional Cloud synchronization
- [ ] Statistics dashboard
- [x] API documentation crawling



## 📊 Metrics to Track

- [x] Total scans per week
- [x] Joomla detection rate
- [x] Average findings per site
- [x] High severity finding rate
- [x] User retention
- [x] Bug reports
- [] Feature requests

## 🔒 Security Review

- [x] No external data transmission
- [x] No localStorage for sensitive data
- [x] HTTPS-only for external resources
- [x] No eval() or dangerous functions
- [x] Input validation on URLs
- [x] XSS protection in popup
- [x] CSRF prevention
- [x] Content Security Policy ready


## 🔗 Dependencies

- Chrome Browser (MV3 support)
- No external libraries required
- Pure vanilla JavaScript
- No network dependencies


## Project Structure

```
📂joomla-recon/
├── popup/
│   ├── popup.html
│   ├── popup.js
│   └── popup.css
├── db/
│   └── vulnerabilities.json  # updated DB
├── icons/
│   └── (128x128 etc.)
├── utils.js                 # Helper functions
├── background.js            # Service worker for fetches
├── content.js               # DOM analysis + page highlights
├── manifest.json
└── package.json
```


## Generic Scanning Approaches

Most open-source Joomla scanners are not actively maintained and most pentesters & bug hunters shifted to more generic tools that can be customized for Joomla. Common approaches include:

- Nuclei (ProjectDiscovery): fast YAML templates; community has Joomla-specific ones for version disclosure, old components, misconfigs, admin detection.
- ffuf / dirsearch + custom wordlists for components (/components/com_xxx/).
- Metasploit Joomla auxiliary modules.
- Custom scripts or browser extensions.
- Online paid services that auto-update databases.

✅ This extension focuses on client-side detection, providing immediate insights to defenders without needing external tools. It complements server-side scanners by catching issues visible in the browser.


## Resources

- [Joomla Vulnerable Extensions](https://extensions.joomla.org/vulnerable-extensions/vulnerable/)
- [Hackertarget Joomla Security scanner](https://hackertarget.com/joomla-security-scan/)


## License

MIT License - See LICENSE file for details

## Disclaimer

This tool is intended for defensive security purposes only. Unauthorized scanning of websites you don't own may be illegal. Always get proper authorization before testing. The developers assume no liability for misuse.

const DETECTION_LABELS = {
  metaTag: "Meta tag scanning",
  javascriptAnalysis: "JavaScript file analysis",
  pathEnumeration: "Path enumeration",
  htmlPattern: "HTML pattern detection",
  xmlrpc: "XML-RPC detection",
  usernameLeakage: "Username leakage scanning",
  version: "Version detection",
  component: "Component detection",
  plugin: "Plugin detection",
  apiEndpoint: "API endpoint detection",
  apiDocumentation: "API documentation crawling",
  backupFiles: "Backup files detection",
  secretDiscovery: "Secret discovery",
  authSurface: "User enumeration and auth-surface checks",
  misconfiguration: "Misconfiguration detection",
  mfaBypass: "Potential MFA bypass indicators",
  wafDetection: "WAF detection",
  differentialProbing: "Differential probing",
  hostingProvider: "Hosting provider detection",
  sslTls: "SSL/TLS misconfiguration detection",
  publicIp: "Public IP detection",
  subdomainEnumeration: "Subdomain enumeration",
  serverSoftware: "Server software detection",
  cookie: "Cookie analysis",
  webConfig: "Web.config detection",
  database: "Database detection",
};

const DEFAULT_SCAN_OPTIONS = {
  timeoutMs: 5000,
  enableApiDocCrawl: true,
  enableDatabaseDetection: true,
  enableDifferentialProbing: false,
  usernameLeakageSeverity: "Critical",
};

const COMMON_PATHS = [
  "/administrator/",
  "/administrator/manifests/files/joomla.xml",
  "/components/",
  "/modules/",
  "/plugins/",
  "/media/system/js/core.js",
  "/templates/system/css/system.css",
  "/language/en-GB/en-GB.xml",
  "/api/index.php",
  "/api/index.php/v1/content/articles",
  "/xmlrpc/",
  "/xmlrpc/index.php",
  "/web.config",
];

const API_DOC_PATHS = [
  "/api/docs",
  "/api/documentation",
  "/swagger",
  "/swagger-ui",
  "/swagger-ui.html",
  "/openapi.json",
  "/api/openapi.json",
  "/api/swagger.json",
  "/docs",
];

const DATABASE_PATHS = [
  "/phpmyadmin/",
  "/adminer.php",
  "/backup.sql",
  "/database.sql",
  "/db.sql",
  "/dump.sql",
  "/.env",
  "/.env.backup",
  "/administrator/components/com_akeeba/backup/",
];

const BACKUP_FILE_PATHS = [
  "/configuration.php~",
  "/configuration.php.bak",
  "/configuration.php.save",
  "/backup.zip",
  "/site-backup.zip",
  "/joomla-backup.zip",
  "/backup.tar.gz",
  "/administrator/backups/",
  "/tmp/backup.zip",
  "/backup.tar",
  "/backup.7z",
  "/site.tar.gz",
  "/www.zip",
  "/public_html.zip",
  "/joomla.sql.gz",
  "/logs/error.log",
  "/logs/debug.log",
  "/error_log",
  "/.git/config",
  "/.svn/entries",
  "/composer.lock",
  "/composer.json",
];

const SECRET_PATHS = [
  "/.env",
  "/.env.local",
  "/.env.production",
  "/configuration.php.bak",
  "/configuration.php.old",
  "/config.php",
  "/database.yml",
  "/secrets.yml",
  "/credentials.json",
  "/id_rsa",
  "/id_rsa.pub",
  "/.aws/credentials",
  "/phpinfo.php",
];

const AUTH_SURFACE_PATHS = [
  "/administrator/index.php",
  "/index.php?option=com_users&view=login",
  "/index.php?option=com_users&view=registration",
  "/index.php?option=com_users&view=reset",
  "/index.php?option=com_users&view=remind",
  "/api/index.php/v1/users",
];

const DIFFERENTIAL_PATHS = [
  "/administrator/index.php",
  "/api/index.php",
  "/api/index.php/v1/content/articles",
];

function severityWeight(severity) {
  return (
    {
      Critical: 35,
      High: 20,
      Medium: 10,
      Low: 5,
      Info: 1,
    }[severity] || 0
  );
}

function unique(array) {
  return [...new Set(array.filter(Boolean))];
}

function isIpAddress(value) {
  if (!value) {
    return false;
  }
  const ipv4 = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(value);
  const ipv6 = /^[a-f0-9:]+$/i.test(value) && value.includes(":");
  return ipv4 || ipv6;
}

function isPrivateIpv4(ip) {
  if (!/^(?:\d{1,3}\.){3}\d{1,3}$/.test(ip)) {
    return false;
  }
  const parts = ip.split(".").map((x) => Number(x));
  if (parts.some((x) => Number.isNaN(x) || x < 0 || x > 255)) {
    return false;
  }
  return (
    parts[0] === 10 ||
    parts[0] === 127 ||
    (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) ||
    (parts[0] === 192 && parts[1] === 168) ||
    (parts[0] === 169 && parts[1] === 254)
  );
}

function toRootDomain(hostname) {
  if (!hostname || isIpAddress(hostname)) {
    return hostname;
  }

  const parts = hostname.toLowerCase().split(".").filter(Boolean);
  if (parts.length <= 2) {
    return hostname.toLowerCase();
  }

  return parts.slice(-2).join(".");
}

async function collectNetworkIntel(hostname, rootDomain) {
  try {
    const intel = await chrome.runtime.sendMessage({
      action: "collectNetworkIntel",
      hostname,
      rootDomain,
    });
    return (
      intel || {
        ipAddresses: [],
        cnameRecords: [],
        subdomains: [],
        hostingProvider: null,
        providerCountry: null,
      }
    );
  } catch {
    return {
      ipAddresses: [],
      cnameRecords: [],
      subdomains: [],
      hostingProvider: null,
      providerCountry: null,
    };
  }
}

function parseVersionParts(version) {
  if (!version) return [];
  return String(version)
    .split(".")
    .map((part) => Number(part.replace(/[^0-9]/g, "")) || 0);
}

function compareVersions(left, right) {
  const a = parseVersionParts(left);
  const b = parseVersionParts(right);
  const length = Math.max(a.length, b.length);

  for (let i = 0; i < length; i += 1) {
    const av = a[i] || 0;
    const bv = b[i] || 0;
    if (av > bv) return 1;
    if (av < bv) return -1;
  }
  return 0;
}

function versionSatisfiesConstraint(version, constraint) {
  if (!version || !constraint) {
    return false;
  }

  const tokens = String(constraint).trim().split(/\s+/).filter(Boolean);

  if (tokens.length === 0) {
    return false;
  }

  return tokens.every((token) => {
    const match = token.match(
      /^(<=|>=|<|>|==|=)?\s*([0-9]+(?:\.[0-9]+){0,2})$/,
    );
    if (!match) {
      return false;
    }

    const operator = match[1] || "=";
    const target = match[2];
    const comparison = compareVersions(version, target);

    if (operator === "<") return comparison < 0;
    if (operator === "<=") return comparison <= 0;
    if (operator === ">") return comparison > 0;
    if (operator === ">=") return comparison >= 0;
    return comparison === 0;
  });
}

function extractVersion(text) {
  if (!text) return null;
  const patterns = [
    /Joomla!?\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)/i,
    /content="Joomla!?\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)/i,
    /joomla(?:-|_)?version["'\s:=]+([0-9]+\.[0-9]+(?:\.[0-9]+)?)/i,
    /<version>\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)\s*<\/version>/i,
  ];

  for (const pattern of patterns) {
    const match = text.match(pattern);
    if (match?.[1]) {
      return match[1];
    }
  }
  return null;
}

function safeText(value, maxLength = 220) {
  if (!value) return "";
  return String(value).replace(/\s+/g, " ").trim().slice(0, maxLength);
}

function extractComponentsFromHtml(html) {
  const components = [];
  const regex = /option=(com_[a-z0-9_]+)/gi;
  let match;
  while ((match = regex.exec(html)) !== null) {
    components.push(match[1]);
  }
  return unique(components);
}

function extractPluginsFromAssets() {
  const plugins = [];
  const selectors = [
    ...document.querySelectorAll(
      "script[src], link[href], img[src], source[src]",
    ),
  ];

  for (const el of selectors) {
    const url = el.src || el.href || "";
    const pluginMatch = url.match(/\/plugins\/([^/]+\/[^/]+)/i);
    if (pluginMatch?.[1]) {
      plugins.push(pluginMatch[1]);
    }
  }

  return unique(plugins);
}

function extractComponentVersions(components, html) {
  const versions = {};
  const assetUrls = [
    ...document.querySelectorAll(
      "script[src], link[href], img[src], source[src]",
    ),
  ].map((el) => el.src || el.href || "");

  for (const component of components) {
    for (const url of assetUrls) {
      if (!url.includes(component)) {
        continue;
      }

      const versionMatch =
        url.match(
          /(?:\/|\?|&)(?:v|ver|version)=?([0-9]+\.[0-9]+(?:\.[0-9]+)?)/i,
        ) || url.match(/([0-9]+\.[0-9]+(?:\.[0-9]+)?)/);

      if (versionMatch?.[1]) {
        versions[component] = versionMatch[1];
        break;
      }
    }

    if (!versions[component]) {
      const htmlRegex = new RegExp(
        `${component}[^\\n\\r]{0,120}?([0-9]+\\.[0-9]+(?:\\.[0-9]+)?)`,
        "i",
      );
      const htmlMatch = html.match(htmlRegex);
      if (htmlMatch?.[1]) {
        versions[component] = htmlMatch[1];
      }
    }
  }

  return versions;
}

function readCookies() {
  return document.cookie
    .split(";")
    .map((entry) => entry.trim())
    .filter(Boolean)
    .map((entry) => entry.split("=")[0]);
}

async function probePaths(paths) {
  const response = await chrome.runtime.sendMessage({
    action: "probePaths",
    baseUrl: window.location.origin,
    paths,
    timeoutMs: DEFAULT_SCAN_OPTIONS.timeoutMs,
  });
  return response?.probes || [];
}

function buildCveLinks(cves = []) {
  return cves.filter(Boolean).map((cve) => {
    const normalized = String(cve).toUpperCase();
    return {
      id: normalized,
      url: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(normalized)}`,
    };
  });
}

function getStorageValue(defaults) {
  return new Promise((resolve) => {
    chrome.storage.sync.get(defaults, (stored) => {
      if (chrome.runtime.lastError) {
        resolve(defaults);
        return;
      }
      resolve({ ...defaults, ...stored });
    });
  });
}

async function getScanOptions() {
  return getStorageValue(DEFAULT_SCAN_OPTIONS);
}

async function probePathsWithTimeout(paths, timeoutMs) {
  const response = await chrome.runtime.sendMessage({
    action: "probePaths",
    baseUrl: window.location.origin,
    paths,
    timeoutMs,
  });
  return response?.probes || [];
}

async function loadVulnerabilityDb() {
  try {
    const dynamicResponse = await chrome.runtime.sendMessage({
      action: "getDynamicVulnerabilityDb",
    });
    if (dynamicResponse?.db) {
      return {
        db: dynamicResponse.db,
        source: dynamicResponse?.meta?.source || "dynamic",
        updatedAt: dynamicResponse?.meta?.updatedAt || null,
      };
    }
  } catch {
    // Fallback to bundled DB.
  }

  try {
    const response = await fetch(
      chrome.runtime.getURL("db/vulnerabilities.json"),
    );
    if (!response.ok) {
      return null;
    }
    return {
      db: await response.json(),
      source: "bundled",
      updatedAt: null,
    };
  } catch {
    return null;
  }
}

function persistMetrics(data) {
  return new Promise((resolve) => {
    chrome.storage.local.get(["scanMetrics"], (stored) => {
      const previous = stored?.scanMetrics || {
        totalScans: 0,
        joomlaDetections: 0,
        totalFindings: 0,
        highSeverityFindings: 0,
        scansByIsoWeek: {},
      };

      const weekId = data.scannedAt.slice(0, 10);
      const highSeverityCount = data.findings.filter((finding) =>
        ["critical", "high"].includes((finding.severity || "").toLowerCase()),
      ).length;

      const updated = {
        ...previous,
        totalScans: (previous.totalScans || 0) + 1,
        joomlaDetections:
          (previous.joomlaDetections || 0) + (data.isJoomla ? 1 : 0),
        totalFindings: (previous.totalFindings || 0) + data.findings.length,
        highSeverityFindings:
          (previous.highSeverityFindings || 0) + highSeverityCount,
        scansByIsoWeek: {
          ...(previous.scansByIsoWeek || {}),
          [weekId]: ((previous.scansByIsoWeek || {})[weekId] || 0) + 1,
        },
      };

      chrome.storage.local.set({ scanMetrics: updated }, () => {
        resolve(updated);
      });
    });
  });
}

async function runJoomlaScan() {
  const scanOptions = await getScanOptions();
  const now = new Date().toISOString();
  const hostname = window.location.hostname;
  const rootDomain = toRootDomain(hostname);
  const html = document.documentElement?.outerHTML || "";
  const bodyText = document.body?.innerText || "";
  const findings = [];
  const methods = {};
  const networkIntel = await collectNetworkIntel(hostname, rootDomain);

  const generatorMeta =
    document.querySelector('meta[name="generator"]')?.content || "";
  const metaJoomla = /joomla/i.test(generatorMeta);
  methods.metaTag = {
    detected: metaJoomla,
    details: metaJoomla
      ? `Generator: ${safeText(generatorMeta)}`
      : "No Joomla generator meta tag found",
  };

  const scriptSrcList = [...document.querySelectorAll("script[src]")].map(
    (s) => s.src,
  );
  const joomlaJsMatches = scriptSrcList.filter((src) =>
    /\/media\/(system|jui)\/|\/components\/|\/modules\/|joomla/i.test(src),
  );
  methods.javascriptAnalysis = {
    detected: joomlaJsMatches.length > 0,
    details:
      joomlaJsMatches.length > 0
        ? `Matched ${joomlaJsMatches.length} Joomla-like script path(s)`
        : "No Joomla-specific JS paths detected",
    evidence: joomlaJsMatches.slice(0, 6),
  };

  const htmlPatternMatches = [
    /option=com_[a-z0-9_]+/i.test(html),
    /joomla/i.test(html.slice(0, 5000)),
    /\/administrator\//i.test(html),
    /data-joomla/i.test(html),
  ].filter(Boolean).length;
  methods.htmlPattern = {
    detected: htmlPatternMatches > 0,
    details:
      htmlPatternMatches > 0
        ? `Matched ${htmlPatternMatches} Joomla HTML fingerprint(s)`
        : "No Joomla HTML fingerprints detected",
  };

  const probedPaths = await probePathsWithTimeout(
    COMMON_PATHS,
    scanOptions.timeoutMs,
  );
  const existingPaths = probedPaths.filter(
    (probe) => probe.status > 0 && probe.status < 400,
  );
  methods.pathEnumeration = {
    detected: existingPaths.length > 0,
    details: `${existingPaths.length}/${COMMON_PATHS.length} common path(s) responded`,
    evidence: existingPaths
      .map((item) => `${item.path} (${item.status})`)
      .slice(0, 8),
  };

  const serverHeaderCandidates = unique(
    existingPaths
      .map((probe) =>
        [probe.headers.server, probe.headers.poweredBy].join(" ").trim(),
      )
      .filter(Boolean),
  );
  const serverSoftwareSignals = serverHeaderCandidates.slice(0, 5);
  methods.serverSoftware = {
    detected: serverSoftwareSignals.length > 0,
    details:
      serverSoftwareSignals.length > 0
        ? `Detected ${serverSoftwareSignals.length} server software header signal(s)`
        : "No server software headers identified",
    evidence: serverSoftwareSignals,
  };
  const legacyServerMatch = serverSoftwareSignals.find((signal) =>
    /apache\/(2\.[0-2])|iis\/(6|7|8)\b|php\/(5|7\.0|7\.1)\b/i.test(signal),
  );
  if (legacyServerMatch) {
    findings.push({
      type: "Server Software",
      msg: `Potentially outdated server signature observed: ${safeText(legacyServerMatch, 140)}`,
      severity: "Medium",
      recommendation:
        "Validate server software patch level and minimize banner disclosure when possible.",
      locationUrl: window.location.origin,
      locationPath: "/",
    });
  }

  const allIpCandidates = unique([
    ...(networkIntel?.ipAddresses || []),
    isIpAddress(hostname) ? hostname : "",
  ]).filter(Boolean);
  const publicIps = allIpCandidates.filter((ip) => !isPrivateIpv4(ip));
  methods.publicIp = {
    detected: publicIps.length > 0,
    details:
      publicIps.length > 0
        ? `${publicIps.length} public IP address(es) identified`
        : "No public IP determined",
    evidence: publicIps.slice(0, 5),
  };

  methods.subdomainEnumeration = {
    detected: (networkIntel?.subdomains || []).length > 0,
    details:
      (networkIntel?.subdomains || []).length > 0
        ? `${networkIntel.subdomains.length} common subdomain(s) resolved`
        : "No common subdomains resolved",
    evidence: (networkIntel?.subdomains || [])
      .slice(0, 8)
      .map((entry) => `${entry.host} (${(entry.ips || []).join(", ")})`),
  };

  const providerSignals = [];
  if (networkIntel?.hostingProvider) {
    providerSignals.push(
      `${networkIntel.hostingProvider}${networkIntel.providerCountry ? ` (${networkIntel.providerCountry})` : ""}`,
    );
  }
  const cnameHints = (networkIntel?.cnameRecords || []).filter((value) =>
    /cloudfront|azure|amazonaws|heroku|digitalocean|linode|gcp|googlehosted|fastly|cloudflare/i.test(
      value,
    ),
  );
  providerSignals.push(...cnameHints);
  methods.hostingProvider = {
    detected: providerSignals.length > 0,
    details:
      providerSignals.length > 0
        ? "Hosting provider signal identified"
        : "Hosting provider could not be identified",
    evidence: unique(providerSignals).slice(0, 5),
  };

  const sslSignals = [];
  if (window.location.protocol !== "https:") {
    sslSignals.push("Site is not served over HTTPS");
  }
  const hstsPresent = existingPaths.some(
    (probe) => !!probe.headers?.strictTransportSecurity,
  );
  if (!hstsPresent && window.location.protocol === "https:") {
    sslSignals.push("HSTS header was not observed during probing");
  }
  const insecureAssetCount = [
    ...document.querySelectorAll(
      "script[src], link[href], img[src], source[src], iframe[src]",
    ),
  ].filter((el) => {
    const url = el.src || el.href || "";
    return /^http:\/\//i.test(url);
  }).length;
  if (insecureAssetCount > 0) {
    sslSignals.push(`Mixed-content assets detected (${insecureAssetCount})`);
  }
  methods.sslTls = {
    detected: sslSignals.length > 0,
    details:
      sslSignals.length > 0
        ? `${sslSignals.length} SSL/TLS misconfiguration signal(s)`
        : "No obvious SSL/TLS misconfiguration signals detected",
    evidence: sslSignals,
  };
  if (sslSignals.length > 0) {
    findings.push({
      type: "SSL/TLS",
      msg: sslSignals[0],
      severity: window.location.protocol !== "https:" ? "High" : "Medium",
      recommendation:
        "Enforce HTTPS everywhere, enable HSTS, and remove mixed-content dependencies.",
      locationUrl: window.location.href,
      locationPath: window.location.pathname || "/",
    });
  }

  const xmlrpcProbe = probedPaths.find((probe) =>
    /\/xmlrpc(\/index\.php)?\/?$/i.test(probe.path),
  );
  methods.xmlrpc = {
    detected:
      !!xmlrpcProbe &&
      ((xmlrpcProbe.status > 0 && xmlrpcProbe.status < 400) ||
        /xml-rpc|xmlrpc/i.test(xmlrpcProbe.textSnippet || "")),
    details: xmlrpcProbe
      ? `Endpoint status ${xmlrpcProbe.status}`
      : "XML-RPC endpoint did not respond",
    evidence: xmlrpcProbe ? [xmlrpcProbe.path] : [],
  };
  if (methods.xmlrpc.detected) {
    findings.push({
      type: "XML-RPC",
      msg: "XML-RPC endpoint appears accessible and may allow attack-surface expansion.",
      severity: "Medium",
      recommendation: "Disable XML-RPC if unused or strictly restrict access.",
      locationUrl: xmlrpcProbe?.url || `${window.location.origin}/xmlrpc/`,
      locationPath: xmlrpcProbe?.path || "/xmlrpc/",
    });
  }

  const usernameEvidence = [];
  const usernameLocations = [];
  const authorMeta = document.querySelector('meta[name="author"]')?.content;
  if (authorMeta) {
    usernameEvidence.push(`meta author: ${safeText(authorMeta, 80)}`);
    usernameLocations.push({
      url: window.location.href,
      path: window.location.pathname || "/",
      source: "meta[name=author]",
    });
  }
  const relAuthorLinks = [...document.querySelectorAll('a[rel~="author"]')]
    .map((a) => ({
      text: safeText(a.textContent, 80),
      href: a.href || window.location.href,
    }))
    .slice(0, 5);
  for (const authorLink of relAuthorLinks) {
    if (authorLink.text) {
      usernameEvidence.push(`author link: ${authorLink.text}`);
      try {
        const parsed = new URL(authorLink.href, window.location.href);
        usernameLocations.push({
          url: parsed.toString(),
          path: parsed.pathname || "/",
          source: "a[rel~=author]",
        });
      } catch {
        usernameLocations.push({
          url: window.location.href,
          path: window.location.pathname || "/",
          source: "a[rel~=author]",
        });
      }
    }
  }
  const bylineMatch = bodyText.match(
    /\b(by|author)\s*[:\-]\s*([A-Za-z0-9._-]{3,32})/i,
  );
  if (bylineMatch?.[2]) {
    usernameEvidence.push(`text pattern: ${bylineMatch[2]}`);
    usernameLocations.push({
      url: window.location.href,
      path: window.location.pathname || "/",
      source: "body text pattern",
    });
  }
  methods.usernameLeakage = {
    detected: usernameEvidence.length > 0,
    details:
      usernameEvidence.length > 0
        ? `Potential user info found (${usernameEvidence.length} signal(s))`
        : "No obvious username leakage found",
    evidence: usernameEvidence,
  };
  if (methods.usernameLeakage.detected) {
    const primaryLocation = usernameLocations[0] || {
      url: window.location.href,
      path: window.location.pathname || "/",
      source: "document",
    };

    findings.push({
      type: "Username Leakage",
      msg: "Potential author/username information is publicly exposed.",
      severity: scanOptions.usernameLeakageSeverity || "Critical",
      recommendation:
        "Reduce author metadata visibility and harden user enumeration controls.",
      locationUrl: primaryLocation.url,
      locationPath: primaryLocation.path,
      locationSource: primaryLocation.source,
    });
  }

  const authProbes = await probePathsWithTimeout(
    AUTH_SURFACE_PATHS,
    scanOptions.timeoutMs,
  );
  const authReachable = authProbes.filter(
    (probe) => probe.status > 0 && probe.status < 500,
  );
  const authSignals = [];
  if (authReachable.some((probe) => /\/v1\/users/i.test(probe.path))) {
    authSignals.push("User API enumeration endpoint is reachable");
  }
  if (/invalid username|user not found|unknown user/i.test(bodyText)) {
    authSignals.push("Login/reset wording may leak account existence");
  }
  if (
    document.querySelector('form[action*="com_users"] input[name*="return"]')
  ) {
    authSignals.push(
      "Auth return parameter is present and should be validated",
    );
  }
  methods.authSurface = {
    detected: authSignals.length > 0,
    details:
      authSignals.length > 0
        ? `${authSignals.length} user/auth surface signal(s) found`
        : "No obvious user enumeration or auth-surface issue found",
    evidence: unique([
      ...authSignals,
      ...authReachable
        .slice(0, 4)
        .map((probe) => `${probe.path} (${probe.status})`),
    ]),
  };
  if (authSignals.length > 0) {
    const userApiProbe = authReachable.find((probe) =>
      /\/v1\/users/i.test(probe.path),
    );
    findings.push({
      type: "Auth Surface",
      msg: authSignals[0],
      severity: userApiProbe ? "High" : "Medium",
      recommendation:
        "Limit user enumeration vectors and normalize authentication error responses.",
      locationUrl: userApiProbe?.url || window.location.href,
      locationPath: userApiProbe?.path || window.location.pathname || "/",
    });
  }

  const versionCandidates = [
    extractVersion(generatorMeta),
    extractVersion(html),
    ...probedPaths
      .map((probe) => extractVersion(probe.textSnippet))
      .filter(Boolean),
  ].filter(Boolean);
  const version = versionCandidates[0] || null;
  methods.version = {
    detected: !!version,
    details: version
      ? `Detected Joomla version ${version}`
      : "Version could not be fingerprinted",
    evidence: unique(versionCandidates),
  };

  const components = extractComponentsFromHtml(html);
  const componentVersions = extractComponentVersions(components, html);
  methods.component = {
    detected: components.length > 0,
    details:
      components.length > 0
        ? `Detected ${components.length} component(s)`
        : "No component query patterns found",
    evidence: components.slice(0, 10),
  };

  const plugins = extractPluginsFromAssets();
  methods.plugin = {
    detected: plugins.length > 0,
    details:
      plugins.length > 0
        ? `Detected ${plugins.length} plugin asset path(s)`
        : "No plugin asset paths detected",
    evidence: plugins.slice(0, 10),
  };

  const apiProbe = probedPaths.find((probe) =>
    /\/api\/index\.php/i.test(probe.path),
  );
  methods.apiEndpoint = {
    detected: !!apiProbe && apiProbe.status > 0 && apiProbe.status < 500,
    details: apiProbe
      ? `API endpoint responded with status ${apiProbe.status}`
      : "No API endpoint response",
    evidence: apiProbe ? [apiProbe.path] : [],
  };
  if (methods.apiEndpoint.detected && apiProbe?.status === 200) {
    findings.push({
      type: "API Exposure",
      msg: "Public Joomla API endpoint is directly accessible.",
      severity: "Low",
      recommendation:
        "Review public API exposure and require authentication where appropriate.",
      locationUrl: apiProbe.url,
      locationPath: apiProbe.path,
    });
  }

  let apiDocProbes = [];
  if (scanOptions.enableApiDocCrawl) {
    apiDocProbes = await probePathsWithTimeout(
      API_DOC_PATHS,
      scanOptions.timeoutMs,
    );
  }
  const docProbe = apiDocProbes.find(
    (probe) =>
      (probe.status > 0 && probe.status < 400) ||
      /swagger|openapi|redoc/i.test(probe.textSnippet || ""),
  );
  methods.apiDocumentation = {
    detected: !!docProbe,
    details: scanOptions.enableApiDocCrawl
      ? docProbe
        ? `Documentation endpoint responded (${docProbe.status})`
        : "No API documentation endpoint discovered"
      : "Disabled in configuration",
    evidence: docProbe ? [docProbe.path] : [],
  };
  if (docProbe) {
    findings.push({
      type: "API Documentation",
      msg: "API documentation endpoint appears publicly reachable.",
      severity: "Medium",
      recommendation:
        "Restrict documentation endpoints in production environments.",
      locationUrl: docProbe.url,
      locationPath: docProbe.path,
    });
  }

  const backupProbes = await probePathsWithTimeout(
    BACKUP_FILE_PATHS,
    scanOptions.timeoutMs,
  );
  const backupMatches = backupProbes.filter(
    (probe) => probe.status > 0 && probe.status < 400,
  );
  methods.backupFiles = {
    detected: backupMatches.length > 0,
    details:
      backupMatches.length > 0
        ? `${backupMatches.length} possible backup file/path exposure(s)`
        : "No common backup file exposure found",
    evidence: backupMatches.slice(0, 6).map((item) => item.path),
  };
  if (backupMatches.length > 0) {
    findings.push({
      type: "Backup File Exposure",
      msg: "Potential backup file/directory is publicly accessible.",
      severity: "High",
      recommendation:
        "Remove public backup artifacts and restrict backup storage to non-web-accessible paths.",
      locationUrl: backupMatches[0].url,
      locationPath: backupMatches[0].path,
    });
  }

  const secretProbes = await probePathsWithTimeout(
    SECRET_PATHS,
    scanOptions.timeoutMs,
  );
  const secretMatches = secretProbes.filter(
    (probe) =>
      (probe.status > 0 && probe.status < 400) ||
      /DB_PASSWORD|SECRET_KEY|AWS_|PRIVATE KEY|password\s*=|api[_-]?key/i.test(
        probe.textSnippet || "",
      ),
  );
  const inlineSecretPatterns = [
    /AKIA[0-9A-Z]{16}/,
    /(?<![A-Z0-9])[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}(?![A-Z0-9])/,
    /-----BEGIN (RSA|EC|OPENSSH) PRIVATE KEY-----/,
    /DB_PASSWORD\s*[:=]\s*["'][^"']+["']/i,
    /API_KEY\s*[:=]\s*["'][^"']+["']/i,
  ];
  const inlineSecretHit = inlineSecretPatterns.find((pattern) =>
    pattern.test(html.slice(0, 180000)),
  );
  methods.secretDiscovery = {
    detected: secretMatches.length > 0 || !!inlineSecretHit,
    details:
      secretMatches.length > 0 || inlineSecretHit
        ? "Potential secrets were discovered in files or response content"
        : "No obvious secret leakage detected",
    evidence: unique([
      ...secretMatches
        .slice(0, 6)
        .map((probe) => `${probe.path} (${probe.status})`),
      inlineSecretHit ? "inline secret pattern match" : "",
    ]),
  };
  if (methods.secretDiscovery.detected) {
    findings.push({
      type: "Secret Exposure",
      msg: "Potential credentials or keys are exposed via web-accessible files/content.",
      severity: "Critical",
      recommendation:
        "Rotate affected credentials, remove exposed files, and block access to configuration artifacts.",
      locationUrl: secretMatches[0]?.url || window.location.href,
      locationPath: secretMatches[0]?.path || window.location.pathname || "/",
    });
  }

  const misconfigSignals = [];
  const dirListingPattern = /Index of\s*\//i;
  if (dirListingPattern.test(html)) {
    misconfigSignals.push("Directory listing appears enabled");
  }
  if (/phpinfo\(\)/i.test(html)) {
    misconfigSignals.push("phpinfo output signature detected");
  }
  if (/APP_DEBUG|JDEBUG|display_errors/i.test(html.slice(0, 6000))) {
    misconfigSignals.push("Debug-related output detected in response");
  }
  methods.misconfiguration = {
    detected: misconfigSignals.length > 0,
    details:
      misconfigSignals.length > 0
        ? `${misconfigSignals.length} potential misconfiguration signal(s)`
        : "No clear misconfiguration signals detected",
    evidence: misconfigSignals,
  };
  if (misconfigSignals.length > 0) {
    findings.push({
      type: "Misconfiguration",
      msg: misconfigSignals[0],
      severity: "Medium",
      recommendation:
        "Disable debug output, directory indexing, and development diagnostics in production.",
      locationUrl: window.location.href,
      locationPath: window.location.pathname || "/",
    });
  }

  const mfaBypassSignals = [];
  const urlParams = new URL(window.location.href).searchParams;
  if (
    urlParams.has("otp") &&
    ["0", "false", "off"].includes((urlParams.get("otp") || "").toLowerCase())
  ) {
    mfaBypassSignals.push("Query parameter may disable OTP enforcement");
  }
  if (/two[-\s]?factor.*(disabled|off|bypass)/i.test(bodyText)) {
    mfaBypassSignals.push("Page text references disabled or bypassed 2FA");
  }
  if (
    readCookies().some((cookieName) =>
      /remember|trustdevice|mfa_skip|otp/i.test(cookieName),
    )
  ) {
    mfaBypassSignals.push(
      "Persistent auth cookie pattern that may weaken MFA detected",
    );
  }
  methods.mfaBypass = {
    detected: mfaBypassSignals.length > 0,
    details:
      mfaBypassSignals.length > 0
        ? `${mfaBypassSignals.length} potential MFA bypass indicator(s)`
        : "No obvious MFA bypass indicators detected",
    evidence: mfaBypassSignals,
  };
  if (mfaBypassSignals.length > 0) {
    findings.push({
      type: "MFA Bypass Indicator",
      msg: mfaBypassSignals[0],
      severity: "Medium",
      recommendation:
        "Verify MFA policy enforcement for login and session continuation workflows.",
      locationUrl: window.location.href,
      locationPath: window.location.pathname || "/",
    });
  }

  const wafSignals = [];
  const wafHeaderHints = existingPaths
    .map((probe) => [probe.headers.server, probe.headers.poweredBy].join(" "))
    .join(" ");
  if (
    /cloudflare|akamai|imperva|sucuri|f5|barracuda|mod_security|fastly/i.test(
      wafHeaderHints,
    )
  ) {
    wafSignals.push("WAF-like response header pattern detected");
  }
  if (
    readCookies().some((cookieName) =>
      /cf_clearance|ak_bmsc|incap_ses|visid_incap/i.test(cookieName),
    )
  ) {
    wafSignals.push("WAF vendor cookie detected");
  }
  methods.wafDetection = {
    detected: wafSignals.length > 0,
    details:
      wafSignals.length > 0
        ? `${wafSignals.length} WAF indicator(s) identified`
        : "No strong WAF indicators detected",
    evidence: wafSignals,
  };

  const differentialSignals = [];
  if (scanOptions.enableDifferentialProbing) {
    const differentialVariantPaths = DIFFERENTIAL_PATHS.flatMap((path) => [
      path,
      `${path}?format=json`,
      `${path}?option=com_users`,
      `${path}?public=1`,
    ]);
    const differentialProbes = await probePathsWithTimeout(
      differentialVariantPaths,
      scanOptions.timeoutMs,
    );

    for (const basePath of DIFFERENTIAL_PATHS) {
      const candidates = differentialProbes.filter(
        (probe) =>
          probe.path === basePath || probe.path.startsWith(`${basePath}?`),
      );
      const statusSet = unique(candidates.map((probe) => probe.status));
      if (statusSet.length > 1) {
        differentialSignals.push(
          `${basePath} responded inconsistently across variants (${statusSet.join(", ")})`,
        );
      }
    }

    methods.differentialProbing = {
      detected: differentialSignals.length > 0,
      details:
        differentialSignals.length > 0
          ? `${differentialSignals.length} differential response inconsistency signal(s)`
          : "No significant differential anomalies detected",
      evidence: differentialSignals,
    };

    if (differentialSignals.length > 0) {
      findings.push({
        type: "Differential Probing",
        msg: differentialSignals[0],
        severity: "Medium",
        recommendation:
          "Review route-level access controls and normalize security behavior across equivalent request variants.",
        locationUrl: `${window.location.origin}${DIFFERENTIAL_PATHS[0]}`,
        locationPath: DIFFERENTIAL_PATHS[0],
      });
    }
  } else {
    methods.differentialProbing = {
      detected: false,
      details: "Disabled in configuration",
      evidence: [],
    };
  }

  const cookieNames = readCookies();
  const joomlaCookies = cookieNames.filter((name) =>
    /^joomla|joomla[_-]|[a-f0-9]{16,}$/i.test(name),
  );
  methods.cookie = {
    detected: joomlaCookies.length > 0,
    details:
      joomlaCookies.length > 0
        ? `Detected ${joomlaCookies.length} Joomla-like cookie(s)`
        : "No Joomla-specific cookies detected",
    evidence: joomlaCookies.slice(0, 10),
  };

  const webConfigProbe = probedPaths.find(
    (probe) => probe.path === "/web.config",
  );
  methods.webConfig = {
    detected:
      !!webConfigProbe &&
      webConfigProbe.status > 0 &&
      webConfigProbe.status < 400,
    details: webConfigProbe
      ? `/web.config status ${webConfigProbe.status}`
      : "No web.config response",
    evidence: webConfigProbe ? [webConfigProbe.path] : [],
  };
  if (methods.webConfig.detected) {
    findings.push({
      type: "Web.config Exposure",
      msg: "web.config appears directly accessible.",
      severity: "High",
      recommendation:
        "Block direct access to web.config at web server level immediately.",
      locationUrl:
        webConfigProbe?.url || `${window.location.origin}/web.config`,
      locationPath: "/web.config",
    });
  }

  let databaseProbes = [];
  if (scanOptions.enableDatabaseDetection) {
    databaseProbes = await probePathsWithTimeout(
      DATABASE_PATHS,
      scanOptions.timeoutMs,
    );
  }
  const sqlErrorPatterns = [
    /SQL syntax.*MySQL/i,
    /Warning.*mysql_/i,
    /SQLSTATE\[/i,
    /PostgreSQL.*ERROR/i,
    /ODBC SQL Server Driver/i,
  ];
  const bodySqlError = sqlErrorPatterns.find((pattern) =>
    pattern.test(bodyText),
  );
  const dbProbe = databaseProbes.find(
    (probe) =>
      (probe.status > 0 && probe.status < 400) ||
      /DB_PASSWORD|DB_USER|mysql|postgres|sqlite|mariadb/i.test(
        probe.textSnippet || "",
      ),
  );
  methods.database = {
    detected: !!dbProbe || !!bodySqlError,
    details: scanOptions.enableDatabaseDetection
      ? dbProbe
        ? `Potential database exposure via ${dbProbe.path} (${dbProbe.status})`
        : bodySqlError
          ? "SQL error patterns detected in page response"
          : "No obvious database exposure detected"
      : "Disabled in configuration",
    evidence: unique([
      dbProbe?.path,
      bodySqlError ? "SQL error message pattern" : "",
    ]),
  };
  if (methods.database.detected) {
    findings.push({
      type: "Database Exposure",
      msg: "Database-related endpoint or error signal is publicly visible.",
      severity: dbProbe?.path?.includes(".env") ? "Critical" : "High",
      recommendation:
        "Remove exposed dumps/config files and suppress database error details in responses.",
      locationUrl: dbProbe?.url || window.location.href,
      locationPath: dbProbe?.path || window.location.pathname || "/",
    });
  }

  const joomlaSignals = [
    methods.metaTag.detected,
    methods.javascriptAnalysis.detected,
    methods.htmlPattern.detected,
    methods.component.detected,
    methods.plugin.detected,
    methods.pathEnumeration.detected,
  ].filter(Boolean).length;

  const isJoomla = joomlaSignals >= 2;

  if (!isJoomla) {
    findings.push({
      type: "Detection",
      msg: "Joomla fingerprints were weak; site may be non-Joomla or heavily customized.",
      severity: "Info",
      recommendation:
        "Manually verify CMS technology before concluding exposure.",
    });
  }

  const dbContext = await loadVulnerabilityDb();
  const db = dbContext?.db;
  if (version && db?.core?.[version]?.vulnerable) {
    const versionRecord = db.core[version];
    const cveIds = versionRecord.cve || [];
    findings.push({
      type: "Core Version",
      msg: `Detected vulnerable core version ${version}`,
      severity:
        versionRecord.severity?.toLowerCase() === "high"
          ? "High"
          : versionRecord.severity?.toLowerCase() === "medium"
            ? "Medium"
            : "Low",
      recommendation: "Upgrade Joomla core to the latest security release.",
      cve: cveIds,
      cveLinks: buildCveLinks(cveIds),
    });
  }

  if (components.length > 0 && db?.components) {
    for (const component of components) {
      if (db.components[component]) {
        const componentRecord = db.components[component] || {};
        const detectedComponentVersion = componentVersions[component] || null;
        const versionRules = componentRecord.versions || {};
        const matchedRules = Object.entries(versionRules).filter(
          ([constraint]) =>
            detectedComponentVersion &&
            versionSatisfiesConstraint(detectedComponentVersion, constraint),
        );
        const cveIds = unique([
          ...(componentRecord.cve || componentRecord.cves || []),
          ...matchedRules
            .map(([, value]) => {
              if (Array.isArray(value)) {
                return value;
              }
              if (typeof value === "string") {
                const match = value.match(/CVE-[0-9]{4}-[0-9]{4,7}/gi);
                return match || [];
              }
              return [];
            })
            .flat(),
        ]);

        const msgSuffix = detectedComponentVersion
          ? `version ${detectedComponentVersion}`
          : "version unknown";
        findings.push({
          type: "Component",
          msg: `${component} (${msgSuffix}) matched extension intelligence and should be reviewed.`,
          severity: matchedRules.length > 0 ? "High" : "Medium",
          recommendation:
            "Check component version and patch status against vendor advisories.",
          cve: cveIds,
          cveLinks: buildCveLinks(cveIds),
        });
      }
    }
  }

  findings.sort(
    (a, b) => severityWeight(b.severity) - severityWeight(a.severity),
  );

  const riskScore = Math.min(
    100,
    findings.reduce(
      (total, finding) => total + severityWeight(finding.severity),
      0,
    ),
  );

  const methodsList = Object.keys(DETECTION_LABELS).map((key) => ({
    key,
    name: DETECTION_LABELS[key],
    detected: !!methods[key]?.detected,
    details: methods[key]?.details || "No signal",
    evidence: methods[key]?.evidence || [],
  }));

  const summary = isJoomla
    ? `Joomla likely detected with ${joomlaSignals} positive fingerprint signal(s).`
    : "Joomla detection confidence is low.";

  const metricsSnapshot = await persistMetrics({
    scannedAt: now,
    isJoomla,
    findings,
  });

  return {
    scannedAt: now,
    url: window.location.href,
    origin: window.location.origin,
    isJoomla,
    confidence: Math.min(100, joomlaSignals * 15 + (version ? 15 : 0)),
    version,
    summary,
    findings,
    methods: methodsList,
    probedPaths: existingPaths.map((item) => ({
      path: item.path,
      status: item.status,
    })),
    vulnerabilityDb: {
      source: dbContext?.source || "unknown",
      updatedAt: dbContext?.updatedAt || null,
    },
    metrics: {
      totalScansPerWeek: metricsSnapshot.scansByIsoWeek,
      totalScans: metricsSnapshot.totalScans,
      joomlaDetectionRate:
        metricsSnapshot.totalScans > 0
          ? Number(
              (
                (metricsSnapshot.joomlaDetections /
                  metricsSnapshot.totalScans) *
                100
              ).toFixed(2),
            )
          : 0,
      averageFindingsPerSite:
        metricsSnapshot.totalScans > 0
          ? Number(
              (
                metricsSnapshot.totalFindings / metricsSnapshot.totalScans
              ).toFixed(2),
            )
          : 0,
      highSeverityFindingRate:
        metricsSnapshot.totalFindings > 0
          ? Number(
              (
                (metricsSnapshot.highSeverityFindings /
                  metricsSnapshot.totalFindings) *
                100
              ).toFixed(2),
            )
          : 0,
    },
    scanOptions,
    riskScore,
  };
}

chrome.runtime.onMessage.addListener((request, _sender, sendResponse) => {
  if (request.action === "startJoomScan") {
    (async () => {
      try {
        const result = await runJoomlaScan();
        sendResponse(result);
      } catch (error) {
        sendResponse({
          error: error?.message || "Scan failed",
          isJoomla: false,
          findings: [],
          methods: Object.keys(DETECTION_LABELS).map((key) => ({
            key,
            name: DETECTION_LABELS[key],
            detected: false,
            details: "Scan failed",
            evidence: [],
          })),
          riskScore: 0,
        });
      }
    })();
    return true;
  }

  return false;
});

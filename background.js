const DEFAULT_TIMEOUT_MS = 5000;
const DYNAMIC_DB_STORAGE_KEY = "dynamicVulnerabilityDb";
const DYNAMIC_DB_META_KEY = "dynamicVulnerabilityDbMeta";
const DYNAMIC_DB_SOURCES = [
  "https://raw.githubusercontent.com/OWASP/joomscan/master/db/vuln.json",
  "https://raw.githubusercontent.com/OWASP/joomscan/master/db/exploitdb.json",
];
const COMMON_SUBDOMAIN_PREFIXES = [
  "www",
  "api",
  "admin",
  "dev",
  "staging",
  "test",
  "beta",
  "portal",
  "cdn",
  "mail",
  "webmail",
  "m",
];

function normalizePath(path) {
  if (!path) {
    return "/";
  }
  return path.startsWith("/") ? path : `/${path}`;
}

function toAbsoluteUrl(baseUrl, path) {
  const base = new URL(baseUrl);
  return new URL(normalizePath(path), `${base.origin}/`).toString();
}

async function fetchWithTimeout(
  url,
  options = {},
  timeoutMs = DEFAULT_TIMEOUT_MS,
) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(url, {
      ...options,
      signal: controller.signal,
    });
    return response;
  } finally {
    clearTimeout(timer);
  }
}

async function probePath(baseUrl, path, timeoutMs) {
  const url = toAbsoluteUrl(baseUrl, path);
  try {
    let response = await fetchWithTimeout(
      url,
      {
        method: "HEAD",
        credentials: "include",
        redirect: "follow",
        cache: "no-store",
      },
      timeoutMs,
    );

    if (response.status === 405 || response.status === 501) {
      response = await fetchWithTimeout(
        url,
        {
          method: "GET",
          credentials: "include",
          redirect: "follow",
          cache: "no-store",
        },
        timeoutMs,
      );
    }

    // HEAD responses do not include a body, so fetch GET for body-based fingerprinting.
    if (response.status > 0 && response.status < 400) {
      try {
        const getResponse = await fetchWithTimeout(
          url,
          {
            method: "GET",
            credentials: "include",
            redirect: "follow",
            cache: "no-store",
          },
          timeoutMs,
        );
        response = getResponse;
      } catch {
        // Keep HEAD response metadata if GET fails.
      }
    }

    const headers = {
      contentType: response.headers.get("content-type") || "",
      server: response.headers.get("server") || "",
      poweredBy: response.headers.get("x-powered-by") || "",
      strictTransportSecurity:
        response.headers.get("strict-transport-security") || "",
    };

    let textSnippet = "";
    if (
      response.status < 400 &&
      /text|xml|json|javascript|html/i.test(headers.contentType)
    ) {
      const body = await response.text();
      textSnippet = body.slice(0, 800);
    }

    return {
      path: normalizePath(path),
      url,
      ok: response.ok,
      status: response.status,
      redirected: response.redirected,
      headers,
      textSnippet,
    };
  } catch (error) {
    return {
      path: normalizePath(path),
      url,
      ok: false,
      status: 0,
      redirected: false,
      headers: {
        contentType: "",
        server: "",
        poweredBy: "",
        strictTransportSecurity: "",
      },
      textSnippet: "",
      error: error?.message || "Request failed",
    };
  }
}

function looksLikeVulnerabilityDb(data) {
  if (!data || typeof data !== "object") {
    return false;
  }

  return !!(data.core || data.components || data.plugins || data.cves);
}

function storageLocalGet(keys) {
  return new Promise((resolve) => {
    chrome.storage.local.get(keys, (result) => {
      resolve(result || {});
    });
  });
}

function storageLocalSet(value) {
  return new Promise((resolve, reject) => {
    chrome.storage.local.set(value, () => {
      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message));
        return;
      }
      resolve();
    });
  });
}

async function updateDynamicVulnerabilityDb() {
  for (const sourceUrl of DYNAMIC_DB_SOURCES) {
    try {
      const response = await fetchWithTimeout(
        sourceUrl,
        {
          method: "GET",
          cache: "no-store",
        },
        12000,
      );

      if (!response.ok) {
        continue;
      }

      const data = await response.json();
      if (!looksLikeVulnerabilityDb(data)) {
        continue;
      }

      const metadata = {
        source: sourceUrl,
        updatedAt: new Date().toISOString(),
      };

      await storageLocalSet({
        [DYNAMIC_DB_STORAGE_KEY]: data,
        [DYNAMIC_DB_META_KEY]: metadata,
      });

      return {
        ok: true,
        source: sourceUrl,
        updatedAt: metadata.updatedAt,
      };
    } catch {
      // Try the next source.
    }
  }

  return {
    ok: false,
    error:
      "Unable to fetch a valid remote vulnerability database from configured sources.",
  };
}

async function fetchJsonWithTimeout(url, timeoutMs = 8000) {
  const response = await fetchWithTimeout(
    url,
    {
      method: "GET",
      cache: "no-store",
    },
    timeoutMs,
  );

  if (!response.ok) {
    return null;
  }

  try {
    return await response.json();
  } catch {
    return null;
  }
}

async function dnsResolve(hostname, type = "A") {
  if (!hostname) {
    return [];
  }

  const url = `https://dns.google/resolve?name=${encodeURIComponent(hostname)}&type=${encodeURIComponent(type)}`;
  const data = await fetchJsonWithTimeout(url, 9000);
  if (!data || !Array.isArray(data.Answer)) {
    return [];
  }

  return data.Answer.map((answer) =>
    String(answer.data || "").replace(/\.$/, ""),
  ).filter(Boolean);
}

async function collectNetworkIntel(hostname, rootDomain) {
  const resolvedHost = String(hostname || "")
    .trim()
    .toLowerCase();
  const resolvedRoot = String(rootDomain || "")
    .trim()
    .toLowerCase();

  const ipAddresses = await dnsResolve(resolvedHost, "A");
  const cnameRecords = await dnsResolve(resolvedHost, "CNAME");

  let hostingProvider = null;
  let providerCountry = null;
  if (ipAddresses.length > 0) {
    const whois = await fetchJsonWithTimeout(
      `https://ipwho.is/${encodeURIComponent(ipAddresses[0])}`,
      9000,
    );
    if (whois && whois.success !== false) {
      hostingProvider = whois.connection?.org || whois.connection?.isp || null;
      providerCountry = whois.country || null;
    }
  }

  const subdomains = [];
  if (resolvedRoot && resolvedRoot.includes(".")) {
    await Promise.all(
      COMMON_SUBDOMAIN_PREFIXES.map(async (prefix) => {
        const candidate = `${prefix}.${resolvedRoot}`;
        const ips = await dnsResolve(candidate, "A");
        if (ips.length > 0) {
          subdomains.push({ host: candidate, ips: ips.slice(0, 3) });
        }
      }),
    );
  }

  return {
    ipAddresses: [...new Set(ipAddresses)],
    cnameRecords: [...new Set(cnameRecords)],
    subdomains,
    hostingProvider,
    providerCountry,
  };
}

chrome.runtime.onMessage.addListener((request, _sender, sendResponse) => {
  if (request.action === "probePaths") {
    const { baseUrl, paths = [], timeoutMs = DEFAULT_TIMEOUT_MS } = request;

    (async () => {
      const probes = await Promise.all(
        paths.map((path) => probePath(baseUrl, path, timeoutMs)),
      );
      sendResponse({ probes });
    })();

    return true;
  }

  if (request.action === "probeSingle") {
    const { baseUrl, path, timeoutMs = DEFAULT_TIMEOUT_MS } = request;

    (async () => {
      const probe = await probePath(baseUrl, path, timeoutMs);
      sendResponse({ probe });
    })();

    return true;
  }

  if (request.action === "updateDynamicVulnerabilityDb") {
    (async () => {
      const result = await updateDynamicVulnerabilityDb();
      sendResponse(result);
    })();

    return true;
  }

  if (request.action === "getDynamicVulnerabilityDb") {
    (async () => {
      const stored = await storageLocalGet([
        DYNAMIC_DB_STORAGE_KEY,
        DYNAMIC_DB_META_KEY,
      ]);

      sendResponse({
        db: stored[DYNAMIC_DB_STORAGE_KEY] || null,
        meta: stored[DYNAMIC_DB_META_KEY] || null,
      });
    })();

    return true;
  }

  if (request.action === "collectNetworkIntel") {
    const { hostname, rootDomain } = request;

    (async () => {
      const intel = await collectNetworkIntel(hostname, rootDomain);
      sendResponse(intel);
    })();

    return true;
  }

  return false;
});

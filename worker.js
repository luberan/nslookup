// DNS Lookup Tool — Cloudflare Worker (Modules syntax).
// DNS-over-HTTPS resolver: cloudflare-dns.com
// See README.md for the full list of records and the API contract.

const MAX_TLSA_HOSTS = 15;
const MAX_DMARC_QUERIES = 8;
const MAX_DOH_BYTES = 512 * 1024; // Allow for JSON and escaped DNS wire data.
const FETCH_TIMEOUT_MS = 5000;
const LOOKUP_TIMEOUT_MS = 15000;

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (!["/", "/favicon.ico", "/api/dns"].includes(url.pathname)) {
      return json({ error: "Not found." }, 404);
    }
    if (url.pathname !== "/api/dns" && !["GET", "HEAD"].includes(request.method)) {
      return new Response(null, { status: 405, headers: { ...securityHeaders(), allow: "GET, HEAD" } });
    }

    // Favicon — redirect to an external image (with cache); avoids 404 spam in the log
    if (url.pathname === "/favicon.ico") {
      return new Response(null, { status: 301, headers: {
        ...securityHeaders(), location: "https://www.lukasberan.cz/img/logo.png",
      } });
    }

    if (url.pathname === "/api/dns") {
      if (request.method === "OPTIONS") {
        return new Response(null, { status: 204, headers: { ...corsHeaders(), ...securityHeaders() } });
      }
      if (request.method !== "GET") {
        return json({ error: "Method not allowed. Use GET." }, 405, { allow: "GET, OPTIONS" });
      }

      const rawName = url.searchParams.get("name") || "";

      if (!rawName) return json({ error: "Missing ?name parameter" }, 400);

      const name = normalizeDomain(rawName);
      if (!name) {
        return json({ error: "Invalid domain name." }, 400);
      }

      // Optional custom DKIM selectors (comma-separated). Defaults to the
      // Microsoft 365 selectors. Validated & capped to bound subrequests.
      const rawSelectors = (url.searchParams.get("selectors") || "").trim();
      const dkimSelectors = parseDkimSelectors(rawSelectors);
      if (dkimSelectors === null) {
        return json({ error: "Invalid DKIM selector(s)." }, 400);
      }
      const dkimCustom = rawSelectors !== "";
      const lookupOptions = { signal: request.signal, deadline: Date.now() + LOOKUP_TIMEOUT_MS };

      const baseTypes = ["NS", "A", "AAAA", "MX", "TXT"];
      const results = {};

      await Promise.all(
        baseTypes.map(async (type) => {
          results[type] = await dohQuery(name, type, lookupOptions);
        })
      );

      if (baseTypes.every((type) => results[type].error)) {
        return json({
          error: "DNS resolver lookup failed.",
          details: Object.fromEntries(
            baseTypes.map((type) => [type.toLowerCase(), results[type].error])
          ),
        }, 502);
      }

      const resolved = baseTypes.map(type => results[type]).filter(result => !result.error);
      const identity = resolved[0];
      // A stale negative response can disagree with the other RRsets.
      const domainExists = resolved.every(result => result.exists === identity.exists)
        ? identity.exists : null;

      // SPF (from TXT)
      const spf = (results.TXT?.answers || [])
        .map((rr) => rr.data)
        .filter((txt) => /^v=spf1(?: |$)/i.test(txt));

      const mxRecords = [...(results.MX?.answers || [])]
        .sort((left, right) => (left.preference ?? Infinity) - (right.preference ?? Infinity));
      const nullMxRecords = mxRecords.filter(
        (record) => record.preference === 0 && (record.exchange === "." || record.exchange === "")
      );
      const nullMx = nullMxRecords.length === 1 && mxRecords.length === 1;
      const nullMxConflict = nullMxRecords.length > 0 && mxRecords.length > 1;

      // SMTP treats a domain with no MX RRset, but with an address record, as
      // having one implicit MX pointing to itself (RFC 5321 section 5.1).
      const seenMxHosts = new Set();
      const mxCandidates = mxRecords
        .filter((record) => record.exchange && record.exchange !== ".")
        .filter((record) => {
          if (seenMxHosts.has(record.exchange)) return false;
          seenMxHosts.add(record.exchange);
          return true;
        })
        .map((record) => ({
          mx: record.exchange,
          preference: record.preference,
          implicit: false,
        }));
      const addressResults = [results.A, results.AAAA]
        .filter((result) => !result.error && result.status === 0 && result.answers.length);
      const hasAddress = addressResults.length > 0;
      if (domainExists && !mxRecords.length && results.MX.status === 0 && hasAddress) {
        mxCandidates.push({ mx: name, preference: 0, implicit: true });
      }
      const daneCandidates = mxCandidates.slice(0, MAX_TLSA_HOSTS);

      // DKIM: query each selector as both CNAME (Microsoft 365 delegation)
      // and TXT (most other providers publish the key directly as TXT).
      const dkimJobs = dkimSelectors.flatMap((sel) => [
        dohQuery(`${sel}._domainkey.${name}`, "CNAME", lookupOptions),
        dohQuery(`${sel}._domainkey.${name}`, "TXT", lookupOptions),
      ]);
      const tlsaJobs = daneCandidates.map(async ({ mx, implicit }) => {
        const canonicalName = implicit && addressResults.find((result) =>
          result.ad && result.canonicalName !== mx
        )?.canonicalName;
        if (canonicalName) {
          const canonical = await dohQuery(`_25._tcp.${canonicalName}`, "TLSA", lookupOptions);
          if (canonical.error || (canonical.ad && canonical.answers.length)) {
            return { ...canonical, baseDomain: canonicalName };
          }
        }
        return { ...await dohQuery(`_25._tcp.${mx}`, "TLSA", lookupOptions), baseDomain: mx };
      });

      const [dmarcDiscovery, sts, tlsRptQ, bimiQ, dkimRes, tlsaResults] =
        await Promise.all([
          discoverDmarcPolicy(name, domainExists, lookupOptions),
          discoverMtaSts(name, lookupOptions),
          dohQuery(`_smtp._tls.${name}`, "TXT", lookupOptions),
          dohQuery(`default._bimi.${name}`, "TXT", lookupOptions),
          Promise.all(dkimJobs),
          Promise.all(tlsaJobs),
        ]);

      const dmarc = dmarcDiscovery.records;
      const { query: mtaStsQ, records: mtaSts, validation: mtaStsValidation, policy: mtaStsPolicy } = sts;

      if (mtaStsPolicy.valid) {
        const hosts = mxCandidates.map((candidate) => candidate.implicit
          ? results.MX.canonicalName || candidate.mx : candidate.mx);
        const mxError = domainExists === null ? "conflicting DNS responses"
          : nullMxConflict ? "null MX is combined with other MX records"
          : results.MX.error || (!hosts.length && (results.A.error || results.AAAA.error));
        mtaStsPolicy.mxValidation = validateMtaStsMx(mtaStsPolicy.policy, hosts, mxError);
        mtaStsPolicy.valid = mtaStsPolicy.policy.mode === "none"
          || mtaStsPolicy.mxValidation.valid === true;
        if (!mtaStsPolicy.valid) mtaStsPolicy.reason = mtaStsPolicy.mxValidation.reason;
      }

      const tlsRpt = (tlsRptQ.answers || [])
        .map((rr) => rr.data)
        .filter((txt) => /^v=TLSRPTv1[ \t]*;/.test(txt));

      const bimi = (bimiQ.answers || [])
        .map((rr) => rr.data)
        .filter((txt) => /^v=BIMI1(?:[ \t]*;|$)/i.test(txt));

      const dkim = dkimSelectors.map((selector, i) => {
        const cnameQ = dkimRes[i * 2] || {};
        const txtQ = dkimRes[i * 2 + 1] || {};
        const cname = cnameQ.answers || [];
        const txt = (txtQ.answers || [])
          // Keep only TXT that looks like a DKIM key, not the CNAME-chain
          // hostname a TXT query also returns for delegated (M365) selectors.
          .filter((rr) => /(?:^|;)[ \t]*p[ \t]*=/.test(rr.data));
        return {
          selector,
          cname,
          txt,
          dnssec: { cname: !!cnameQ.ad, txt: !!txtQ.ad },
          status: { cname: cnameQ.status ?? null, txt: txtQ.status ?? null },
          errors: { cname: cnameQ.error || null, txt: txtQ.error || null },
        };
      });

      const dane = daneCandidates.map((candidate, i) => ({
        ...candidate,
        tlsaBaseDomain: tlsaResults[i]?.baseDomain || candidate.mx,
        tlsa: tlsaResults[i]?.answers || [],
        // Keep TLSA authentication separate from how the destination was selected.
        mxDnssec: results.MX.ad && (!candidate.implicit || addressResults.every(result => result.ad)),
        dnssec: !!tlsaResults[i]?.ad,
        status: tlsaResults[i]?.status ?? null,
        error: tlsaResults[i]?.error || null,
      }));

      return json({
        domain: name,
        domainExists,
        canonicalName: identity.canonicalName,
        aliases: identity.aliases,
        aliasTargetMissing: identity.nxdomain && identity.aliases.length > 0,
        ns: results.NS?.answers || [],
        a: results.A?.answers || [],
        aaaa: results.AAAA?.answers || [],
        mx: mxRecords,
        nullMx,
        nullMxConflict,
        spf,
        dkim,
        dkimCustom,
        dmarc,
        dmarcDiscovery,
        mtaSts,
        mtaStsValidation,
        mtaStsPolicy,
        tlsRpt,
        bimi,
        dane,
        daneMeta: {
          candidates: mxCandidates.length,
          checked: daneCandidates.length,
          truncated: mxCandidates.length > daneCandidates.length,
          limit: MAX_TLSA_HOSTS,
          implicitMx: mxCandidates.some((candidate) => candidate.implicit),
        },
        // Summary of DNSSEC status for the basic queries (AD bit from DoH)
        dnssec: {
          ns: !!results.NS?.ad,
          a: !!results.A?.ad,
          aaaa: !!results.AAAA?.ad,
          mx: !!results.MX?.ad,
          txt: !!results.TXT?.ad,
          dmarc: !!dmarcDiscovery.dnssec,
          mtaStsTxt: !!mtaStsQ.ad,
          tlsRpt: !!tlsRptQ.ad,
          bimi: !!bimiQ.ad,
        },
        // DoH status codes (3 = NXDOMAIN, 2 = SERVFAIL, 0 = OK)
        status: {
          ns: results.NS?.status ?? null,
          a: results.A?.status ?? null,
          aaaa: results.AAAA?.status ?? null,
          mx: results.MX?.status ?? null,
          txt: results.TXT?.status ?? null,
          dmarc: dmarcDiscovery.status,
          mtaStsTxt: mtaStsQ.status ?? null,
          tlsRpt: tlsRptQ.status ?? null,
          bimi: bimiQ.status ?? null,
        },
        errors: {
          ns: results.NS?.error || null,
          a: results.A?.error || null,
          aaaa: results.AAAA?.error || null,
          mx: results.MX?.error || null,
          txt: results.TXT?.error || null,
          dmarc: dmarcDiscovery.error,
          mtaStsTxt: mtaStsQ.error || null,
          tlsRpt: tlsRptQ.error || null,
          bimi: bimiQ.error || null,
        },
      });
    }

    // Root page – UI
    return new Response(request.method === "HEAD" ? null : HTML, { headers: htmlHeaders(url.origin) });
  },
};

// ---------- Validation ----------

function normalizeDomain(raw) {
  // The URL hostname parser provides IDN -> A-label conversion, but the API
  // accepts a domain only, not URL syntax that could silently change its host.
  if (/[%@/:?#\\\s\x00-\x1f\x7f]/.test(raw)) return null;
  try {
    const hostname = new URL(`http://${raw}`).hostname.toLowerCase().replace(/\.$/, "");
    if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostname)) return null;
    return isValidDomain(hostname) ? hostname : null;
  } catch {
    return null;
  }
}

function isValidHostname(name) {
  if (!name || name.length > 253 || validIpv4(name)) return false;
  const label = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/i;
  return name.split(".").every(part => label.test(part));
}

// Cloudflare publishes `_dc-mx.<hash>.<domain>` exchanges for proxied mail
// hosts. Underscores are not valid anywhere else in an SMTP hostname.
function isValidMxExchange(name) {
  return name.length <= 253 && isValidHostname(name.replace(/^_dc-mx\./, ""));
}

// The two-label minimum applies to user input. An MX target can be a TLD.
function isValidDomain(name) {
  return isValidHostname(name) && name.includes(".");
}

// Parses the optional `selectors` query param (comma-separated DKIM selectors).
// Returns the Microsoft 365 defaults when empty, null when any selector is
// invalid, otherwise the validated list (deduplicated, capped at 5).
function parseDkimSelectors(raw) {
  const DEFAULTS = ["selector1", "selector2"];
  if (!raw) return DEFAULTS;
  const list = [
    ...new Set(raw.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean)),
  ];
  if (!list.length) return null;
  const label = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/i;
  const valid = list.every(
    (s) => s.length <= 253 && s.split(".").every((l) => label.test(l))
  );
  if (!valid) return null;
  return list.slice(0, 5);
}

function dmarcTreeTargets(domain) {
  const labels = domain.split(".");
  const targets = [domain];
  let remaining = labels.length <= MAX_DMARC_QUERIES
    ? labels.slice(1)
    : labels.slice(-(MAX_DMARC_QUERIES - 1));
  while (remaining.length && targets.length < MAX_DMARC_QUERIES) {
    targets.push(remaining.join("."));
    remaining = remaining.slice(1);
  }
  return targets;
}

function hasDmarcVersion(record) {
  const first = record.split(";", 1)[0];
  return /^[vV][ \t]*=[ \t]*DMARC1[ \t]*$/.test(first);
}

// RFC 9989 allows only spaces and tabs around DMARC tags. String.trim() would
// also strip line breaks and no-break spaces, hiding a malformed tag.
function trimWsp(value) {
  let start = 0;
  let end = value.length;
  while (start < end && " \t".includes(value[start])) start++;
  while (end > start && " \t".includes(value[end - 1])) end--;
  return value.slice(start, end);
}

function parseDmarcRecord(record) {
  const fields = record.split(";");
  const warnings = [];
  const tags = Object.create(null);
  for (const rawField of fields) {
    const field = trimWsp(rawField);
    if (!field) continue;
    const match = /^([A-Za-z]+)[ \t]*=[ \t]*(.*)$/s.exec(field);
    if (!match) {
      warnings.push("ignored malformed DMARC field");
      continue;
    }
    const key = match[1].toLowerCase();
    if (!["v", "p", "sp", "np", "psd", "t", "adkim", "aspf", "rua", "ruf", "fo"].includes(key)) continue;
    const value = trimWsp(match[2]);
    // Keep invalid policy values for the reporting-only fallback below.
    if (!/^[\x20-\x3A\x3C-\x7E]+$/.test(value) && !["p", "sp", "np"].includes(key)) {
      warnings.push(`ignored malformed ${key} tag`);
      continue;
    }
    if (Object.hasOwn(tags, key)) {
      return { valid: false, reason: `duplicate DMARC tag: ${key}` };
    }
    tags[key] = value;
  }
  if (tags.v !== "DMARC1" || fields[0].trim().split("=", 1)[0].trim().toLowerCase() !== "v") {
    return { valid: false, reason: "DMARC record must begin with v=DMARC1" };
  }

  let invalidPolicy = !Object.hasOwn(tags, "p");
  if (invalidPolicy) warnings.push("missing p tag");
  const choices = {
    p: new Set(["none", "quarantine", "reject"]),
    sp: new Set(["none", "quarantine", "reject"]),
    np: new Set(["none", "quarantine", "reject"]),
    psd: new Set(["y", "n", "u"]),
    t: new Set(["y", "n"]),
    adkim: new Set(["r", "s"]),
    aspf: new Set(["r", "s"]),
  };
  for (const [key, allowed] of Object.entries(choices)) {
    if (Object.hasOwn(tags, key)) {
      const normalized = tags[key].toLowerCase();
      if (allowed.has(normalized)) {
        tags[key] = normalized;
      } else {
        warnings.push(`ignored invalid ${key} tag`);
        if (["p", "sp", "np"].includes(key)) invalidPolicy = true;
        delete tags[key];
      }
    }
  }
  let applicable = true;
  if (invalidPolicy) {
    const hasReportingUri = (tags.rua || "").split(",").some((value) => {
      const uri = value.trim().replace(/!\d+[kmgt]?$/i, "");
      if (!uri || /[\s\\!<>"\x60{}|^]/.test(uri) || /%(?![0-9a-f]{2})/i.test(uri)) return false;
      try {
        const parsed = new URL(uri);
        if (parsed.protocol === "mailto:") return /^[^@]+@[^@]+$/.test(parsed.pathname);
        return parsed.pathname !== "";
      } catch {
        return false;
      }
    });
    applicable = hasReportingUri;
    if (hasReportingUri) {
      tags.p = "none";
      delete tags.sp;
      delete tags.np;
      warnings.push("invalid policy tags: using p=none for reporting only");
    } else {
      warnings.push("invalid policy tags without a valid rua URI: DMARC does not apply");
    }
  }
  return { valid: true, applicable, tags, warnings };
}

function applyDmarcTestMode(policy, testing) {
  if (!testing || policy === "none") return policy;
  return policy === "reject" ? "quarantine" : "none";
}

function finalizeDmarcDiscovery(domain, domainExists, queries, selected, error = null) {
  if (!selected || error) {
    return {
      found: false,
      valid: false,
      records: [],
      policyDomain: null,
      organizationalDomain: null,
      source: null,
      inherited: false,
      requestedPolicy: null,
      effectivePolicy: null,
      testing: false,
      dnssec: !error && queries.length > 0 && queries.every((query) => query.dnssec),
      status: queries.at(-1)?.status ?? null,
      error,
      queries,
      warnings: [],
    };
  }

  const { target, raw, parsed, query } = selected;
  const inherited = target !== domain;
  const source = !inherited ? "author" : parsed.tags.psd === "y" ? "psd" : "organizational";
  let organizationalDomain = null;
  if (source === "organizational") {
    organizationalDomain = target;
  } else if (source === "psd") {
    const domainLabels = domain.split(".");
    const psdLabelCount = target.split(".").length;
    organizationalDomain = domainLabels.length > psdLabelCount
      ? domainLabels.slice(-(psdLabelCount + 1)).join(".")
      : domain;
  }

  const ambiguous = inherited && domainExists === null && parsed.tags.np
    && parsed.tags.np !== (parsed.tags.sp || parsed.tags.p);
  if (ambiguous) parsed.warnings.push("conflicting DNS responses: cannot choose between np and the existing subdomain policy");
  let requestedPolicy = null;
  if (parsed.applicable && !ambiguous) {
    requestedPolicy = inherited
      ? (domainExists === false && parsed.tags.np) || parsed.tags.sp || parsed.tags.p
      : parsed.tags.p;
  }
  const testing = requestedPolicy !== null && parsed.tags.t === "y";
  return {
    found: true,
    valid: parsed.applicable,
    records: [raw],
    tags: parsed.tags,
    policyDomain: target,
    organizationalDomain,
    source,
    inherited,
    requestedPolicy,
    effectivePolicy: applyDmarcTestMode(requestedPolicy, testing),
    testing,
    dnssec: queries.every(item => item.dnssec),
    status: query.status,
    error: null,
    queries,
    warnings: parsed.warnings,
  };
}

async function discoverDmarcPolicy(domain, domainExists, lookupOptions) {
  const queries = [];
  const discovered = [];
  const targets = dmarcTreeTargets(domain);

  for (let index = 0; index < targets.length; index++) {
    const target = targets[index];
    const qname = `_dmarc.${target}`;
    // This owner cannot exist in DNS. Its parent can still publish a policy.
    if (qname.length > 253) continue;
    const result = await dohQuery(qname, "TXT", lookupOptions);
    const records = (result.answers || []).map((answer) => answer.data);
    const candidates = records.filter(hasDmarcVersion);
    let parsed = null;
    let warning = null;
    if (candidates.length === 1) {
      parsed = parseDmarcRecord(candidates[0]);
      if (!parsed.valid) warning = parsed.reason;
    } else if (candidates.length > 1) {
      warning = "multiple DMARC policy records were discarded";
    }

    const query = {
      domain: target,
      qname,
      status: result.status ?? null,
      dnssec: !!result.ad,
      error: result.error || null,
      recordCount: candidates.length,
      valid: !!parsed?.valid,
      warning,
    };
    queries.push(query);
    if (result.error) {
      return finalizeDmarcDiscovery(domain, domainExists, queries, null, result.error);
    }

    if (parsed?.valid) {
      const entry = { target, raw: candidates[0], parsed, query };
      if (index === 0) {
        return finalizeDmarcDiscovery(domain, domainExists, queries, entry);
      }
      discovered.push(entry);
      if (parsed.tags.psd === "y" || parsed.tags.psd === "n") break;
    }
  }

  let selected = discovered.at(-1) || null;
  if (selected?.parsed.tags.psd === "y") {
    const organizationalDomain = domain.split(".")
      .slice(-(selected.target.split(".").length + 1)).join(".");
    selected = discovered.find((entry) => entry.target === organizationalDomain) || selected;
  }
  return finalizeDmarcDiscovery(domain, domainExists, queries, selected);
}

async function discoverMtaSts(name, lookupOptions) {
  const query = await dohQuery(`_mta-sts.${name}`, "TXT", lookupOptions);
  const records = query.answers.map((rr) => rr.data)
    .filter((txt) => /^v=STSv1(?:[ \t]*;|$)/.test(txt));
  const validation = validateMtaStsTxt(records);
  const policy = validation.valid ? await fetchMtaStsPolicy(name, lookupOptions) : {
    found: false,
    valid: false,
    skipped: true,
    reason: query.error ? `MTA-STS TXT lookup failed: ${query.error}` : `policy not fetched: ${validation.reason}`,
  };
  return { query, records, validation, policy };
}

function validateMtaStsTxt(records) {
  const found = records.length > 0;
  const candidates = records.filter((record) => /^v=STSv1[ \t]*;/.test(record));
  if (candidates.length !== 1) {
    return {
      found,
      valid: false,
      reason: candidates.length
        ? "multiple valid-version MTA-STS TXT records"
        : "valid-version MTA-STS TXT record not found",
    };
  }

  const record = candidates[0];
  if (/[^\t\x20-\x7e]/.test(record)) {
    return { found: true, valid: false, reason: "invalid MTA-STS TXT character", record };
  }
  const fields = record.split(";");
  if (fields.at(-1)?.trim() === "") fields.pop();
  if (fields.shift()?.trim() !== "v=STSv1" || fields.some((field) => !field.trim())) {
    return { found: true, valid: false, reason: "invalid MTA-STS TXT syntax", record };
  }

  let id = null;
  for (const rawField of fields) {
    const field = rawField.trim();
    const match = /^([A-Za-z0-9][A-Za-z0-9_.-]{0,31})=([\x21-\x3A\x3C\x3E-\x7E]+)$/.exec(field);
    if (!match) return { found: true, valid: false, reason: "invalid MTA-STS TXT field", record };
    if (match[1] === "id" && id === null) {
      if (!/^[A-Za-z0-9]{1,32}$/.test(match[2])) {
        return { found: true, valid: false, reason: "invalid MTA-STS id", record };
      }
      id = match[2];
    }
  }

  return id === null
    ? { found: true, valid: false, reason: "MTA-STS TXT record is missing id", record }
    : { found: true, valid: true, record, id };
}

// ---------- Headers ----------

function corsHeaders() {
  return {
    "access-control-allow-origin": "*",
    "access-control-allow-methods": "GET, OPTIONS",
    "access-control-allow-headers": "content-type",
    "access-control-max-age": "86400",
  };
}

function securityHeaders() {
  return {
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "strict-transport-security": "max-age=31536000; includeSubDomains",
  };
}

function htmlHeaders(origin) {
  // Cloudflare reads the response header and nonces its injected detection script.
  const nonce = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(18))));
  return {
    "content-type": "text/html; charset=utf-8",
    "cache-control": "no-store",
    "content-security-policy":
      `default-src 'self'; script-src 'nonce-${nonce}' 'sha256-iUCMbbq2l0DxwXgleOoLmxTOu3Liu3S5VnG5iCLmhHY=' ${origin}/cdn-cgi/challenge-platform/; style-src 'sha256-juXUtFxD5stU5VJQpx+FKTyuvupGan0scZIEJ2gA5sE='; connect-src 'self'; img-src 'self' data: https://www.lukasberan.cz; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`,
    "x-frame-options": "DENY",
    ...securityHeaders(),
  };
}

const DNS_TYPE_CODES = {
  A: 1,
  NS: 2,
  CNAME: 5,
  MX: 15,
  TXT: 16,
  AAAA: 28,
  TLSA: 52,
};

const DNS_STATUS_NAMES = {
  1: "FORMERR",
  2: "SERVFAIL",
  4: "NOTIMP",
  5: "REFUSED",
};

// Only expose diagnostics we construct, never platform or JSON parser messages.
class DnsError extends Error {}

function dnsStatusError(status) {
  if (status === 0 || status === 3) return null;
  return `DNS ${DNS_STATUS_NAMES[status] || `status ${status}`} (${status})`;
}

// DNS-over-HTTPS JSON query against cloudflare-dns.com
// `do=1` — request that the resolver returns the AD (Authenticated Data) bit for DNSSEC.
async function dohQuery(qname, type, lookupOptions) {
  if (qname.length > 253) {
    return { status: null, ad: false, error: "DNS query name exceeds 253 characters", answers: [] };
  }
  const endpoint =
    `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(qname)}` +
    `&type=${encodeURIComponent(type)}&do=1`;
  const timeout = createLookupTimeout(lookupOptions);
  try {
    timeout.signal.throwIfAborted();
    const res = await fetch(endpoint, {
      headers: { Accept: "application/dns-json" },
      redirect: "manual",
      signal: timeout.signal,
    });
    if (res.status !== 200) {
      await res.body?.cancel();
      return { status: null, ad: false, error: `DoH ${type} HTTP ${res.status}`, answers: [] };
    }
    const raw = await readCapped(res, MAX_DOH_BYTES);
    if (raw === null) throw new DnsError(`DoH ${type} response too large`);
    return parseDohResponse(JSON.parse(raw), qname, type);
  } catch (err) {
    // Network / JSON errors must not reject the surrounding Promise.all and
    // turn the whole request into an uncaught 500.
    return {
      status: null,
      ad: false,
      error: err?.name === "TimeoutError" ? `DoH ${type} timeout`
        : err?.name === "AbortError" ? `DoH ${type} cancelled`
          : err instanceof DnsError ? err.message : `DoH ${type} fetch or decoding failed`,
      answers: [],
    };
  } finally {
    timeout.dispose();
  }
}

function parseDohResponse(data, qname, type) {
  if (!Number.isInteger(data?.Status) || data.Status < 0 || data.Status > 4095
    || (data.Answer != null && !Array.isArray(data.Answer))
    || (data.TC != null && typeof data.TC !== "boolean")
    || (data.Question != null && (!Array.isArray(data.Question) || data.Question.length !== 1
      || data.Question[0]?.type !== DNS_TYPE_CODES[type] || typeof data.Question[0].name !== "string"
      || trimDot(data.Question[0].name).toLowerCase() !== qname.toLowerCase()))) {
    throw new DnsError(`Invalid DoH ${type} response`);
  }
  if (data.TC === true) throw new DnsError(`Truncated DoH ${type} response`);
  const error = dnsStatusError(data.Status);
  if (error) return { status: data.Status, ad: false, error, answers: [] };
  const records = data.Answer || [];
  if (records.some((rr) => !rr || typeof rr.data !== "string" || !Number.isInteger(rr.TTL)
    || rr.TTL < 0 || rr.TTL > 0xffffffff || !Number.isInteger(rr.type) || typeof rr.name !== "string" || !rr.name)) {
    throw new DnsError(`Invalid DoH ${type} answer`);
  }
  const cnameRecords = new Map();
  for (const rr of records) {
    if (rr.type !== DNS_TYPE_CODES.CNAME) continue;
    const owner = trimDot(rr.name).toLowerCase();
    const target = trimDot(rr.data).toLowerCase();
    if (!validDnsTarget(target) || (cnameRecords.has(owner) && cnameRecords.get(owner).target !== target)) {
      throw new DnsError("Invalid DoH CNAME answer");
    }
    cnameRecords.set(owner, { target, ttl: rr.TTL });
  }
  const aliases = [];
  const visited = new Set();
  let canonicalName = trimDot(qname).toLowerCase();
  while (cnameRecords.has(canonicalName)) {
    if (visited.has(canonicalName)) throw new DnsError(`DoH ${type} CNAME loop`);
    visited.add(canonicalName);
    const alias = cnameRecords.get(canonicalName);
    aliases.push({ name: canonicalName, ...alias });
    canonicalName = alias.target;
  }
  if (type !== "CNAME" && records.some(rr =>
    rr.type === DNS_TYPE_CODES[type] && visited.has(trimDot(rr.name).toLowerCase())
  )) {
    throw new DnsError("Conflicting data at a CNAME owner");
  }
  const answerOwner = type === "CNAME" ? qname.toLowerCase() : canonicalName;
  const answers = records
    // A JSON DoH response can include a CNAME chain before the requested
    // records. Keep only the requested RR type so the API shape stays true.
    .filter((answer) => answer.type === DNS_TYPE_CODES[type] && trimDot(answer.name).toLowerCase() === answerOwner)
    .map((a) => simplifyAnswer(type, a));
  if (data.Status === 3 && answers.length && type !== "CNAME") {
    throw new DnsError(`Contradictory DoH ${type} NXDOMAIN answer`);
  }
  return {
    status: data.Status,
    ad: data.AD === true,
    nxdomain: data.Status === 3,
    exists: data.Status === 0 || aliases.length > 0,
    canonicalName,
    aliases,
    answers,
    error: null,
  };
}

function createLookupTimeout({ signal, deadline = Infinity } = {}) {
  const controller = new AbortController();
  const abort = () => controller.abort(signal.reason);
  if (signal?.aborted) abort();
  else signal?.addEventListener("abort", abort, { once: true });
  const remaining = Math.min(FETCH_TIMEOUT_MS, deadline - Date.now());
  const expire = () => controller.abort(new DOMException("Lookup timed out", "TimeoutError"));
  let timer;
  if (remaining <= 0) expire();
  else if (!controller.signal.aborted) timer = setTimeout(expire, remaining);
  return {
    signal: controller.signal,
    dispose() {
      clearTimeout(timer);
      signal?.removeEventListener("abort", abort);
    },
  };
}

async function fetchMtaStsPolicy(domain, lookupOptions) {
  // Defense-in-depth: domain is already validated, but re-check before use in URL
  if (!isValidDomain(domain)) return { found: false, valid: false, reason: "invalid domain" };

  const MAX_BYTES = 64 * 1024; // RFC 8461: policy SHOULD be <= 64KB
  const policyHost = `mta-sts.${domain}`;
  if (!isValidDomain(policyHost)) {
    return { found: false, valid: false, reason: "MTA-STS policy hostname is too long" };
  }
  const timeout = createLookupTimeout(lookupOptions);
  const url = `https://${policyHost}/.well-known/mta-sts.txt`;

  try {
    timeout.signal.throwIfAborted();
    // RFC 8461 §3.3 forbids following redirects when retrieving an MTA-STS
    // policy. We use `manual` so an attacker-controlled `mta-sts.<domain>`
    // cannot redirect us to an arbitrary target (SSRF / open-proxy hardening);
    // a redirect is reported instead of followed.
    const res = await fetch(url, {
      headers: {
        Accept: "text/plain",
        "User-Agent": "Mozilla/5.0 (compatible; DNSLookupTool/1.0; +https://www.lukasberan.cz/)",
      },
      redirect: "manual",
      signal: timeout.signal,
      cache: "no-store",
    });

    if (res.status >= 300 && res.status < 400) {
      await res.body?.cancel();
      const location = res.headers.get("location") || "";
      return {
        found: false,
        valid: false,
        reason: "policy uses an HTTP redirect (RFC 8461 forbids following it)",
        url,
        redirect: location,
      };
    }

    if (res.status !== 200) {
      await res.body?.cancel();
      return {
        found: res.status >= 200 && res.status < 300,
        valid: false,
        reason: `HTTP ${res.status} (expected 200)`,
        url,
      };
    }

    const ct = (res.headers.get("content-type") || "").toLowerCase();
    const ctOk = ct.split(";", 1)[0].trim() === "text/plain";
    if (!ctOk) {
      await res.body?.cancel();
      return {
        found: true,
        valid: false,
        reason: "invalid Content-Type (expected text/plain)",
        url,
        contentType: ct,
      };
    }

    let raw;
    try {
      raw = await readCapped(res, MAX_BYTES);
    } catch (error) {
      if (!(error instanceof InvalidEncodingError)) throw error;
      return { found: true, valid: false, reason: "invalid UTF-8 in MTA-STS policy", url };
    }
    if (raw === null) {
      return { found: true, valid: false, reason: "policy too large (> 64KB)", url };
    }

    const parsed = parseMtaStsPolicy(raw);
    if (!parsed.valid) {
      return {
        found: true,
        valid: false,
        reason: parsed.reason,
        url,
        raw,
        contentType: ct,
      };
    }

    return {
      found: true,
      valid: true,
      syntaxValid: true,
      tlsChecked: false,
      policy: parsed.policy,
      raw,
      url,
      contentType: ct,
      contentTypeOk: true,
    };
  } catch (err) {
    return {
      found: false,
      valid: false,
      reason: err?.name === "TimeoutError" ? "timeout"
        : err?.name === "AbortError" ? "cancelled" : "policy fetch or decoding failed",
      url,
    };
  } finally {
    timeout.dispose();
  }
}

function parseMtaStsPolicy(raw) {
  const lines = raw.split(/\r?\n/);
  if (lines.at(-1) === "") lines.pop();
  if (!lines.length || lines.some((line) => !line)) {
    return { valid: false, reason: "invalid blank line in MTA-STS policy" };
  }

  const policy = Object.create(null);
  for (const line of lines) {
    let end = line.length;
    while (line[end - 1] === " " || line[end - 1] === "\t") end--;
    const match = /^([A-Za-z0-9][A-Za-z0-9_.-]{0,31}):[ \t]*([^ \t].*)$/s.exec(line.slice(0, end));
    if (!match || /[\u0000-\u001f\u007f]/.test(match[2])) {
      return { valid: false, reason: "invalid MTA-STS policy field" };
    }
    const [, key, value] = match;
    if (key === "mx") {
      (policy.mx || (policy.mx = [])).push(value);
    } else if (!Object.hasOwn(policy, key)) {
      policy[key] = value;
    }
  }

  if (policy.version !== "STSv1") {
    return { valid: false, reason: "MTA-STS policy version must be STSv1" };
  }
  if (!new Set(["enforce", "testing", "none"]).has(policy.mode)) {
    return { valid: false, reason: "invalid MTA-STS policy mode" };
  }
  if (!/^\d{1,10}$/.test(policy.max_age || "") || Number(policy.max_age) > 31557600) {
    return { valid: false, reason: "invalid MTA-STS policy max_age" };
  }
  if (policy.mode !== "none" && (!policy.mx || !policy.mx.length)) {
    return { valid: false, reason: "MTA-STS policy requires at least one mx" };
  }
  if ((policy.mx || []).some((pattern) => {
    const hostname = pattern.startsWith("*.") ? pattern.slice(2) : pattern;
    return !isValidHostname(hostname);
  })) {
    return { valid: false, reason: "invalid MTA-STS mx pattern" };
  }

  return { valid: true, policy };
}

function validateMtaStsMx(policy, hosts, error) {
  if (policy.mode === "none") {
    return { checked: false, valid: null, hosts: [], reason: "policy mode is none" };
  }
  if (error || !hosts.length) {
    return {
      checked: false, valid: null, hosts: [],
      reason: error ? `MX discovery failed: ${error}` : "no receiving MX hosts were found",
    };
  }
  const patterns = new Set(policy.mx.map(pattern => pattern.toLowerCase()));
  const matches = hosts.map((host) => {
    const hostname = trimDot(host).toLowerCase();
    const dot = hostname.indexOf(".");
    const matched = patterns.has(hostname) || (dot >= 0 && patterns.has("*" + hostname.slice(dot)));
    return { mx: host, matched };
  });
  const valid = matches.every((host) => host.matched);
  return {
    checked: true, valid, hosts: matches,
    reason: valid ? null : "policy MX patterns do not match all receiving MX hosts",
  };
}

class InvalidEncodingError extends Error {}

// Reads a response body as UTF-8 text, aborting once `maxBytes` is exceeded so
// an oversized or hostile response can never be fully buffered into memory.
// Returns null when the cap is exceeded.
async function readCapped(res, maxBytes) {
  if (Number(res.headers.get("content-length")) > maxBytes) {
    await res.body?.cancel();
    return null;
  }
  const reader = res.body?.getReader();
  if (!reader) return "";
  // Keep a byte order mark: neither JSON nor the MTA-STS grammar allows one.
  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  function decode(chunk) {
    try {
      return decoder.decode(chunk, { stream: chunk !== undefined });
    } catch {
      throw new InvalidEncodingError();
    }
  }
  let text = "";
  let received = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      received += value.byteLength;
      if (received > maxBytes) {
        await reader.cancel();
        return null;
      }
      text += decode(value);
    }
    return text + decode();
  } catch (error) {
    await reader.cancel().catch(() => {});
    throw error;
  } finally {
    reader.releaseLock();
  }
}

function validDnsTarget(name) {
  // Unlike SMTP hostnames, CNAME targets can contain service labels.
  return name.length <= 253 && name.split(".").every(label => /^[a-z0-9_-]{1,63}$/i.test(label));
}

function validIpv4(address) {
  const parts = address.split(".");
  return parts.length === 4 && parts.every(part => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255);
}

function validIpv6(address) {
  if (!/^[\da-f:.]{2,45}$/i.test(address)) return false;
  try {
    return new URL("https://[" + address + "]/").hostname.startsWith("[");
  } catch {
    return false;
  }
}

function simplifyAnswer(type, a) {
  if ((type === "A" && !validIpv4(a.data)) || (type === "AAAA" && !validIpv6(a.data))
    || (type === "NS" && !validDnsTarget(trimDot(a.data)))) {
    throw new DnsError("Invalid DoH " + type + " answer");
  }
  if (type === "MX") {
    const m = /^(\d{1,5})[ \t]+(\S+)$/.exec(a.data);
    if (!m || Number(m[1]) > 65535) throw new DnsError("Invalid DoH MX answer");
    const exchange = trimDot(m[2]).toLowerCase();
    const preference = Number(m[1]);
    const valid = m[2] === "." ? preference === 0 : isValidMxExchange(exchange);
    if (!valid) {
      throw new DnsError(`Invalid DoH MX exchange: ${a.data}`);
    }
    return { preference, exchange, ttl: a.TTL };
  }
  if (type === "TLSA") {
    const p = (a.data || "").trim().split(/\s+/);
    // Cloudflare also uses DNS presentation-format parentheses for long hashes.
    const digest = p.slice(3).join("");
    const certData = digest.startsWith("(") && digest.endsWith(")") ? digest.slice(1, -1) : digest;
    const valid = p.length >= 4
      && /^[0-3]$/.test(p[0])
      && /^[0-1]$/.test(p[1])
      && /^[0-2]$/.test(p[2])
      && /^(?:[0-9a-f]{2})+$/i.test(certData)
      && (p[2] !== "1" || certData.length === 64)
      && (p[2] !== "2" || certData.length === 128);
    if (!valid) {
      // Malformed / incomplete TLSA data — return raw payload for debugging
      return { error: "malformed TLSA", raw: a.data, ttl: a.TTL };
    }
    return {
      usage: Number(p[0]),
      selector: Number(p[1]),
      matchingType: Number(p[2]),
      certData,
      ttl: a.TTL,
    };
  }
  if (type === "TXT") return { data: normalizeTxt(a.data), ttl: a.TTL };
  return { data: trimDot(a.data), ttl: a.TTL };
}

function trimDot(s) {
  return typeof s === "string" && s.endsWith(".") ? s.slice(0, -1) : s;
}

// Normalizes DoH TXT data:
// DoH JSON returns a multi-string TXT as a sequence of quoted strings
// separated by spaces, e.g. `"v=spf1 ..." "include:_spf.example.com ~all"`.
// They may contain escaped characters (\" and \\) and \DDD octets. If the input
// contains no quotes, return it unchanged (some resolvers return plain text).
function normalizeTxt(txt) {
  if (!txt) return "";
  if (!txt.startsWith('"')) return txt;
  let out = "";
  let octets = [];
  const flushOctets = () => {
    if (octets.length) out += decodeOctets(octets);
    octets = [];
  };
  const re = /"((?:[^"\\]|\\.)*)"[ \t]*/y;
  while (re.lastIndex < txt.length) {
    const m = re.exec(txt);
    if (!m) throw new DnsError("Invalid DoH TXT quoting");
    for (const [text, octet, escaped] of m[1].matchAll(/\\(\d{3})|\\(.)|[^\\]+/g)) {
      if (octet !== undefined) {
        if (Number(octet) > 255) throw new DnsError("Invalid DoH TXT octet");
        octets.push(Number(octet));
        continue;
      }
      flushOctets();
      out += escaped ?? text;
    }
    // Keep the run open: a UTF-8 character can span two adjacent strings.
  }
  flushOctets();
  return out;
}

// A run of \DDD octets usually spells UTF-8 text. Otherwise show one character
// per octet.
function decodeOctets(octets) {
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(Uint8Array.from(octets));
  } catch {
    return octets.map((octet) => String.fromCharCode(octet)).join("");
  }
}

function json(obj, status = 200, extraHeaders) {
  return new Response(JSON.stringify(obj, null, 2), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      // Even a 200 can contain transient failures or an uncached MTA-STS policy.
      "cache-control": "no-store",
      ...corsHeaders(),
      ...securityHeaders(),
      ...extraHeaders,
    },
  });
}

// ---------- HTML template (inline UI) ----------

const HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="robots" content="noindex, nofollow" />
  <title>DNS Lookup Tool</title>
  <link rel="icon" type="image/png" href="https://www.lukasberan.cz/img/logo.png" />
  <style>
    :root { --bg:#0b1020; --card:#121934; --muted:#8aa0ff; --text:#e7ecff; --accent:#6ea2ff; }
    *{ box-sizing:border-box; }
    body{ margin:0; font-family: ui-sans-serif,system-ui,Segoe UI,Roboto,Helvetica,Arial; background:linear-gradient(120deg,#0b1020,#0d1b3a); color:var(--text); min-height:100vh; display:grid; place-items:center; padding:24px; }
    .wrap{ width:100%; max-width:980px; min-width:0; overflow-wrap:anywhere; }
    .card{ background:linear-gradient(180deg,rgba(255,255,255,0.04),rgba(255,255,255,0.02)); border:1px solid rgba(255,255,255,0.08); backdrop-filter: blur(8px); border-radius:20px; padding:24px; box-shadow:0 10px 30px rgba(0,0,0,0.35); }
    h1{ margin:0 0 12px; font-size:28px; letter-spacing:.2px; }
    p{ margin:0 0 18px; color:#c8d1ff; }
    form{ display:flex; gap:12px; flex-wrap:wrap; }
    input[type=text]{ flex:1 1 320px; min-width:0; max-width:100%; padding:12px 14px; border-radius:12px; border:1px solid rgba(255,255,255,0.15); background:#0e1630; color:var(--text); font-size:16px; }
    :focus-visible{ outline:2px solid var(--accent); outline-offset:2px; }
    button{ padding:12px 16px; border-radius:12px; border:0; background:linear-gradient(135deg,#5d8bff,#6ae3ff); color:#0c1224; font-weight:700; cursor:pointer; }
    details.adv{ flex:1 1 100%; min-width:0; margin-top:2px; }
    details.adv summary{ cursor:pointer; color:#9fb1ff; font-size:14px; user-select:none; }
    details.adv input{ margin-top:10px; width:100%; }
    details.adv .muted{ display:block; margin-top:6px; }
    .muted{ color:#9fb1ff; font-size:14px; }
    .grid{ display:grid; grid-template-columns:minmax(0, 1fr); gap:16px; margin-top:18px; }
    @media(min-width:980px){ .grid{ grid-template-columns:repeat(2, minmax(0, 1fr));} }
    .panel{ min-width:0; background:var(--card); border:1px solid rgba(255,255,255,0.08); border-radius:16px; padding:16px; }
    .panel h3{ margin:0 0 8px; font-size:16px; color:var(--muted); }
    ul{ margin:0; padding-left:20px; }
    li{ margin:4px 0; }
    .footer{ margin-top:16px; font-size:12px; color:#95a3ff; opacity:.9; }
    code{ background:#0e1630; padding:2px 6px; border-radius:6px; word-break:break-all; }
    .err{ color:#ffb0b0; }
    .rowspan{ grid-column: 1 / -1; }
    a{ color:#c8d1ff; text-decoration: none; }
    .badge{ display:inline-block; padding:2px 8px; border-radius:6px; font-size:12px; font-weight:600; margin-left:8px; }
    .badge-warn{ background:rgba(255,200,80,0.18); color:#ffd166; }
    .badge-ok{ background:rgba(92,255,138,0.15); color:#5cff8a; }
    .badge-info{ background:rgba(110,162,255,0.18); color:#a9c5ff; }
    .badge-err{ background:rgba(255,107,107,0.15); color:#ff6b6b; }
    .notice{ margin:8px 0; padding:10px 12px; border-radius:10px; font-size:13px; }
    .notice-warn{ background:rgba(255,200,80,0.10); border:1px solid rgba(255,200,80,0.35); color:#ffd166; }
    .notice-err{ background:rgba(255,107,107,0.10); border:1px solid rgba(255,107,107,0.35); color:#ffb0b0; }
    .section-title{ font-size:13px; color:#7b8ec9; text-transform:uppercase; letter-spacing:1px; margin:20px 0 4px; grid-column:1/-1; }
  </style>
</head>
<body>
  <main class="wrap">
    <div class="card">
      <h1>DNS lookup</h1>
      <p class="muted">NS, A, AAAA, MX, SPF, DKIM, DMARC, MTA-STS, TLS-RPT, BIMI and DANE/TLSA.</p>
      <form id="f">
        <input id="name" aria-label="Domain name" type="text" inputmode="url" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" placeholder="lukasberan.cz" required />
        <button type="submit">Look up</button>
        <details class="adv">
          <summary>Advanced — custom DKIM selectors</summary>
          <input id="selectors" aria-label="DKIM selectors" aria-describedby="selector-help" type="text" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" placeholder="selector1, selector2 (default — Microsoft 365)" />
          <span id="selector-help" class="muted">Comma-separated. Overrides the default Microsoft 365 selectors (max 5).</span>
        </details>
      </form>

      <div id="lookup-status" role="status"></div>
      <div id="out" class="grid"></div>
      <div class="footer">Powered by Cloudflare Workers | Uses DNS-over-HTTPS at <code>cloudflare-dns.com</code> | Created by <a href="https://www.lukasberan.cz/"><strong>Lukáš Beran</strong></a></div>
    </div>
  </main>

  <script>
    const f = document.getElementById('f');
    const nameEl = document.getElementById('name');
    const selectorsEl = document.getElementById('selectors');
    const out = document.getElementById('out');
    const lookupStatus = document.getElementById('lookup-status');
    let lookupController = null;
    let lookupSequence = 0;

    f.addEventListener('submit', async (e) => {
      e.preventDefault();
      lookupController?.abort();
      lookupController = new AbortController();
      const sequence = ++lookupSequence;
      out.innerHTML = '';
      lookupStatus.textContent = 'Querying DNS…';
      const name = nameEl.value.trim();
      const selectors = (selectorsEl.value || '').trim();
      try {
        let url = '/api/dns?name=' + encodeURIComponent(name);
        if (selectors) url += '&selectors=' + encodeURIComponent(selectors);
        const res = await fetch(url, { signal: lookupController.signal });
        const data = await res.json().catch(() => null);
        if (sequence !== lookupSequence) return;
        if (!res.ok) throw new Error(data?.error || 'HTTP ' + res.status);
        if (!data?.domain) throw new Error('Invalid lookup response');
        render(data);
        lookupStatus.textContent = 'Results for ' + data.domain;
      } catch (err) {
        if (err.name === 'AbortError' || sequence !== lookupSequence) return;
        lookupStatus.textContent = 'Lookup failed: ' + err.message;
      } finally {
        if (sequence === lookupSequence) lookupController = null;
      }
    });

    const TLSA_USAGE = ['PKIX-TA (0)','PKIX-EE (1)','DANE-TA (2)','DANE-EE (3)'];
    const TLSA_SEL  = ['Full cert (0)','SPKI (1)'];
    const TLSA_MATCH = ['Exact (0)','SHA-256 (1)','SHA-512 (2)'];

    function badge(ok, yes, no) {
      return ok
        ? '<span class="badge badge-ok">' + yes + '</span>'
        : '<span class="badge badge-err">' + no + '</span>';
    }

    function badgeWarn(text) {
      return '<span class="badge badge-warn">' + text + '</span>';
    }

    function badgeInfo(text) {
      return '<span class="badge badge-info">' + text + '</span>';
    }

    function recordBadge(records, status, error) {
      if (lookupError(status, error)) return badgeWarn('Lookup failed');
      return records && records.length ? badgeInfo('Found') : badge(false, '', 'Missing');
    }

    function dnssecBadge(status, error, authenticated) {
      if (lookupError(status, error) || status !== 0) return '';
      return authenticated
        ? badge(true, 'DNSSEC authenticated', '')
        : badgeInfo('DNSSEC not authenticated');
    }

    function panel(title, items, full) {
      return '<div class="panel' + (full ? ' rowspan' : '') + '"><h3>' + title + '</h3><ul>' + items + '</ul></div>';
    }

    function li(arr, fn) {
      if (!arr || !arr.length) return '<li>—</li>';
      return arr.map(r => '<li>' + fn(r) + '</li>').join('');
    }

    function lookupError(status, error) {
      if (error) return error;
      if (status !== null && status !== undefined && status !== 0 && status !== 3) {
        return 'DNS status ' + status;
      }
      return '';
    }

    function queryItems(items, status, error) {
      const problem = lookupError(status, error);
      return problem
        ? '<li class="err">Lookup failed: <code>' + esc(problem) + '</code></li>'
        : items;
    }

    function ttl(r) { return ' <span class="muted">(TTL ' + esc(r.ttl) + 's)</span>'; }

    function esc(s){
      return ('' + s).replace(/[&<>"']/g, function(c){ return ({'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',"'":'&#39;'}[c]); });
    }

    function render(data){
      const d = data.domain;
      const st = data.status || {};
      const ds = data.dnssec || {};
      const errors = data.errors || {};

      const domainMissing = data.domainExists === false
        || (data.domainExists === undefined && st.ns === 3 && !(data.aliases || []).length);
      const domainNotice = domainMissing
        ? '<div class="notice notice-err rowspan">Domain <code>' + esc(d) + '</code> does not exist (NXDOMAIN).</div>'
        : data.domainExists === null
          ? '<div class="notice notice-warn rowspan">DNS responses disagree about whether this domain exists.</div>'
          : (data.aliasTargetMissing ?? (st.ns === 3 && (data.aliases || []).length))
            ? '<div class="notice notice-err rowspan">Alias <code>' + esc(d) + '</code> exists, but its target <code>'
              + esc(data.canonicalName) + '</code> does not exist (NXDOMAIN).</div>'
            : '';

      const ns = queryItems(li(data.ns, r => esc(r.data) + ttl(r)), st.ns, errors.ns);
      const a = queryItems(li(data.a, r => esc(r.data) + ttl(r)), st.a, errors.a);
      const aaaa = queryItems(li(data.aaaa, r => esc(r.data) + ttl(r)), st.aaaa, errors.aaaa);
      const mx = queryItems(
        li((data.mx||[]).sort((x,y)=>(x.preference||0)-(y.preference||0)),
          r => esc(r.preference) + ' ' + esc(r.exchange || '.') + ttl(r)),
        st.mx,
        errors.mx
      );
      const spf = queryItems(li(data.spf, s => '<code>' + esc(s) + '</code>'), st.txt, errors.txt);
      const dmarcInfo = data.dmarcDiscovery || {};
      let dmarcDetails = '';
      if (dmarcInfo.found) {
        if (dmarcInfo.inherited) {
          dmarcDetails += '<li class="muted">Inherited from <code>_dmarc.'
            + esc(dmarcInfo.policyDomain) + '</code> (' + esc(dmarcInfo.source) + ' policy).</li>';
        }
        dmarcDetails += dmarcInfo.requestedPolicy != null
          ? '<li>Requested policy: <code>' + esc(dmarcInfo.requestedPolicy)
            + '</code>; effective policy: <code>' + esc(dmarcInfo.effectivePolicy) + '</code></li>'
          : dmarcInfo.valid
            ? '<li class="err">Effective DMARC policy is uncertain.</li>'
            : '<li class="err">No applicable DMARC policy.</li>';
        if (dmarcInfo.testing) dmarcDetails += '<li class="muted">Test mode (<code>t=y</code>) is active.</li>';
      }
      (dmarcInfo.warnings || []).forEach(warning => {
        dmarcDetails += '<li class="err">' + esc(warning) + '</li>';
      });
      (dmarcInfo.queries || []).filter(query => query.warning).forEach(query => {
        dmarcDetails += '<li class="err"><code>' + esc(query.qname) + '</code>: '
          + esc(query.warning) + '</li>';
      });
      const dmarc = queryItems(
        li(data.dmarc, s => '<code>' + esc(s) + '</code>') + dmarcDetails,
        st.dmarc,
        errors.dmarc
      );
      const stsValidation = data.mtaStsValidation || {};
      const mtaStsValidationItem = !errors.mtaStsTxt && stsValidation.found && !stsValidation.valid && stsValidation.reason
        ? '<li class="err">Validation: ' + esc(stsValidation.reason) + '</li>'
        : '';
      const mtaSts = queryItems(
        li(data.mtaSts, s => '<code>' + esc(s) + '</code>') + mtaStsValidationItem,
        st.mtaStsTxt,
        errors.mtaStsTxt
      );
      const tlsRpt = queryItems(li(data.tlsRpt, s => '<code>' + esc(s) + '</code>'), st.tlsRpt, errors.tlsRpt);
      const bimi = queryItems(li(data.bimi, s => '<code>' + esc(s) + '</code>'), st.bimi, errors.bimi);

      // DKIM — each selector may resolve as a CNAME (Microsoft 365 delegation)
      // and/or a TXT key (most other providers).
      let dkimHtml = '<li>—</li>';
      if (data.dkim && data.dkim.length > 0) {
        let dkItems = '';
        data.dkim.forEach(sel => {
          const qname = sel.selector + '._domainkey.' + d;
          const cname = sel.cname || [];
          const txt = sel.txt || [];
          const selStatus = sel.status || {};
          const selErrors = sel.errors || {};
          const selDnssec = sel.dnssec || {};
          const cnameError = lookupError(selStatus.cname, selErrors.cname);
          const txtError = lookupError(selStatus.txt, selErrors.txt);
          if (cnameError) {
            dkItems += '<li class="err"><code>' + esc(qname) + '</code> CNAME lookup failed: ' + esc(cnameError) + '</li>';
          }
          if (txtError) {
            dkItems += '<li class="err"><code>' + esc(qname) + '</code> TXT lookup failed: ' + esc(txtError) + '</li>';
          }
          if (!cname.length && !txt.length && !cnameError && !txtError) {
            const authenticated = selStatus.cname === 0 && selStatus.txt === 0
              && selDnssec.cname && selDnssec.txt;
            const selectorDnssec = selStatus.cname === 0 && selStatus.txt === 0
              ? dnssecBadge(0, null, authenticated)
              : '';
            dkItems += '<li><code>' + esc(qname) + '</code> — not found' + selectorDnssec + '</li>';
          } else {
            cname.forEach(r => {
              dkItems += '<li><code>' + esc(qname) + '</code> <span class="muted">(CNAME)</span> → <code>' + esc(r.data) + '</code>' + ttl(r)
                + dnssecBadge(selStatus.cname, selErrors.cname, selDnssec.cname) + '</li>';
            });
            txt.forEach(r => {
              dkItems += '<li><code>' + esc(qname) + '</code> <span class="muted">(TXT)</span> → <code>' + esc(r.data) + '</code>' + ttl(r)
                + dnssecBadge(selStatus.txt, selErrors.txt, selDnssec.txt) + '</li>';
            });
          }
        });
        dkimHtml = dkItems;
      }

      // MTA-STS Policy
      let mtaStsPol = '<li>—</li>';
      const pol = data.mtaStsPolicy;
      if (pol && (pol.syntaxValid || pol.valid) && pol.policy) {
        const p = pol.policy;
        let items = '';
        if (p.version) items += '<li>version: <code>' + esc(p.version) + '</code></li>';
        if (p.mode) items += '<li>mode: <code>' + esc(p.mode) + '</code></li>';
        if (p.max_age) items += '<li>max_age: <code>' + esc(p.max_age) + '</code></li>';
        if (p.mx) p.mx.forEach(m => { items += '<li>mx: <code>' + esc(m) + '</code></li>'; });
        if (pol.mxValidation) pol.mxValidation.hosts.forEach(host => {
          items += '<li>Receiving MX: <code>' + esc(host.mx) + '</code>'
            + badge(host.matched, 'Matches', 'Mismatch') + '</li>';
        });
        if (pol.reason) items += '<li class="err">' + esc(pol.reason) + '</li>';
        if (pol.tlsChecked === false) items += '<li class="muted">SMTP TLS: not checked</li>';
        mtaStsPol = items || '<li>—</li>';
      } else if (pol && pol.reason) {
        mtaStsPol = '<li class="' + (pol.found ? 'err' : 'muted') + '">' + esc(pol.reason) + (pol.url ? ' — <code>' + esc(pol.url) + '</code>' : '') + '</li>';
      }

      // DANE/TLSA
      let daneHtml = '<li>—</li>';
      if (data.dane && data.dane.length > 0) {
        let ditems = '';
        data.dane.forEach(entry => {
          const implicitLabel = entry.implicit ? ' <span class="muted">(implicit MX)</span>' : '';
          if (entry.tlsaBaseDomain && entry.tlsaBaseDomain !== entry.mx) {
            ditems += '<li class="muted">TLSA for <strong>' + esc(entry.mx) + '</strong> queried at <code>_25._tcp.'
              + esc(entry.tlsaBaseDomain) + '</code></li>';
          }
          const queryError = lookupError(entry.status, entry.error);
          if (queryError) {
            ditems += '<li class="err"><strong>' + esc(entry.mx) + '</strong>' + implicitLabel + ' — lookup failed: ' + esc(queryError) + '</li>';
            return;
          }
          if (entry.tlsa.length && entry.dnssec && entry.mxDnssec === false) {
            ditems += '<li class="err">DNSSEC authenticates TLSA for <strong>' + esc(entry.mx)
              + '</strong>, but the mail route is not authenticated.</li>';
          }
          const dnssecBadge = entry.tlsa.length
            ? (entry.dnssec ? badge(true, 'DNSSEC authenticated', '') : badgeWarn('TLSA not authenticated — untrusted'))
            : '';
          if (entry.tlsa.length === 0) {
            ditems += '<li><strong>' + esc(entry.mx) + '</strong>' + implicitLabel + ' — no TLSA record</li>';
          } else {
            entry.tlsa.forEach(t => {
              if (t.error) {
                ditems += '<li><strong>' + esc(entry.mx) + '</strong>' + implicitLabel + ' ' + dnssecBadge
                  + ' — invalid TLSA data: <code>' + esc(t.raw || '') + '</code>' + ttl(t) + '</li>';
                return;
              }
              ditems += '<li><strong>' + esc(entry.mx) + '</strong>' + implicitLabel + ' ' + dnssecBadge + ': '
                + esc(TLSA_USAGE[t.usage] || t.usage) + ', '
                + esc(TLSA_SEL[t.selector] || t.selector) + ', '
                + esc(TLSA_MATCH[t.matchingType] || t.matchingType)
                + '<br><code>' + esc(t.certData) + '</code>'
                + ttl(t) + '</li>';
            });
          }
        });
        if (data.daneMeta && data.daneMeta.truncated) {
          ditems = '<li class="muted">TLSA checked for ' + esc(data.daneMeta.checked) + ' of '
            + esc(data.daneMeta.candidates) + ' MX hosts (limit ' + esc(data.daneMeta.limit) + ').</li>' + ditems;
        }
        daneHtml = ditems;
      }

      const nullMxNotice = data.nullMxConflict
        ? '<div class="notice notice-err rowspan">Conflicting MX records: <strong>null MX</strong> must not be combined with other MX records.</div>'
        : data.nullMx
          ? '<div class="notice notice-warn rowspan">Domain declares <strong>null MX</strong> (RFC 7505) — explicitly does not accept email.</div>'
          : '';

      const dkimFound = data.dkim && data.dkim.some(d2 => (d2.cname && d2.cname.length) || (d2.txt && d2.txt.length));
      const dkimError = data.dkim && data.dkim.some(d2 => d2.errors && (d2.errors.cname || d2.errors.txt));
      const dkimBadge = dkimError
        ? badgeWarn('Lookup issue')
        : badgeInfo(dkimFound ? 'Found' : 'Not found for selectors');
      const stsTxtBadge = lookupError(st.mtaStsTxt, errors.mtaStsTxt)
        ? badgeWarn('Lookup failed')
        : stsValidation.valid
          ? badge(true, 'Valid', '')
          : stsValidation.found
            ? badge(false, '', 'Invalid')
            : badge(false, '', 'Missing');
      const stsPolicyBadge = pol && (pol.syntaxValid || pol.valid)
        ? pol.policy && pol.policy.mode === 'none'
          ? badgeInfo('Disabled')
          : pol.mxValidation && pol.mxValidation.checked
            ? badge(pol.mxValidation.valid, 'Syntax and MX valid', 'MX mismatch')
            : badgeWarn('MX not checked')
        : pol && pol.found
          ? badge(false, '', 'Invalid')
          : pol && pol.skipped
            ? badgeInfo('Not fetched')
            : badgeWarn('Unavailable');
      const daneLookupIssue = data.dane && data.dane.some(entry => lookupError(entry.status, entry.error));
      const daneFound = data.dane && data.dane.some(entry => entry.tlsa && entry.tlsa.length);
      const daneBadge = daneLookupIssue
        ? badgeWarn('Lookup issue')
        : data.dane && data.dane.length
          ? (daneFound ? badgeInfo('Found') : badge(false, '', 'Missing'))
          : badgeInfo('Not checked');
      const dmarcPolicyDomain = dmarcInfo.policyDomain || d;
      const dmarcBadge = dmarcInfo.found && dmarcInfo.valid === false && !lookupError(st.dmarc, errors.dmarc)
        ? badgeWarn('Not applicable')
        : !dmarcInfo.found && dmarcInfo.queries?.some(query => query.warning) && !errors.dmarc
          ? badgeWarn('Invalid') : recordBadge(data.dmarc, st.dmarc, errors.dmarc);

      out.innerHTML =
        domainNotice + '<h2 class="section-title">DNS records</h2>' +
        panel('NS' + dnssecBadge(st.ns, errors.ns, ds.ns), ns, true) +
        panel('A' + dnssecBadge(st.a, errors.a, ds.a), a) +
        panel('AAAA' + dnssecBadge(st.aaaa, errors.aaaa, ds.aaaa), aaaa) +
        panel('MX' + dnssecBadge(st.mx, errors.mx, ds.mx), mx) +
        nullMxNotice +
        panel('SPF (TXT)' + recordBadge(data.spf, st.txt, errors.txt) + dnssecBadge(st.txt, errors.txt, ds.txt) + (data.spf && data.spf.length > 1 ? badgeWarn('Multiple SPF records — misconfiguration') : ''), spf) +
        '<h2 class="section-title">Email security</h2>' +
        panel('DKIM — ' + (data.dkimCustom ? 'custom selectors' : 'Microsoft 365') + dkimBadge, dkimHtml, true) +
        panel('DMARC (_dmarc.' + esc(dmarcPolicyDomain) + ')' + dmarcBadge + dnssecBadge(st.dmarc, errors.dmarc, ds.dmarc) + (dmarcInfo.inherited ? badgeInfo('Inherited') : ''), dmarc, true) +
        panel('MTA-STS TXT (_mta-sts.' + esc(d) + ')' + stsTxtBadge + dnssecBadge(st.mtaStsTxt, errors.mtaStsTxt, ds.mtaStsTxt), mtaSts) +
        panel('MTA-STS Policy' + stsPolicyBadge, mtaStsPol) +
        panel('TLS-RPT (_smtp._tls.' + esc(d) + ')' + recordBadge(data.tlsRpt, st.tlsRpt, errors.tlsRpt) + dnssecBadge(st.tlsRpt, errors.tlsRpt, ds.tlsRpt) + (data.tlsRpt && data.tlsRpt.length > 1 ? badgeWarn('Multiple TLS-RPT records') : ''), tlsRpt) +
        panel('BIMI (default._bimi.' + esc(d) + ')' + recordBadge(data.bimi, st.bimi, errors.bimi) + dnssecBadge(st.bimi, errors.bimi, ds.bimi), bimi) +
        panel('DANE / TLSA' + daneBadge + (data.dane && data.dane.some(e => e.tlsa.length && !e.dnssec) ? badgeWarn('TLSA not authenticated') : ''), daneHtml, true);
    }
  </script>
</body>
</html>`;

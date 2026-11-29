/**
 * Mula Fail-Closed Runtime Privacy Gatekeeper (`mula_privacy_gatekeeper.js`)
 *
 * Deploy synchronously as the FIRST inline or blocking script inside `<head>`
 * (ahead of GTM, Prebid.js, GPT, Amazon APS, identity graphs, and social pixels).
 * Compatible with Desktop/Mobile Web and HTML5 SmartTV runtimes (Samsung Tizen, LG webOS).
 *
 * Priority Hierarchy (Strict Lexicographic Order):
 *   1. PRIORITY #1 — ALWAYS-ON COMPLIANCE (FAIL CLOSED):
 *      - Honors `navigator.globalPrivacyControl` (`Sec-GPC: 1`) and CDN edge GPC flags immediately.
 *      - Detects sensitive health (`MHMDA`) and youth (`COPPA`) contexts; forces strict opt-in gate.
 *      - Enforces 5-vector pre-consent CIPA/GDPR firewall across `fetch`, `XMLHttpRequest`,
 *        `navigator.sendBeacon`, `Image`/`HTMLImageElement.src`, and `MutationObserver` (`<script>`/`<iframe>`).
 *      - Actively evicts cached identity tokens (`_lr_env`, `id5id`, `__uid2_advertising_token`, `_fbp`,
 *        `_ttp`, `_pubcid`, `panoramaId`) on `GPC=1` or opt-out transition.
 *      - Enforces standalone 2-year VPPA consent (`18 U.S.C. 2710`) before allowing video-title/slug
 *        metadata to pair with persistent identifiers.
 *      - Fails closed (`FAIL_CLOSED_RESTRICTED`) if CMP fails or times out (`1500ms` default).
 *   2. PRIORITY #2 — COMPLIANT YIELD PRESERVATION:
 *      - Distinguishes EU ePrivacy Art. 5(3) (`Purpose 1 = 0` -> GPT `limitedAds: true`, zero storage)
 *        from US Opt-Out / `GPC=1` (-> GPT `restrictDataProcessing: true`, lawful contextual bidding).
 *      - Sanitizes outbound ad-server requests (redacting raw email PII and VPPA video titles) rather
 *        than blanking lawful contextual ad slots.
 */
(function initMulaPrivacyGatekeeper(globalObj) {
  "use strict";

  if (!globalObj || globalObj.__MULA_PRIVACY_GATEKEEPER_ACTIVE__) {
    return;
  }
  globalObj.__MULA_PRIVACY_GATEKEEPER_ACTIVE__ = true;

  var bootPerfMs = (globalObj.performance && typeof globalObj.performance.now === "function")
    ? globalObj.performance.now()
    : 0;
  var bootEpochMs = Date.now();

  var userConfig = globalObj.__MULA_PRIVACY_CONFIG__ || {};
  var config = {
    jurisdictionZone: String(userConfig.jurisdictionZone || "auto").toLowerCase(), // "eea", "us", "row", "auto"
    cmpFailClosedTimeoutMs: Number(userConfig.cmpFailClosedTimeoutMs || 1500),
    prebidAuctionDelayMs: Math.min(400, Math.max(100, Number(userConfig.prebidAuctionDelayMs || 250))),
    coppaDirected: Boolean(userConfig.coppaDirected || globalObj.__MULA_COPPA_DIRECTED__),
    renderGpcConfirmationBadge: userConfig.renderGpcConfirmationBadge !== false,
    publisherDomain: String(
      userConfig.publisherDomain ||
      (globalObj.location && globalObj.location.hostname ? globalObj.location.hostname : "")
    ).toLowerCase()
  };

  // Categorized non-exempt 3P tracking, pixel, session-replay & identity hosts gated under Priority #1
  var GATED_TRACKER_HOST_SUFFIXES = [
    "connect.facebook.net",
    "facebook.com",
    "analytics.tiktok.com",
    "ads-twitter.com",
    "t.co",
    "bat.bing.com",
    "snap.licdn.com",
    "sc-static.net",
    "ct.pinterest.com",
    "ats.rlcdn.com",
    "launchpad.privacymanager.io",
    "b-code.liadm.com",
    "rp.liadm.com",
    "id5-sync.com",
    "uidapi.com",
    "crwdcntrl.net",
    "tapad.com",
    "agkn.com",
    "demdex.net",
    "krxd.net",
    "bluekai.com",
    "fullstory.com",
    "hotjar.com",
    "clarity.ms",
    "mouseflow.com",
    "logrocket.io",
    "dx.mountain.com",
    "px.mountain.com"
  ];

  // Lawful contextual ad-serving hosts permitted ONLY after PII/VPPA/ID query sanitization
  var SANITIZABLE_AD_SERVER_SUFFIXES = [
    "doubleclick.net",
    "googlesyndication.com",
    "adnxs.com",
    "rubiconproject.com",
    "openx.net",
    "pubmatic.com",
    "casalemedia.com",
    "amazon-adsystem.com",
    "3lift.com",
    "lijit.com",
    "springserve.com",
    "fwmrm.net"
  ];

  // Cached 1P storage / cookie keys that persist user graphs across sessions and MUST be evicted on opt-out
  var EVICTABLE_IDENTITY_KEYS = [
    "_lr_env",
    "_lr_env_src_ats",
    "_lr_id_",
    "id5id",
    "id5id_last",
    "__uid2_advertising_token",
    "__euid_advertising_token",
    "_pubcid",
    "_sharedid",
    "_fbp",
    "_fbc",
    "_ttp",
    "panoramaId",
    "panoramaId_expiry",
    "_cc_id",
    "permutive-id",
    "lotame_domain_check",
    "mntn_sid",
    "_mntn_id"
  ];

  var MHMDA_SENSITIVE_REGEX = /\b(menopause|fertility|ivf|pregnancy|trimester|abortion|contracepti|oncology|cancer|chemotherapy|diabetes|insulin|hiv|aids|std|herpes|anxiety|depression|bipolar|schizophrenia|suicide|addiction|rehab|opioid|prescription|dosage|symptom|diagnosis|cardiology|neurology|autoimmune|psoriasis| arthritis)\b/i;
  var COPPA_YOUTH_REGEX = /\b(kids-zone|for-kids|children-games|toddler|preschool|coppa)\b/i;
  var EMAIL_PII_REGEX = /[a-zA-Z0-9._%+-]+@(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}/g;
  var EMAIL_ENCODED_REGEX = /[a-zA-Z0-9._%+-]+%40(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}/gi;
  var VPPA_STORAGE_KEY = "mula_vppa_consent_v1";
  var VPPA_MAX_TTL_MS = 730 * 24 * 60 * 60 * 1000; // 24-month statutory ceiling under 18 U.S.C. 2710

  var state = {
    mode: "BOOT_PENDING_CONSENT", // "CONSENTED_FULL", "US_OPT_OUT_CONTEXTUAL", "EEA_LIMITED_NO_STORAGE", "SENSITIVE_FAIL_CLOSED", "FAIL_CLOSED_RESTRICTED"
    gpcActive: Boolean(
      (globalObj.navigator && globalObj.navigator.globalPrivacyControl === true) ||
      globalObj.__MULA_EDGE_SEC_GPC__ === true
    ),
    mhmdaSensitivePage: false,
    coppaActive: Boolean(config.coppaDirected),
    vppaVideoDetected: false,
    vppaStandaloneConsentValid: false,
    eeaJurisdiction: config.jurisdictionZone === "eea",
    tcfPurpose1StorageAllowed: false,
    tcfPersonalizedAdsAllowed: false,
    usOptOutActive: false,
    cmpResolved: false,
    cmpResolutionMs: null,
    blockedRequestsCount: 0,
    blockedScriptsCount: 0,
    evictedStorageKeysCount: 0,
    redactedUrlsCount: 0,
    vppaRedactionsCount: 0,
    blockedSampleHosts: [],
    queuedGatedScripts: []
  };

  function recordBlockedHost(host) {
    if (host && state.blockedSampleHosts.indexOf(host) === -1 && state.blockedSampleHosts.length < 20) {
      state.blockedSampleHosts.push(host);
    }
  }

  function parseHostname(rawUrl) {
    if (!rawUrl || typeof rawUrl !== "string") {
      return "";
    }
    try {
      var base = (globalObj.location && globalObj.location.href) ? globalObj.location.href : "https://localhost/";
      var parsed = new URL(rawUrl, base);
      return (parsed.hostname || "").toLowerCase();
    } catch (_err) {
      var m = String(rawUrl).match(/^(?:https?:)?\/\/([^/?#:]+)/i);
      return m ? m[1].toLowerCase() : "";
    }
  }

  function hostMatchesList(host, suffixList) {
    if (!host) {
      return false;
    }
    for (var i = 0; i < suffixList.length; i++) {
      var suf = suffixList[i];
      if (host === suf || host.slice(-(suf.length + 1)) === "." + suf) {
        return true;
      }
    }
    return false;
  }

  function detectPageContextSignals() {
    var href = (globalObj.location && globalObj.location.href) ? String(globalObj.location.href) : "";
    var title = (globalObj.document && globalObj.document.title) ? String(globalObj.document.title) : "";
    var combined = href + " " + title;
    if (MHMDA_SENSITIVE_REGEX.test(combined)) {
      state.mhmdaSensitivePage = true;
    }
    if (COPPA_YOUTH_REGEX.test(combined)) {
      state.coppaActive = true;
    }
    if (/\/(video|videos|watch|clips|stream|live)\b/i.test(href)) {
      state.vppaVideoDetected = true;
    }
    if (globalObj.document && typeof globalObj.document.querySelector === "function") {
      var videoEl = globalObj.document.querySelector(
        "video, [data-jwplayer-id], .jwplayer, .cnx-main-container, [id*='connatix'], iframe[src*='youtube.com'], iframe[src*='jwplatform.com']"
      );
      if (videoEl) {
        state.vppaVideoDetected = true;
      }
    }
    state.vppaStandaloneConsentValid = checkStandaloneVppaConsent();
  }

  function checkStandaloneVppaConsent() {
    try {
      if (!globalObj.localStorage) {
        return false;
      }
      var raw = globalObj.localStorage.getItem(VPPA_STORAGE_KEY);
      if (!raw) {
        return false;
      }
      var parsed = JSON.parse(raw);
      if (!parsed || parsed.consented !== true || parsed.standaloneDisclosure !== true) {
        return false;
      }
      var now = Date.now();
      var grantedAt = Number(parsed.timestampMs || 0);
      var expiresAt = Number(parsed.expiresAtMs || 0);
      if (!grantedAt || !expiresAt || now > expiresAt || (expiresAt - grantedAt) > VPPA_MAX_TTL_MS) {
        globalObj.localStorage.removeItem(VPPA_STORAGE_KEY);
        return false;
      }
      return true;
    } catch (_err) {
      return false;
    }
  }

  function evictNonExemptIdentityStorage() {
    var evicted = 0;
    for (var i = 0; i < EVICTABLE_IDENTITY_KEYS.length; i++) {
      var key = EVICTABLE_IDENTITY_KEYS[i];
      try {
        if (globalObj.localStorage && globalObj.localStorage.getItem(key) !== null) {
          globalObj.localStorage.removeItem(key);
          evicted++;
        }
      } catch (_e1) {}
      try {
        if (globalObj.sessionStorage && globalObj.sessionStorage.getItem(key) !== null) {
          globalObj.sessionStorage.removeItem(key);
          evicted++;
        }
      } catch (_e2) {}
      try {
        if (globalObj.document && typeof globalObj.document.cookie === "string" && globalObj.document.cookie.indexOf(key + "=") !== -1) {
          globalObj.document.cookie = key + "=; Max-Age=0; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/";
          if (config.publisherDomain) {
            globalObj.document.cookie = key + "=; Max-Age=0; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/; domain=." + config.publisherDomain;
          }
          evicted++;
        }
      } catch (_e3) {}
    }
    state.evictedStorageKeysCount += evicted;
    return evicted;
  }

  function isPersonalizedTrackingAllowed() {
    if (state.coppaActive || state.mhmdaSensitivePage || state.gpcActive || state.usOptOutActive) {
      return false;
    }
    if (state.mode === "CONSENTED_FULL") {
      if (state.eeaJurisdiction) {
        return state.tcfPurpose1StorageAllowed && state.tcfPersonalizedAdsAllowed;
      }
      return true;
    }
    return false;
  }

  function sanitizeOutboundUrl(rawUrl) {
    if (!rawUrl || typeof rawUrl !== "string") {
      return rawUrl;
    }
    var mutated = false;
    var cleaned = rawUrl;
    if (EMAIL_PII_REGEX.test(cleaned)) {
      cleaned = cleaned.replace(EMAIL_PII_REGEX, "REDACTED_PII");
      mutated = true;
    }
    if (EMAIL_ENCODED_REGEX.test(cleaned)) {
      cleaned = cleaned.replace(EMAIL_ENCODED_REGEX, "REDACTED_PII");
      mutated = true;
    }

    var needsVppaScrub = state.vppaVideoDetected && !state.vppaStandaloneConsentValid;
    var restricted = !isPersonalizedTrackingAllowed();

    if (needsVppaScrub || restricted) {
      try {
        var base = (globalObj.location && globalObj.location.href) ? globalObj.location.href : "https://localhost/";
        var u = new URL(cleaned, base);
        var vppaKeys = ["video_title", "content_title", "vtitle", "episode", "program", "vid_slug"];
        for (var i = 0; i < vppaKeys.length; i++) {
          if (u.searchParams.has(vppaKeys[i])) {
            u.searchParams.set(vppaKeys[i], "redacted_contextual");
            state.vppaRedactionsCount++;
            mutated = true;
          }
        }
        if (needsVppaScrub && u.searchParams.has("description_url")) {
          u.searchParams.set("description_url", "https://" + (config.publisherDomain || u.hostname) + "/");
          state.vppaRedactionsCount++;
          mutated = true;
        }
        if (needsVppaScrub && u.searchParams.has("cust_params")) {
          var cp = u.searchParams.get("cust_params") || "";
          var scrubbedCp = cp.replace(/(?:^|&)(?:video_title|vtitle|episode|content_id)=[^&]*/gi, "");
          if (scrubbedCp !== cp) {
            u.searchParams.set("cust_params", scrubbedCp.replace(/^&+/, ""));
            state.vppaRedactionsCount++;
            mutated = true;
          }
        }
        if (restricted) {
          var idKeys = ["ppid", "uid2", "id5", "lr_env", "ifa", "rdid"];
          for (var j = 0; j < idKeys.length; j++) {
            if (u.searchParams.has(idKeys[j])) {
              u.searchParams.delete(idKeys[j]);
              mutated = true;
            }
          }
          if (hostMatchesList(u.hostname.toLowerCase(), ["doubleclick.net", "googlesyndication.com"])) {
            if (state.eeaJurisdiction && !state.tcfPurpose1StorageAllowed) {
              u.searchParams.set("ltd", "1");
              u.searchParams.set("npa", "1");
            } else {
              u.searchParams.set("rdp", "1");
              u.searchParams.set("npa", "1");
            }
            if (state.coppaActive) {
              u.searchParams.set("tfcd", "1");
            }
            mutated = true;
          }
        }
        if (mutated) {
          cleaned = u.toString();
        }
      } catch (_err) {}
    }

    if (mutated) {
      state.redactedUrlsCount++;
    }
    return cleaned;
  }

  function evaluateOutboundRequest(rawUrl) {
    var host = parseHostname(rawUrl);
    if (!host) {
      return { action: "ALLOW", url: rawUrl };
    }
    if (config.publisherDomain && (host === config.publisherDomain || host.slice(-(config.publisherDomain.length + 1)) === "." + config.publisherDomain)) {
      return { action: "ALLOW", url: sanitizeOutboundUrl(rawUrl) };
    }
    if (hostMatchesList(host, GATED_TRACKER_HOST_SUFFIXES)) {
      if (!isPersonalizedTrackingAllowed()) {
        state.blockedRequestsCount++;
        recordBlockedHost(host);
        return { action: "BLOCK", host: host, reason: state.mode };
      }
    }
    if (hostMatchesList(host, SANITIZABLE_AD_SERVER_SUFFIXES)) {
      return { action: "SANITIZE", url: sanitizeOutboundUrl(rawUrl) };
    }
    return { action: "ALLOW", url: sanitizeOutboundUrl(rawUrl) };
  }

  function installSynchronousIabStubs() {
    if (typeof globalObj.__uspapi !== "function") {
      globalObj.__uspapi = function mulaUspStub(cmd, version, callback) {
        var uspStr = (state.gpcActive || state.usOptOutActive || state.mhmdaSensitivePage) ? "1YYN" : "1YNN";
        if (cmd === "getUSPData" && typeof callback === "function") {
          callback({ version: version || 1, uspString: uspStr }, true);
        }
      };
    }
    if (typeof globalObj.__gpp !== "function") {
      var gppQueue = [];
      var gppListeners = [];
      var stubFn = function mulaGppStub(cmd, callback, parameter) {
        var optOut = state.gpcActive || state.usOptOutActive || state.mhmdaSensitivePage;
        if (cmd === "ping") {
          var pingData = {
            gppVersion: "1.1",
            cmpStatus: state.cmpResolved ? "loaded" : "stub",
            cmpDisplayStatus: "hidden",
            signalStatus: (optOut || state.cmpResolved) ? "ready" : "not ready",
            supportedAPIs: ["7:usnat", "8:usca"],
            cmpId: 0,
            sectionList: [7],
            applicableSections: state.eeaJurisdiction ? [2] : [7],
            gppString: optOut ? "DBABLA~BVQqAAAACgA.QA" : "DBABLA~BVAUAAAACgA.QA",
            parsedSections: {
              usnat: {
                SaleOptOut: optOut ? 1 : 2,
                SharingOptOut: optOut ? 1 : 2,
                TargetedAdvertisingOptOut: optOut ? 1 : 2,
                Gpc: state.gpcActive
              }
            }
          };
          if (typeof callback === "function") {
            callback(pingData, true);
          }
          return pingData;
        }
        if (cmd === "addEventListener") {
          var id = gppListeners.length + 1;
          gppListeners.push({ id: id, cb: callback });
          if (typeof callback === "function") {
            callback({ eventName: "listenerRegistered", listenerId: id, data: true, pingData: stubFn("ping") }, true);
          }
          return id;
        }
        gppQueue.push([cmd, callback, parameter]);
        return null;
      };
      stubFn.queue = gppQueue;
      globalObj.__gpp = stubFn;
    }
  }

  function configureCompliantAdStack() {
    globalObj.googletag = globalObj.googletag || { cmd: [] };
    globalObj.googletag.cmd = globalObj.googletag.cmd || [];
    globalObj.googletag.cmd.push(function applyMulaGptPrivacy() {
      if (!globalObj.googletag || typeof globalObj.googletag.pubads !== "function") {
        return;
      }
      var pubads = globalObj.googletag.pubads();
      if (!pubads || typeof pubads.setPrivacySettings !== "function") {
        return;
      }
      var settings = {};
      if (state.coppaActive) {
        settings.childDirectedTreatment = true;
        settings.nonPersonalizedAds = true;
      }
      if (!isPersonalizedTrackingAllowed()) {
        if (state.eeaJurisdiction && !state.tcfPurpose1StorageAllowed) {
          settings.limitedAds = true;
          settings.nonPersonalizedAds = true;
        } else {
          settings.restrictDataProcessing = true;
          settings.nonPersonalizedAds = true;
        }
      }
      pubads.setPrivacySettings(settings);
    });

    globalObj.pbjs = globalObj.pbjs || { que: [] };
    globalObj.pbjs.que = globalObj.pbjs.que || [];
    globalObj.pbjs.que.push(function applyMulaPrebidPrivacy() {
      if (!globalObj.pbjs || typeof globalObj.pbjs.setConfig !== "function") {
        return;
      }
      var pbConfig = {
        consentManagement: {
          gdpr: { cmpApi: "iab", timeout: config.prebidAuctionDelayMs, defaultGdprScope: state.eeaJurisdiction },
          gpp: { cmpApi: "iab", timeout: config.prebidAuctionDelayMs },
          usp: { cmpApi: "iab", timeout: 100 }
        },
        userSync: {
          auctionDelay: config.prebidAuctionDelayMs,
          filterSettings: isPersonalizedTrackingAllowed()
            ? { iframe: { bidders: "*", filter: "include" } }
            : { all: { bidders: "*", filter: "exclude" } }
        }
      };
      if (!isPersonalizedTrackingAllowed() || (state.vppaVideoDetected && !state.vppaStandaloneConsentValid)) {
        pbConfig.ortb2 = {
          regs: {
            coppa: state.coppaActive ? 1 : 0,
            ext: { us_privacy: (state.gpcActive || state.usOptOutActive) ? "1YYN" : "1YNN" }
          },
          user: { ext: { eids: [] }, data: [] }
        };
      }
      globalObj.pbjs.setConfig(pbConfig);
    });
  }

  function renderGpcIndicatorIfRequired() {
    if (!state.gpcActive || !config.renderGpcConfirmationBadge || !globalObj.document) {
      return;
    }
    var mountBadge = function () {
      if (!globalObj.document.body || globalObj.document.getElementById("mula-gpc-honored-pill")) {
        return;
      }
      var pill = globalObj.document.createElement("div");
      pill.id = "mula-gpc-honored-pill";
      pill.setAttribute("role", "status");
      pill.setAttribute("aria-live", "polite");
      pill.textContent = "Opt-Out Preference Signal (GPC) Honored";
      pill.style.cssText = "position:fixed;bottom:10px;left:10px;z-index:2147483640;padding:4px 10px;font:500 11px/1.4 system-ui,sans-serif;background:#111827;color:#f9fafb;border-radius:999px;opacity:0.9;pointer-events:none;box-shadow:0 1px 4px rgba(0,0,0,.2);";
      globalObj.document.body.appendChild(pill);
    };
    if (globalObj.document.body) {
      mountBadge();
    } else if (typeof globalObj.addEventListener === "function") {
      globalObj.addEventListener("DOMContentLoaded", mountBadge, { once: true });
    }
  }

  function installNetworkAndDomInterceptors() {
    // 1. fetch interceptor
    if (typeof globalObj.fetch === "function") {
      var origFetch = globalObj.fetch.bind(globalObj);
      globalObj.fetch = function mulaGatedFetch(input, init) {
        var rawUrl = (typeof input === "string") ? input : (input && input.url ? input.url : "");
        var decision = evaluateOutboundRequest(rawUrl);
        if (decision.action === "BLOCK") {
          var emptyResp = (typeof globalObj.Response === "function")
            ? new globalObj.Response("", { status: 204, statusText: "Mula Privacy Gatekeeper Blocked" })
            : { ok: true, status: 204, text: function () { return Promise.resolve(""); } };
          return Promise.resolve(emptyResp);
        }
        if (typeof input === "string" && decision.url !== rawUrl) {
          return origFetch(decision.url, init);
        }
        return origFetch(input, init);
      };
    }

    // 2. XMLHttpRequest interceptor
    if (globalObj.XMLHttpRequest && globalObj.XMLHttpRequest.prototype) {
      var origOpen = globalObj.XMLHttpRequest.prototype.open;
      var origSend = globalObj.XMLHttpRequest.prototype.send;
      globalObj.XMLHttpRequest.prototype.open = function mulaGatedXhrOpen(method, url) {
        var decision = evaluateOutboundRequest(String(url || ""));
        this.__mulaBlocked__ = decision.action === "BLOCK";
        var args = Array.prototype.slice.call(arguments);
        if (!this.__mulaBlocked__ && decision.url) {
          args[1] = decision.url;
        }
        return origOpen.apply(this, args);
      };
      globalObj.XMLHttpRequest.prototype.send = function mulaGatedXhrSend() {
        if (this.__mulaBlocked__) {
          return undefined;
        }
        return origSend.apply(this, arguments);
      };
    }

    // 3. navigator.sendBeacon interceptor
    if (globalObj.navigator && typeof globalObj.navigator.sendBeacon === "function") {
      var origBeacon = globalObj.navigator.sendBeacon.bind(globalObj.navigator);
      globalObj.navigator.sendBeacon = function mulaGatedBeacon(url, data) {
        var decision = evaluateOutboundRequest(String(url || ""));
        if (decision.action === "BLOCK") {
          return true;
        }
        return origBeacon(decision.url || url, data);
      };
    }

    // 4. Image / 1x1 Pixel descriptor interceptor (blocks CIPA pen-register Image beacons)
    if (globalObj.HTMLImageElement && globalObj.HTMLImageElement.prototype) {
      var imgDesc = Object.getOwnPropertyDescriptor(globalObj.HTMLImageElement.prototype, "src");
      if (imgDesc && typeof imgDesc.set === "function") {
        Object.defineProperty(globalObj.HTMLImageElement.prototype, "src", {
          configurable: true,
          enumerable: imgDesc.enumerable,
          get: imgDesc.get,
          set: function mulaGatedImgSrc(val) {
            var decision = evaluateOutboundRequest(String(val || ""));
            if (decision.action === "BLOCK") {
              return imgDesc.set.call(this, "data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7");
            }
            return imgDesc.set.call(this, decision.url || val);
          }
        });
      }
    }

    // 5. Synchronous DOM MutationObserver for <script src> and <iframe src>
    if (typeof globalObj.MutationObserver === "function" && globalObj.document && globalObj.document.documentElement) {
      var observer = new globalObj.MutationObserver(function onMutations(mutations) {
        if (isPersonalizedTrackingAllowed()) {
          return;
        }
        for (var i = 0; i < mutations.length; i++) {
          var added = mutations[i].addedNodes;
          if (!added) {
            continue;
          }
          for (var j = 0; j < added.length; j++) {
            var node = added[j];
            if (!node || node.nodeType !== 1) {
              continue;
            }
            var tag = (node.tagName || "").toUpperCase();
            if ((tag === "SCRIPT" || tag === "IFRAME") && node.src) {
              var host = parseHostname(node.src);
              if (hostMatchesList(host, GATED_TRACKER_HOST_SUFFIXES)) {
                var originalSrc = node.src;
                node.setAttribute("data-mula-gated-src", originalSrc);
                if (tag === "SCRIPT") {
                  node.type = "javascript/mula-gated";
                }
                node.removeAttribute("src");
                state.blockedScriptsCount++;
                recordBlockedHost(host);
                state.queuedGatedScripts.push({ tag: tag, src: originalSrc, node: node });
              }
            }
          }
        }
      });
      observer.observe(globalObj.document.documentElement, { childList: true, subtree: true });
    }
  }

  function replayConsentedQueuedScripts() {
    if (!isPersonalizedTrackingAllowed() || !state.queuedGatedScripts.length) {
      return 0;
    }
    var pending = state.queuedGatedScripts.splice(0, state.queuedGatedScripts.length);
    var replayed = 0;
    for (var i = 0; i < pending.length; i++) {
      var item = pending[i];
      if (!item || !item.src || !globalObj.document || typeof globalObj.document.createElement !== "function") {
        continue;
      }
      try {
        if (item.tag === "SCRIPT") {
          var replacement = globalObj.document.createElement("script");
          replacement.async = true;
          replacement.src = sanitizeOutboundUrl(item.src);
          var parent = (item.node && item.node.parentNode)
            ? item.node.parentNode
            : (globalObj.document.head || globalObj.document.body || null);
          if (parent && typeof parent.appendChild === "function") {
            parent.appendChild(replacement);
            replayed++;
          }
        } else if (item.tag === "IFRAME" && item.node && typeof item.node.setAttribute === "function") {
          item.node.setAttribute("src", sanitizeOutboundUrl(item.src));
          replayed++;
        }
      } catch (_err) {}
    }
    return replayed;
  }

  function transitionConsentState(nextMode, options) {
    options = options || {};
    state.cmpResolved = true;
    if (state.cmpResolutionMs === null) {
      var nowPerf = (globalObj.performance && typeof globalObj.performance.now === "function")
        ? globalObj.performance.now()
        : (Date.now() - bootEpochMs);
      state.cmpResolutionMs = Math.max(0, Math.round(nowPerf - bootPerfMs));
    }
    if (typeof options.tcfPurpose1 === "boolean") {
      state.tcfPurpose1StorageAllowed = options.tcfPurpose1;
    }
    if (typeof options.tcfPersonalized === "boolean") {
      state.tcfPersonalizedAdsAllowed = options.tcfPersonalized;
    }
    if (typeof options.usOptOut === "boolean") {
      state.usOptOutActive = options.usOptOut;
    }

    // Priority #1 Non-Negotiable Override: GPC, MHMDA, and COPPA ALWAYS override CMP "Accept"
    if (state.coppaActive || state.mhmdaSensitivePage) {
      state.mode = "SENSITIVE_FAIL_CLOSED";
      evictNonExemptIdentityStorage();
    } else if (state.gpcActive || state.usOptOutActive) {
      state.mode = "US_OPT_OUT_CONTEXTUAL";
      evictNonExemptIdentityStorage();
    } else if (state.eeaJurisdiction && !state.tcfPurpose1StorageAllowed) {
      state.mode = "EEA_LIMITED_NO_STORAGE";
      evictNonExemptIdentityStorage();
    } else {
      state.mode = nextMode;
      replayConsentedQueuedScripts();
    }

    configureCompliantAdStack();
  }

  function attachCmpListenersAndWatchdog() {
    if (state.coppaActive || state.mhmdaSensitivePage) {
      transitionConsentState("SENSITIVE_FAIL_CLOSED", {});
      return;
    }
    if (state.gpcActive) {
      transitionConsentState("US_OPT_OUT_CONTEXTUAL", { usOptOut: true });
      renderGpcIndicatorIfRequired();
      return;
    }

    if (typeof globalObj.__tcfapi === "function") {
      try {
        globalObj.__tcfapi("addEventListener", 2, function onTcfEvent(tcData, success) {
          if (!success || !tcData) {
            return;
          }
          if (tcData.gdprApplies === true) {
            state.eeaJurisdiction = true;
          }
          if (tcData.eventStatus === "tcloaded" || tcData.eventStatus === "useractioncomplete") {
            var pConsents = (tcData.purpose && tcData.purpose.consents) ? tcData.purpose.consents : {};
            var p1 = Boolean(pConsents["1"]);
            var p34 = Boolean(pConsents["3"] && pConsents["4"]);
            transitionConsentState(
              (p1 && p34) ? "CONSENTED_FULL" : "EEA_LIMITED_NO_STORAGE",
              { tcfPurpose1: p1, tcfPersonalized: p34 }
            );
          }
        });
      } catch (_err) {}
    }

    // Fail-closed watchdog: never stay open indefinitely if CMP script crashes or is blocked
    if (typeof globalObj.setTimeout === "function") {
      globalObj.setTimeout(function onCmpWatchdogTimeout() {
        if (!state.cmpResolved) {
          state.mode = state.eeaJurisdiction ? "EEA_LIMITED_NO_STORAGE" : "FAIL_CLOSED_RESTRICTED";
          state.cmpResolved = true;
          state.cmpResolutionMs = config.cmpFailClosedTimeoutMs;
          evictNonExemptIdentityStorage();
          configureCompliantAdStack();
        }
      }, config.cmpFailClosedTimeoutMs);
    }
  }

  // Boot execution sequence (t = 0ms synchronous)
  detectPageContextSignals();
  installSynchronousIabStubs();
  installNetworkAndDomInterceptors();
  attachCmpListenersAndWatchdog();
  configureCompliantAdStack();

  globalObj.MulaPrivacyGatekeeper = {
    version: "1.0.0",
    evaluateUrl: evaluateOutboundRequest,
    sanitizeUrl: sanitizeOutboundUrl,
    evictIdentityStorage: evictNonExemptIdentityStorage,
    applyCmpResolution: transitionConsentState,
    recordStandaloneVppaConsent: function recordStandaloneVppaConsent(ttlDays) {
      var days = Math.min(730, Math.max(1, Number(ttlDays || 730)));
      var now = Date.now();
      var payload = {
        consented: true,
        standaloneDisclosure: true,
        timestampMs: now,
        expiresAtMs: now + days * 24 * 60 * 60 * 1000
      };
      if (globalObj.localStorage) {
        globalObj.localStorage.setItem(VPPA_STORAGE_KEY, JSON.stringify(payload));
      }
      state.vppaStandaloneConsentValid = true;
      return payload;
    },
    revokeAllConsent: function revokeAllConsent() {
      try {
        if (globalObj.localStorage) {
          globalObj.localStorage.removeItem(VPPA_STORAGE_KEY);
        }
      } catch (_err) {}
      state.vppaStandaloneConsentValid = false;
      transitionConsentState("US_OPT_OUT_CONTEXTUAL", { usOptOut: true, tcfPurpose1: false, tcfPersonalized: false });
      return globalObj.MulaPrivacyGatekeeper.getAttestationSnapshot();
    },
    getAttestationSnapshot: function getAttestationSnapshot() {
      detectPageContextSignals();
      return {
        gatekeeper_version: "1.0.0",
        enforcement_mode: state.mode,
        priority_1_fail_closed_active: !isPersonalizedTrackingAllowed(),
        signals: {
          sec_gpc_active: state.gpcActive,
          mhmda_sensitive_page: state.mhmdaSensitivePage,
          coppa_directed: state.coppaActive,
          vppa_video_detected: state.vppaVideoDetected,
          vppa_standalone_2yr_consent_valid: state.vppaStandaloneConsentValid,
          eea_jurisdiction: state.eeaJurisdiction,
          tcf_purpose1_storage_allowed: state.tcfPurpose1StorageAllowed,
          us_opt_out_active: state.usOptOutActive,
          cmp_resolved: state.cmpResolved,
          cmp_resolution_ms: state.cmpResolutionMs
        },
        telemetry_counters_zero_pii: {
          blocked_network_requests: state.blockedRequestsCount,
          blocked_dom_scripts_and_iframes: state.blockedScriptsCount,
          evicted_identity_storage_keys: state.evictedStorageKeysCount,
          sanitized_ad_urls: state.redactedUrlsCount,
          vppa_metadata_redactions: state.vppaRedactionsCount,
          blocked_hosts_sample: state.blockedSampleHosts.slice()
        }
      };
    }
  };
})(typeof globalThis !== "undefined" ? globalThis : (typeof window !== "undefined" ? window : this));

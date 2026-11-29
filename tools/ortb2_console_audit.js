/**
 * Mula Read-Only Prebid & OpenRTB 2.6 (`ortb2`) Console Capture Snippet
 *
 * Paste into Chrome DevTools -> Console on any live publisher article.
 * Captures active `_pbjsGlobals`, `ortb2` site/user/regs objects, `user.ext.eids`,
 * RTD providers (`acBidders`), bidder-scoped `ortb2` overrides, S2S bidders, and
 * `googletag.pubads()` targeting keys — read-only, zero network calls.
 *
 * Paste the copied JSON into https://makemula.ai/signal-auditor to flag custom
 * `ortb2.*.ext.*` paths at risk of SSP stripping and generate a standard IAB
 * Seller-Defined Audience (SDA) patch.
 */
(() => {
  const cap = (v) =>
    Array.isArray(v)
      ? v.length > 20
        ? v.slice(0, 20).concat([`...(+${v.length - 20} more)`])
        : v
      : v;
  const globals =
    window._pbjsGlobals && window._pbjsGlobals.length
      ? window._pbjsGlobals
      : window.pbjs
        ? ["pbjs"]
        : [];
  const ortb2 = { site: { domain: location.hostname }, imp: [], user: { ext: {} } };
  const rtdProviders = [];
  const bidderScoped = [];
  const s2sBidders = [];

  for (const g of globals) {
    const p = window[g];
    if (!p || typeof p.getConfig !== "function") continue;
    const cfg = p.getConfig("ortb2") || {};
    Object.assign(ortb2.site, cfg.site || {});
    if (cfg.user) ortb2.user = Object.assign({}, ortb2.user, cfg.user);
    if (cfg.regs) ortb2.regs = cfg.regs;
    const eids = typeof p.getUserIdsAsEids === "function" ? p.getUserIdsAsEids() : [];
    if (eids && eids.length) {
      ortb2.user.ext = Object.assign({}, ortb2.user.ext, { eids: eids.slice(0, 25) });
    }
    for (const u of (p.adUnits || []).slice(0, 6)) {
      if (u && u.ortb2Imp) {
        ortb2.imp.push(Object.assign({ id: u.code || String(ortb2.imp.length + 1) }, u.ortb2Imp));
      }
    }
    const rtd = p.getConfig("realTimeData");
    if (rtd && Array.isArray(rtd.dataProviders)) {
      for (const dp of rtd.dataProviders) {
        rtdProviders.push({
          name: dp.name,
          waitForIt: !!dp.waitForIt,
          acBidders: dp.params && dp.params.acBidders ? dp.params.acBidders : null,
        });
      }
    }
    const bcfg = typeof p.getBidderConfig === "function" ? p.getBidderConfig() : {};
    for (const [b, bc] of Object.entries(bcfg || {})) {
      if (bc && bc.ortb2) {
        bidderScoped.push({ bidders: [b], ortb2_keys: Object.keys(bc.ortb2) });
      }
    }
    const s2s = p.getConfig("s2sConfig");
    for (const sc of Array.isArray(s2s) ? s2s : s2s ? [s2s] : []) {
      if (sc && Array.isArray(sc.bidders)) s2sBidders.push(...sc.bidders);
    }
  }

  const gptTargeting = {};
  if (window.googletag && typeof googletag.pubads === "function") {
    const pubads = googletag.pubads();
    for (const k of pubads.getTargetingKeys ? pubads.getTargetingKeys() : []) {
      gptTargeting[k] = cap(pubads.getTargeting(k));
    }
  }

  const out = Object.assign({}, ortb2, {
    _runtime_context: {
      pbjs_globals: globals,
      s2s_bidders: s2sBidders,
      rtd_providers: rtdProviders,
      bidder_scoped_ortb2: bidderScoped,
      gpt_targeting: gptTargeting,
    },
  });
  const json = JSON.stringify(out, null, 2);
  if (typeof copy === "function") copy(json);
  console.log(json);
  return out;
})();

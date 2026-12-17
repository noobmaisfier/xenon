import React, { createContext, useContext, useState } from "react";

export type Lang = "en" | "fr";

const translations = {
  en: {
    // Auth & Header
    initControlPlane: "Initializing Xenon Control Plane...",
    consoleTitle: "Xenon Console",
    consoleSubtitle: "Pingora Reverse Proxy & WAF",
    username: "Username",
    password: "Password",
    signIn: "Sign in",
    invalidCredentials: "Invalid credentials",
    toggleTheme: "Toggle theme",
    toggleLang: "Switch language (EN / FR)",
    logout: "Log out",
    live: "LIVE",
    headerMeta: "Pingora Proxy · libmodsecurity v3 · Gen #{gen}",

    // Tabs
    tabOverview: "Overview",
    tabWaf: "WAF & OWASP CRS",
    tabCache: "Cache & Purge",
    tabBot: "Bot Protection",
    tabUpstreams: "Routes & Upstreams",
    tabConfig: "Config & OTel",

    // Overview
    totalRequests: "Total Requests",
    errors5xx: "5xx Errors: {count}",
    cacheHitRatio: "Cache Hit Ratio",
    swrHits: "SWR hits: {count}",
    wafBlockedMonitored: "WAF Blocked / Monitored",
    botsBlockedPow: "Bots Blocked / PoW",
    botsBlockChallenge: "{blocked} block · {challenged} challenge",
    otelConditionalSampling: "OTel Conditional Sampling",
    otelSavedHealthy: "Saved: {count} healthy traces",
    realtimeTraffic: "Real-Time Traffic (Requests vs Cache Hits vs Errors)",
    recentRequests: "Recent Requests",
    colStatus: "Status",
    colRequest: "Request",
    colCache: "Cache",
    colWaf: "WAF",
    colBot: "Bot",
    colOtel: "OTel",
    colLatency: "Latency",

    // WAF Panel
    wafLoading: "Loading libmodsecurity v3 engine...",
    wafUpdated: "WAF rules hot-reloaded (gen #{gen})",
    wafValidationErr: "WAF validation error: {err}",
    wafSyntaxValid: "libmodsecurity v3 & OWASP CRS v4 syntax is valid!",
    wafSyntaxInvalid: "Invalid syntax: {err}",
    wafTitle: "WAF libmodsecurity v3 + OWASP CRS v4",
    wafSubtitle: "Paranoia Level {level} · Max Body {kb} KiB",
    wafEnabled: "WAF Enabled",
    testSyntax: "Test syntax",
    applying: "Applying...",
    applyHotReload: "Apply (Hot-Reload)",
    crsCategoriesTitle: "OWASP CRS v4 Rule Categories",
    monitoringOverridesTitle: "Monitoring Mode Rules (Shadow — zero blocking)",
    monitoringOverridesDesc:
      "Detects and logs without blocking false-positive-prone rules (JSON Shell, Linux Cmd, JSON SQLi, libinjection, LFI).",
    exclusionsTitle: "Endpoint Exclusions",
    exclusionsDesc: "Exclude specific routes (webhooks, rich-text editors...) from WAF inspection.",
    exclNamePlaceholder: "Name (e.g. webhooks)",
    exclPathPlaceholder: "URI Prefix (e.g. /api/webhooks/)",
    add: "Add",
    noExclusions: "No exclusions configured.",
    customRulesTitle: "Custom Rules (YAML & Native ModSecurity SecLang)",
    customRulesDesc:
      "Add simple rules without knowing SecLang, or paste native SecRule directives directly.",
    newSimpleRule: "New simple rule",
    newWafRule: "New WAF Rule",
    ruleNamePlaceholder: "Name (e.g. Block .env files)",
    ruleRegexPlaceholder: "URI Regex (e.g. (?i)/\\.env)",
    block403: "Block (403)",
    monitor: "Monitor",
    cancel: "Cancel",
    seclangBeforeCrs: "Native SecLang (before CRS)",
    recentWafEvents: "Recent WAF Detections ({count})",
    filterAll: "all",
    filterBlocked: "blocked",
    filterMonitored: "monitored",
    colMode: "Mode",
    colRuleId: "Rule ID",
    colCategory: "Category",
    colIp: "IP",
    colMessage: "Message",
    noWafEvents: "No WAF events recorded yet.",

    // WAF Categories
    cat_xss_label: "XSS (Cross-Site Scripting)",
    cat_xss_hint: "Script tags, JS event handlers",
    cat_sqli_label: "SQL Injection",
    cat_sqli_hint: "SQL payloads & libinjection",
    cat_rce_native_label: "RCE / Linux & Shell Commands",
    cat_rce_native_hint: "Often noisy on JSON -> Monitor",
    cat_os_file_access_label: "OS File Access (LFI)",
    cat_os_file_access_hint: "Path traversal /etc/passwd",
    cat_rfi_label: "Remote File Inclusion (RFI)",
    cat_rfi_hint: "Suspicious remote URLs",
    cat_protocol_enforcement_label: "Protocol Enforcement",
    cat_protocol_enforcement_hint: "Strict HTTP compliance",
    cat_generic_nodejs_label: "Generic / NodeJS Attacks",
    cat_generic_nodejs_hint: "SSRF, prototype pollution",
    cat_session_fixation_label: "Session Fixation",
    cat_session_fixation_hint: "Session manipulation",
    cat_php_label: "PHP Injection",
    cat_php_hint: "Off by default if non-PHP",
    cat_java_label: "Java / Spring / Log4j",
    cat_java_hint: "Off by default if non-Java",
    cat_nosql_mongodb_label: "NoSQL / MongoDB",
    cat_nosql_mongodb_hint: "Off by default",
    cat_header_injection_label: "HTTP Header Injection",
    cat_header_injection_hint: "HTTP Splitting / Header Injection",

    // Cache Panel
    cacheLoading: "Loading cache stats...",
    purgeTargetRequired: "Enter at least one target (tag, URL, or prefix)",
    purgeSuccess: "Purge succeeded: {count} entry(ies) invalidated",
    cacheBackendL2: "Backend & Redis L2",
    redisOk: "Redis OK",
    local: "Local",
    cacheHitRatioSwr: "Cache Hit Ratio (incl. SWR)",
    l1EntriesTags: "L1 RAM Entries & Tags",
    trackedTagsUrls: "{tags} tags · {urls} indexed URLs",
    redisL2Activity: "Redis L2 Activity",
    l2WritesPurges: "{writes} writes · {purges} purges",
    purgeTitle: "Invalidation & Purge (Tag / URL / Prefix / Global)",
    purgeDesc:
      "Simultaneously invalidates L1 RAM (via Redis Pub/Sub across all nodes) and L2 Redis storage.",
    purgeKindTags: "By Tag (Surrogate-Key)",
    purgeKindUrl: "By Exact URL",
    purgeKindPrefix: "By URI Prefix",
    purgeKindAll: "Purge All",
    purgePlaceholderTags: "e.g. catalog products",
    purgePlaceholderUrl: "e.g. /items",
    purgePlaceholderPrefix: "e.g. /api/v1/",
    purging: "Purging...",
    purgeNow: "Purge now",
    purgeHistory: "Purge History",
    noPurges: "No purges executed yet.",
    purgeEntriesActor: "{count} entries · by",

    // Bot Panel
    botLoading: "Loading Bot Detection...",
    botUpdated: "Bot Detection updated (gen #{gen})",
    botTitle: "Multi-Layer Bot Detection",
    botSubtitle: "TLS/Headers · Good-Bot DNS Verification (anti-spoofing) · Velocity · SHA-256 JS Proof-of-Work",
    botBlockedCount: "Blocked:",
    botChallengedCount: "Challenged:",
    active: "Enabled",
    apply: "Apply",
    modeLabel: "Mode",
    powThreshold: "JS PoW Challenge Threshold ({val})",
    blockThreshold: "Block Threshold ({val})",
    recentBotEvents: "Recent Bot Events ({count})",
    colAction: "Action",
    colScore: "Score",
    colPath: "Path",
    colSignals: "Signals",
    colUserAgent: "User-Agent",
    noBotEvents: "No suspicious bots detected.",

    // Upstreams Panel
    resolvedLabel: "Resolved: {resolved} · weight={weight}",
    healthy: "HEALTHY",
    unhealthy: "UNHEALTHY",
    configuredRoutes: "Configured Routes ({count})",
    globalRateLimit: "Global Rate Limit:",
    disabled: "disabled",
    colRouteId: "Route ID",
    colHosts: "Hosts",
    colOverrides: "Overrides",

    // Config Panel
    configSaved: "YAML configuration validated and hot-reloaded (gen #{gen})",
    configValidationFailed: "Validation failed: {err}",
    configReloadedDisk: "Reloaded from disk (gen #{gen})",
    tlsAutoCerts: "Automatic TLS & Certificates",
    tlsMode: "Mode:",
    tlsChallenge: "Challenge:",
    tlsExpires: "Expires:",
    otelSamplingTitle: "OpenTelemetry Conditional Sampling",
    otelEndpoint: "OTLP Endpoint:",
    otelActive: "active",
    otelInactive: "inactive",
    otelErrors: "Errors (>= {min}):",
    otelSlowReqs: "Slow requests (>= {ms}ms):",
    otelHealthyReqs: "Healthy & fast requests:",
    loading: "Loading...",
    yamlEditorTitle: "xenon.yaml Editor (Hot-Reload)",
    generationLabel: "Generation #{gen}",
    reloadFromDisk: "Reload from disk",
    validating: "Validating...",
    validateAndApply: "Validate & Apply",
  },
  fr: {
    // Auth & Header
    initControlPlane: "Initialisation de Xenon Control Plane...",
    consoleTitle: "Xenon Console",
    consoleSubtitle: "Pingora Reverse Proxy & WAF",
    username: "Utilisateur",
    password: "Mot de passe",
    signIn: "Se connecter",
    invalidCredentials: "Identifiants invalides",
    toggleTheme: "Changer de thème",
    toggleLang: "Changer de langue (EN / FR)",
    logout: "Déconnexion",
    live: "LIVE",
    headerMeta: "Pingora Proxy · libmodsecurity v3 · Gen #{gen}",

    // Tabs
    tabOverview: "Vue d'ensemble",
    tabWaf: "WAF & OWASP CRS",
    tabCache: "Cache & Purge",
    tabBot: "Bot Protection",
    tabUpstreams: "Routes & Upstreams",
    tabConfig: "Config & OTel",

    // Overview
    totalRequests: "Requêtes totales",
    errors5xx: "Erreurs 5xx : {count}",
    cacheHitRatio: "Cache Hit Ratio",
    swrHits: "SWR hits : {count}",
    wafBlockedMonitored: "WAF Bloqué / Monitoré",
    botsBlockedPow: "Bots bloqués / PoW",
    botsBlockChallenge: "{blocked} block · {challenged} challenge",
    otelConditionalSampling: "OTel Conditional Sampling",
    otelSavedHealthy: "Économisées : {count} traces saines",
    realtimeTraffic: "Trafic temps réel (Requêtes vs Cache Hits vs Erreurs)",
    recentRequests: "Dernières requêtes",
    colStatus: "Statut",
    colRequest: "Requête",
    colCache: "Cache",
    colWaf: "WAF",
    colBot: "Bot",
    colOtel: "OTel",
    colLatency: "Latence",

    // WAF Panel
    wafLoading: "Chargement du moteur libmodsecurity v3...",
    wafUpdated: "Règles WAF appliquées à chaud (gen #{gen})",
    wafValidationErr: "Erreur validation WAF : {err}",
    wafSyntaxValid: "Syntaxe libmodsecurity v3 & OWASP CRS v4 valide !",
    wafSyntaxInvalid: "Syntaxe invalide : {err}",
    wafTitle: "WAF libmodsecurity v3 + OWASP CRS v4",
    wafSubtitle: "Paranoia Level {level} · Max Body {kb} KiB",
    wafEnabled: "WAF Actif",
    testSyntax: "Tester syntaxe",
    applying: "Application...",
    applyHotReload: "Appliquer (Hot-Reload)",
    crsCategoriesTitle: "Catégories de règles OWASP CRS v4",
    monitoringOverridesTitle: "Règles en mode Monitoring (Shadow — zéro blocage)",
    monitoringOverridesDesc:
      "Détecte et journalise sans bloquer les règles sujettes aux faux positifs (Shell JSON, Linux Cmd, SQLi JSON, libinjection, LFI).",
    exclusionsTitle: "Exclusions d'endpoints",
    exclusionsDesc: "Exclure des routes (webhooks, éditeurs rich-text...) du WAF.",
    exclNamePlaceholder: "Nom (ex: webhooks)",
    exclPathPlaceholder: "Préfixe URI (ex: /api/webhooks/)",
    add: "Ajouter",
    noExclusions: "Aucune exclusion configurée.",
    customRulesTitle: "Règles personnalisées (YAML & SecLang ModSecurity natif)",
    customRulesDesc:
      "Ajoutez vos propres règles facilement sans connaître SecLang, ou collez directement des SecRule natives.",
    newSimpleRule: "Nouvelle règle simple",
    newWafRule: "Nouvelle règle WAF",
    ruleNamePlaceholder: "Nom (ex: Bloquer fichiers .env)",
    ruleRegexPlaceholder: "Regex URI (ex: (?i)/\\.env)",
    block403: "Block (403)",
    monitor: "Monitor",
    cancel: "Annuler",
    seclangBeforeCrs: "SecLang natif (avant CRS)",
    recentWafEvents: "Détections WAF récentes ({count})",
    filterAll: "toutes",
    filterBlocked: "bloquées",
    filterMonitored: "monitorées",
    colMode: "Mode",
    colRuleId: "Rule ID",
    colCategory: "Catégorie",
    colIp: "IP",
    colMessage: "Message",
    noWafEvents: "Aucun événement WAF enregistré pour le moment.",

    // WAF Categories
    cat_xss_label: "XSS (Cross-Site Scripting)",
    cat_xss_hint: "Balises script, attributs JS",
    cat_sqli_label: "SQL Injection",
    cat_sqli_hint: "Requêtes SQL & libinjection",
    cat_rce_native_label: "RCE / Commandes Linux & Shell",
    cat_rce_native_hint: "Souvent bruyant sur JSON -> Monitor",
    cat_os_file_access_label: "Accès Fichiers OS (LFI)",
    cat_os_file_access_hint: "Path traversal /etc/passwd",
    cat_rfi_label: "Remote File Inclusion (RFI)",
    cat_rfi_hint: "URLs distantes suspectes",
    cat_protocol_enforcement_label: "Protocol Enforcement",
    cat_protocol_enforcement_hint: "Conformité HTTP stricte",
    cat_generic_nodejs_label: "Attaques Génériques / NodeJS",
    cat_generic_nodejs_hint: "SSRF, prototype pollution",
    cat_session_fixation_label: "Session Fixation",
    cat_session_fixation_hint: "Manipulation de session",
    cat_php_label: "PHP Injection",
    cat_php_hint: "Désactivé par défaut si non-PHP",
    cat_java_label: "Java / Spring / Log4j",
    cat_java_hint: "Désactivé par défaut si non-Java",
    cat_nosql_mongodb_label: "NoSQL / MongoDB",
    cat_nosql_mongodb_hint: "Désactivé par défaut",
    cat_header_injection_label: "Injection d'entête HTTP",
    cat_header_injection_hint: "HTTP Splitting / Header Injection",

    // Cache Panel
    cacheLoading: "Chargement du cache...",
    purgeTargetRequired: "Indiquez au moins une cible (tag, URL ou préfixe)",
    purgeSuccess: "Purge réussie : {count} entrée(s) invalidée(s)",
    cacheBackendL2: "Backend & Redis L2",
    redisOk: "Redis OK",
    local: "Local",
    cacheHitRatioSwr: "Cache Hit Ratio (incl. SWR)",
    l1EntriesTags: "Entrées RAM L1 & Tags",
    trackedTagsUrls: "{tags} tags · {urls} URLs indexées",
    redisL2Activity: "Activité Redis L2",
    l2WritesPurges: "{writes} écritures · {purges} purges",
    purgeTitle: "Invalidation & Purge (Tag / URL / Préfixe / Globale)",
    purgeDesc:
      "Invalide simultanément la RAM L1 (via Redis Pub/Sub sur tous les nœuds) et le stockage L2 Redis.",
    purgeKindTags: "Par Tag (Surrogate-Key)",
    purgeKindUrl: "Par URL exacte",
    purgeKindPrefix: "Par Préfixe URI",
    purgeKindAll: "Purge Totale",
    purgePlaceholderTags: "ex: catalog products",
    purgePlaceholderUrl: "ex: /items",
    purgePlaceholderPrefix: "ex: /api/v1/",
    purging: "Purge...",
    purgeNow: "Purger maintenant",
    purgeHistory: "Historique des purges",
    noPurges: "Aucune purge effectuée.",
    purgeEntriesActor: "{count} entrées · par",

    // Bot Panel
    botLoading: "Chargement Bot Detection...",
    botUpdated: "Bot Detection mise à jour (gen #{gen})",
    botTitle: "Bot Detection Multi-Couches",
    botSubtitle: "TLS/Headers · Vérification DNS bons bots (anti-spoofing) · Vélocité · JS Proof-of-Work SHA-256",
    botBlockedCount: "Bloqués :",
    botChallengedCount: "Challengés :",
    active: "Actif",
    apply: "Appliquer",
    modeLabel: "Mode",
    powThreshold: "Seuil Challenge JS PoW ({val})",
    blockThreshold: "Seuil Blocage ({val})",
    recentBotEvents: "Événements Bot récents ({count})",
    colAction: "Action",
    colScore: "Score",
    colPath: "Path",
    colSignals: "Signaux",
    colUserAgent: "User-Agent",
    noBotEvents: "Aucun bot suspect détecté.",

    // Upstreams Panel
    resolvedLabel: "Résolu : {resolved} · weight={weight}",
    healthy: "HEALTHY",
    unhealthy: "UNHEALTHY",
    configuredRoutes: "Routes configurées ({count})",
    globalRateLimit: "Rate Limit global :",
    disabled: "désactivé",
    colRouteId: "Route ID",
    colHosts: "Hosts",
    colOverrides: "Overrides",

    // Config Panel
    configSaved: "Configuration YAML validée et rechargée (gen #{gen})",
    configValidationFailed: "Validation échouée : {err}",
    configReloadedDisk: "Rechargé depuis le disque (gen #{gen})",
    tlsAutoCerts: "TLS Automatique & Certificats",
    tlsMode: "Mode :",
    tlsChallenge: "Challenge :",
    tlsExpires: "Expire :",
    otelSamplingTitle: "Sampling Conditionnel OpenTelemetry",
    otelEndpoint: "Endpoint OTLP :",
    otelActive: "actif",
    otelInactive: "inactif",
    otelErrors: "Erreurs (>= {min}) :",
    otelSlowReqs: "Requêtes lentes (>= {ms}ms) :",
    otelHealthyReqs: "Requêtes saines et rapides :",
    loading: "Chargement...",
    yamlEditorTitle: "Éditeur xenon.yaml (Hot-Reload)",
    generationLabel: "Génération #{gen}",
    reloadFromDisk: "Recharger du disque",
    validating: "Validation...",
    validateAndApply: "Valider & Appliquer",
  },
} as const;

export type TranslationKey = keyof typeof translations.en;

interface I18nContextValue {
  lang: Lang;
  setLang: (lang: Lang) => void;
  toggleLang: () => void;
  t: (key: TranslationKey, vars?: Record<string, string | number>) => string;
}

const I18nContext = createContext<I18nContextValue | null>(null);

function detectInitialLang(): Lang {
  try {
    const saved = localStorage.getItem("xenon-lang");
    if (saved === "en" || saved === "fr") return saved;
    if (typeof navigator !== "undefined" && navigator.language.toLowerCase().startsWith("fr")) {
      return "fr";
    }
  } catch {
    // ignore storage errors
  }
  return "en";
}

export const I18nProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [lang, setLangState] = useState<Lang>(detectInitialLang);

  const setLang = (next: Lang) => {
    setLangState(next);
    try {
      localStorage.setItem("xenon-lang", next);
    } catch {
      // ignore storage errors
    }
  };

  const toggleLang = () => setLang(lang === "en" ? "fr" : "en");

  const t = (key: TranslationKey, vars?: Record<string, string | number>): string => {
    let text: string = translations[lang][key] ?? translations.en[key] ?? key;
    if (vars) {
      for (const [k, v] of Object.entries(vars)) {
        text = text.replaceAll(`{${k}}`, String(v));
      }
    }
    return text;
  };

  return (
    <I18nContext.Provider value={{ lang, setLang, toggleLang, t }}>
      {children}
    </I18nContext.Provider>
  );
};

export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (!ctx) throw new Error("useI18n must be used inside I18nProvider");
  return ctx;
}

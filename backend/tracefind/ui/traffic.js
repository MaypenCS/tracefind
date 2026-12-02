// Anonymous traffic counting for the private /stats page.
// Sends one "visit" per browser tab session, and tags this tab's API calls with its traffic
// source (utm_source if the link was tagged, else the referrer family) so the stats page can show
// which sources lead to email searches. No identifiers are sent or stored.

// Loaded as a plain script before the app so it's in place before the first API call.
(() => {
function detectSource() {
  const utm = new URLSearchParams(location.search).get('utm_source');
  if (utm) return utm;
  let ref = '';
  try { ref = document.referrer ? new URL(document.referrer).hostname : ''; } catch (_) {}
  if (!ref || ref === location.hostname) return 'direct';
  for (const [k, v] of [['facebook', 'facebook'], ['fb.', 'facebook'], ['instagram', 'instagram'], ['google', 'google'],
                        ['bing', 'bing'], ['duckduckgo', 'duckduckgo'], ['linkedin', 'linkedin'], ['t.co', 'x'],
                        ['tiktok', 'tiktok'], ['whatsapp', 'whatsapp'], ['maypencs.net', 'maypencs.net'],
                        ['github', 'github']]) if (ref.includes(k)) return v;
  return 'other-site';
}

let source = 'direct';
let firstVisit = true;
try {
  firstVisit = sessionStorage.getItem('tf_seen') !== '1';
  source = (firstVisit ? null : sessionStorage.getItem('tf_src')) || detectSource();
  sessionStorage.setItem('tf_seen', '1');
  sessionStorage.setItem('tf_src', source);
} catch (_) { source = detectSource(); }

// Add the source header to same-origin /api calls.
const nativeFetch = window.fetch.bind(window);
window.fetch = (input, init = {}) => {
  try {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    const u = new URL(url, location.href);
    if (u.origin === location.origin && u.pathname.startsWith('/api/') && !(input instanceof Request)) {
      const headers = new Headers(init.headers || {});
      headers.set('X-Tracefind-Src', source.slice(0, 32));
      init = { ...init, headers };
    }
  } catch (_) {}
  return nativeFetch(input, init);
};

if (firstVisit) {
  nativeFetch('/api/hit', { method: 'POST', headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({ kind: 'visit', source }) }).catch(() => {});
}
})();

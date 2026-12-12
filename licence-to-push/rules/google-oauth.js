// ruleid: google-oauth-request-without-state
const q1 = new URLSearchParams({ client_id: id, redirect_uri: r, response_type: 'token', scope });
// ok: google-oauth-request-without-state
const q2 = new URLSearchParams({ client_id: id, redirect_uri: r, response_type: 'token', scope, state });
// ok: google-oauth-request-without-state
const q3 = new URLSearchParams({ client_id: id, response_type: 'token', scope, state: s });
// ruleid: google-oauth-include-granted-scopes
const q4 = new URLSearchParams({ client_id: id, scope, state, include_granted_scopes: 'true' });
// ruleid: google-broad-scope
const S1 = ['https://www.googleapis.com/auth/drive'];
// ok: google-broad-scope
const S2 = ['https://www.googleapis.com/auth/drive.file', 'https://www.googleapis.com/auth/chat.spaces.readonly'];

async function bad(h) {
  // ruleid: google-redirect-token-left-in-url
  const t = h.get('access_token');
  // ruleid: google-token-reaches-unsafe-sink
  localStorage.setItem('token', t);
  // ruleid: google-token-reaches-unsafe-sink
  console.log('got', t);
}
const g = {
  async handleRedirect() {
    const h = new URLSearchParams(location.hash.slice(1));
    history.replaceState(null, '', location.pathname);
    // ok: google-redirect-token-left-in-url
    await vault.put(h.get('access_token'));
  },
  async leaky() {
    const h = new URLSearchParams(location.hash.slice(1));
    // ruleid: google-redirect-token-left-in-url
    await vault.put(h.get('access_token'));
  }
};
// ruleid: dom-html-from-value
el.innerHTML = file.name;
// ok: dom-html-from-value
el.textContent = file.name;
// ok: google-broad-scope
const S3 = { full: 'https://www.googleapis.com/auth/drive' // RESTRICTED: read and change the whole Drive
};
// ruleid: google-gis-token-client-scopes-not-pinned
const c1 = google.accounts.oauth2.initTokenClient({ client_id: id, scope, callback: (r) => use(r) });
// ok: google-gis-token-client-scopes-not-pinned
const c2 = google.accounts.oauth2.initTokenClient({ client_id: id, scope, include_granted_scopes: false, callback: (resp) => {
  // ruleid: google-token-reaches-unsafe-sink
  sessionStorage.setItem('t', resp.access_token);
} });
const fake = {
  // ok: google-oauth-include-granted-scopes
  initTokenClient({ scope, callback, include_granted_scopes }) { assert.equal(include_granted_scopes, false); },
};

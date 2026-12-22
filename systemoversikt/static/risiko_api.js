// Change log:
// 2026-12-22: Re-login via popup instead of reload prompt – banner + /sikkerhet/risiko/reauth/; requests that hit
//             session expiry wait for re-login and are retried (fresh CSRF from cookie) so unsaved edits survive.
// 2026-12-22: Use redirect:'manual' and treat opaqueredirect as session expiry – Azure App Proxy
//             302 to login.microsoftonline.com was blocked by CSP and surfaced as "Failed to fetch".
// 2026-10-12: Only treat 401/redirect/session_expired as login expiry – not HTML 500/CSRF pages.
// 2026-08-23: Shared fetch wrapper – session expiry detection, CSRF, and heartbeat for risk AJAX pages.

(function (window) {
  'use strict';

  var DEFAULT_SESSION_PING_URL = '/sikkerhet/risiko/api/session/';
  var DEFAULT_SESSION_PING_MS = 5 * 60 * 1000;
  var REAUTH_URL = '/sikkerhet/risiko/reauth/';
  // Must match the channel name in templates/risiko_reauth_done.html.
  var REAUTH_CHANNEL_NAME = 'kartotek-risiko-reauth';
  var sessionPingTimer = null;
  var sessionPingUrl = DEFAULT_SESSION_PING_URL;
  var sessionExpired = false;
  var reauthWaiters = [];
  var reauthBanner = null;
  var reauthBannerText = null;
  var reauthListenersBound = false;
  var visibilityListenerBound = false;

  function getCsrfCookie() {
    var match = document.cookie.match(/(?:^|;\s*)kartotek_csrf_cookie=([^;]+)/);
    if (match) {
      return decodeURIComponent(match[1]);
    }
    match = document.cookie.match(/(?:^|;\s*)csrftoken=([^;]+)/);
    return match ? decodeURIComponent(match[1]) : '';
  }

  function getCsrfToken() {
    var el = document.querySelector('[name=csrfmiddlewaretoken]');
    if (el && el.value) {
      return el.value;
    }
    return getCsrfCookie();
  }

  function sessionExpiredError(message, response, data) {
    var err = new Error(message || 'Sesjonen er utløpt');
    err.isSessionExpired = true;
    err.status = response ? response.status : 401;
    err.data = data || null;
    return err;
  }

  function isSessionExpiredResponse(response, data) {
    if (!response) {
      return false;
    }
    if (response.type === 'opaqueredirect' || response.redirected) {
      return true;
    }
    if (response.status === 401) {
      return true;
    }
    if (data && data.error === 'session_expired') {
      return true;
    }
    return false;
  }

  function unexpectedResponseError(response) {
    var status = response ? response.status : 0;
    var message =
      status === 403
        ? 'Forespørselen ble avvist. Last siden på nytt og prøv igjen.'
        : status
          ? 'Uventet svar fra serveren (HTTP ' + status + '). Prøv å laste siden på nytt.'
          : 'Uventet svar fra serveren. Prøv å laste siden på nytt.';
    var err = new Error(message);
    err.status = status;
    err.data = null;
    return err;
  }

  function makeBannerButton(label, className, onClick) {
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = className;
    btn.textContent = label;
    btn.addEventListener('click', onClick);
    return btn;
  }

  function ensureReauthBanner() {
    if (reauthBanner) {
      return reauthBanner;
    }
    reauthBanner = document.createElement('div');
    reauthBanner.className = 'alert alert-warning shadow';
    reauthBanner.setAttribute('role', 'alert');
    reauthBanner.style.cssText =
      'position:fixed;top:10px;left:50%;transform:translateX(-50%);z-index:2000;max-width:640px;';
    reauthBannerText = document.createElement('div');
    reauthBannerText.className = 'mb-2';
    reauthBanner.appendChild(reauthBannerText);
    reauthBanner.appendChild(
      makeBannerButton('Logg inn på nytt', 'btn btn-primary btn-sm mr-2', openReauthPopup)
    );
    reauthBanner.appendChild(
      makeBannerButton('Last siden på nytt', 'btn btn-outline-secondary btn-sm', function () {
        window.location.reload();
      })
    );
    document.body.appendChild(reauthBanner);
    return reauthBanner;
  }

  function setReauthBannerText(text) {
    ensureReauthBanner();
    reauthBannerText.textContent = text;
  }

  function openReauthPopup() {
    var popup = window.open(REAUTH_URL, 'kartotek_reauth', 'width=520,height=640');
    if (!popup) {
      setReauthBannerText(
        'Nettleseren blokkerte innloggingsvinduet. Tillat popup-vinduer for denne siden og prøv igjen, ' +
          'eller last siden på nytt (ulagrede endringer går da tapt).'
      );
      return;
    }
    setReauthBannerText(
      'Fullfør innloggingen i det nye vinduet. Endringene dine lagres automatisk når du er logget inn igjen.'
    );
  }

  function onReauthChannelMessage(event) {
    if (event && event.data && event.data.type === 'reauth-done') {
      checkSessionRestored();
    }
  }

  function bindReauthListeners() {
    if (reauthListenersBound) {
      return;
    }
    reauthListenersBound = true;
    if ('BroadcastChannel' in window) {
      new window.BroadcastChannel(REAUTH_CHANNEL_NAME).addEventListener('message', onReauthChannelMessage);
    }
    // Fallback when the popup could not notify us (e.g. closed manually after login).
    window.addEventListener('focus', checkSessionRestored);
  }

  function handleSessionExpired() {
    bindReauthListeners();
    if (sessionExpired) {
      return;
    }
    sessionExpired = true;
    setReauthBannerText(
      'Innloggingen har utløpt. Logg inn på nytt for å fortsette – endringene dine blir ikke borte.'
    );
    reauthBanner.style.display = '';
  }

  function reauthCompleted() {
    sessionExpired = false;
    if (reauthBanner) {
      reauthBanner.style.display = 'none';
    }
    var waiters = reauthWaiters;
    reauthWaiters = [];
    waiters.forEach(function (resolve) {
      resolve();
    });
  }

  function waitForReauth() {
    handleSessionExpired();
    return new Promise(function (resolve) {
      reauthWaiters.push(resolve);
    });
  }

  // Resolves to 'ok', 'expired' or 'unknown' (network blip / unexpected response).
  function checkSessionStatus() {
    return fetch(sessionPingUrl, { credentials: 'same-origin', method: 'GET', redirect: 'manual' })
      .then(function (response) {
        if (isSessionExpiredResponse(response, null)) {
          return 'expired';
        }
        var ct = (response.headers.get('content-type') || '').toLowerCase();
        if (ct.indexOf('application/json') === -1) {
          return 'expired';
        }
        return response.json().then(function (data) {
          if (isSessionExpiredResponse(response, data) || !response.ok) {
            return 'expired';
          }
          return 'ok';
        });
      })
      .catch(function () {
        return 'unknown';
      });
  }

  function checkSessionRestored() {
    if (!sessionExpired) {
      return;
    }
    checkSessionStatus().then(function (status) {
      if (status === 'ok') {
        reauthCompleted();
      }
    });
  }

  function parseJsonResponse(response) {
    var ct = (response.headers.get('content-type') || '').toLowerCase();
    if (isSessionExpiredResponse(response, null)) {
      handleSessionExpired();
      return Promise.reject(sessionExpiredError('Sesjonen er utløpt', response, null));
    }
    if (ct.indexOf('application/json') === -1 && ct.indexOf('+json') === -1) {
      // Non-JSON (HTML 500/CSRF/proxy) – not necessarily a lost login session.
      return Promise.reject(unexpectedResponseError(response));
    }
    return response.text().then(function (text) {
      var data = null;
      if (text) {
        try {
          data = JSON.parse(text);
        } catch (e) {
          return Promise.reject(unexpectedResponseError(response));
        }
      } else {
        data = {};
      }
      if (isSessionExpiredResponse(response, data)) {
        handleSessionExpired();
        return Promise.reject(sessionExpiredError('Sesjonen er utløpt', response, data));
      }
      if (!response.ok) {
        var err = new Error((data && data.error) || 'Forespørsel feilet');
        err.data = data;
        err.status = response.status;
        throw err;
      }
      return data;
    });
  }

  // Session-expired responses are rejected by the server/proxy before any mutation, so retrying is safe.
  // On retry the CSRF token is read from the cookie, since Django rotates it if the login was renewed.
  function fetchWithReauth(url, buildOptions, isRetry) {
    return fetch(url, buildOptions(isRetry))
      .then(parseJsonResponse)
      .catch(function (err) {
        if (err && err.isSessionExpired) {
          return waitForReauth().then(function () {
            return fetchWithReauth(url, buildOptions, true);
          });
        }
        throw err;
      });
  }

  function fetchJson(url, options) {
    var opts = options || {};
    opts.credentials = 'same-origin';
    opts.redirect = 'manual';
    opts.headers = opts.headers || {};
    if (opts.body && !opts.headers['Content-Type'] && !(opts.body instanceof FormData)) {
      opts.headers['Content-Type'] = 'application/json';
    }
    var method = (opts.method || 'GET').toUpperCase();
    var needsCsrf = method !== 'GET' && method !== 'HEAD';
    if (needsCsrf && !opts.headers['X-CSRFToken']) {
      opts.headers['X-CSRFToken'] = opts.csrfToken || getCsrfToken();
    }
    delete opts.csrfToken;
    return fetchWithReauth(url, function (isRetry) {
      if (isRetry && needsCsrf) {
        opts.headers['X-CSRFToken'] = getCsrfCookie() || getCsrfToken();
      }
      return opts;
    }, false);
  }

  function fetchFormData(url, formData, method, csrfToken) {
    return fetchWithReauth(url, function (isRetry) {
      return {
        method: method || 'POST',
        credentials: 'same-origin',
        redirect: 'manual',
        headers: { 'X-CSRFToken': isRetry ? getCsrfCookie() || getCsrfToken() : csrfToken || getCsrfToken() },
        body: formData,
      };
    }, false);
  }

  function getJson(url) {
    return fetchJson(url, { method: 'GET' });
  }

  function postJson(url, body, method) {
    return fetchJson(url, {
      method: method || 'POST',
      body: JSON.stringify(body || {}),
    });
  }

  function pingSession() {
    if (document.visibilityState && document.visibilityState !== 'visible') {
      return;
    }
    checkSessionStatus().then(function (status) {
      if (status === 'expired') {
        handleSessionExpired();
      } else if (status === 'ok' && sessionExpired) {
        reauthCompleted();
      }
      // 'unknown' = network blip – next user action or ping will retry.
    });
  }

  function onVisibilityChange() {
    if (document.visibilityState === 'visible') {
      pingSession();
    }
  }

  function stopSessionPing() {
    if (sessionPingTimer) {
      clearInterval(sessionPingTimer);
      sessionPingTimer = null;
    }
    if (visibilityListenerBound) {
      document.removeEventListener('visibilitychange', onVisibilityChange);
      visibilityListenerBound = false;
    }
  }

  function startSessionPing(url, intervalMs) {
    stopSessionPing();
    sessionPingUrl = url || DEFAULT_SESSION_PING_URL;
    var ms = typeof intervalMs === 'number' && intervalMs > 0 ? intervalMs : DEFAULT_SESSION_PING_MS;
    sessionPingTimer = setInterval(pingSession, ms);
    if (!visibilityListenerBound) {
      document.addEventListener('visibilitychange', onVisibilityChange);
      visibilityListenerBound = true;
    }
  }

  window.RisikoApi = {
    getCsrfToken: getCsrfToken,
    fetchJson: fetchJson,
    fetchFormData: fetchFormData,
    getJson: getJson,
    postJson: postJson,
    parseJsonResponse: parseJsonResponse,
    isSessionExpiredResponse: isSessionExpiredResponse,
    handleSessionExpired: handleSessionExpired,
    startSessionPing: startSessionPing,
    stopSessionPing: stopSessionPing,
    DEFAULT_SESSION_PING_URL: DEFAULT_SESSION_PING_URL,
  };
})(window);

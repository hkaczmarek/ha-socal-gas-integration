"""Browser authentication via Browserless Chrome /function API.

Sends Puppeteer JavaScript to a Browserless Chrome instance over HTTP.
The JS runs headless Chromium to handle the socalgas.com login flow,
captures the AccessToken from SmartCMobile requests, and returns it.

Once the AccessToken is obtained, all subsequent SmartCMobile API calls
(gnnmapping, Green Button download) work with plain HTTP.
"""
from __future__ import annotations

import logging
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

import aiohttp

_LOGGER = logging.getLogger(__name__)

# Puppeteer code executed inside Browserless via /function endpoint.
# Receives {page, context} where context = {username, password}.
# Returns JSON with access_token + account_number, or error + error_type.
_LOGIN_JS = r"""
export default async ({ page, context }) => {
  const { username, password } = context;

  let accessToken = null;
  let accountNumber = null;

  // Capture AccessToken from outgoing SmartCMobile requests
  page.on('request', (request) => {
    if (request.url().includes('smartcmobile.com')) {
      const headers = request.headers();
      if (headers['accesstoken']) {
        accessToken = headers['accesstoken'];
      }
    }
  });

  // Capture account number from API responses
  page.on('response', async (response) => {
    if (response.url().includes('get-bill-account-list') && response.status() === 200) {
      try {
        const data = await response.json();
        if (data && typeof data === 'object') {
          const accounts = data.billAccounts || data.accounts || [];
          if (Array.isArray(accounts) && accounts.length > 0) {
            const acct = accounts[0];
            let num = String(acct.billAccountNumber || acct.accountNumber || '');
            if (num.length === 11) num = num.slice(0, 10);
            if (num) accountNumber = num;
          }
        }
      } catch (e) { /* ignore parse errors */ }
    }
  });

  await page.setUserAgent(
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 ' +
    '(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
  );

  // Step 1: Login page
  await page.goto('https://myaccount.socalgas.com/ui/login', {
    waitUntil: 'networkidle2',
    timeout: 60000,
  });

  // Step 2: Fill credentials using keyboard input
  // Login form uses web components (scg-text-field) with shadow DOM,
  // so regular selectors can't reach the inputs. We get element handles
  // to the shadow DOM inputs and use keyboard.type() for real key events.
  const emailHandle = await page.evaluateHandle(() => {
    const fields = document.querySelectorAll('scg-text-field');
    for (const host of fields) {
      const sr = host.shadowRoot;
      if (!sr) continue;
      const inp = sr.querySelector('input');
      if (inp && (inp.type === 'email' || inp.id === 'email')) return inp;
    }
    return null;
  });

  const passHandle = await page.evaluateHandle(() => {
    const fields = document.querySelectorAll('scg-text-field');
    for (const host of fields) {
      const sr = host.shadowRoot;
      if (!sr) continue;
      const inp = sr.querySelector('input');
      if (inp && (inp.type === 'password' || inp.id === 'password')) return inp;
    }
    return null;
  });

  const inputsFound = await page.evaluate(
    (e, p) => !!e && !!p, emailHandle, passHandle
  );
  if (!inputsFound) {
    return {
      data: { error: 'Could not find login form fields on page', error_type: 'connection' },
      type: 'application/json',
    };
  }

  // Focus and type into each field — real keyboard events work with
  // the web component framework unlike programmatic value setting.
  await emailHandle.focus();
  await page.keyboard.type(username, { delay: 30 });
  await passHandle.focus();
  await page.keyboard.type(password, { delay: 30 });

  await new Promise(r => setTimeout(r, 500));

  // Find and click the "Log In" button inside scg-button shadow DOM.
  // There are multiple scg-button elements on the page; target by text.
  const clicked = await page.evaluate(() => {
    const scgBtns = document.querySelectorAll('scg-button');
    for (const host of scgBtns) {
      const sr = host.shadowRoot;
      if (!sr) continue;
      const b = sr.querySelector('button');
      if (b && b.textContent.trim() === 'Log In') {
        b.click();
        return true;
      }
    }
    // Fallback: any submit button
    const btn = document.querySelector('button[type="submit"]');
    if (btn) { btn.click(); return true; }
    return false;
  });

  if (!clicked) {
    return {
      data: { error: 'Could not find submit button on login page', error_type: 'connection' },
      type: 'application/json',
    };
  }

  // Helpers for the 2FA screens. Like the login form, they are built from
  // web components, so search through every shadow root.
  const findCodeInput = () => page.evaluateHandle(() => {
    const walk = (root) => {
      for (const el of root.querySelectorAll('*')) {
        if (el.tagName === 'INPUT') {
          const t = (el.type || '').toLowerCase();
          if (t === 'email' || t === 'password' || t === 'checkbox' || t === 'hidden') continue;
          const ph = el.getAttribute('placeholder') || '';
          if (/^0{4,8}$/.test(ph) ||
              el.getAttribute('autocomplete') === 'one-time-code' ||
              el.getAttribute('inputmode') === 'numeric' ||
              el.getAttribute('maxlength') === '6') {
            return el;
          }
        }
        if (el.shadowRoot) {
          const found = walk(el.shadowRoot);
          if (found) return found;
        }
      }
      return null;
    };
    return walk(document);
  });

  const hasHandle = (h) => page.evaluate((el) => !!el, h);

  const clickByText = (texts) => page.evaluate((texts) => {
    const walk = (root) => {
      for (const el of root.querySelectorAll('button, [role="button"], a')) {
        const label = (el.textContent || '').trim().toLowerCase();
        if (texts.some((t) => label === t || label.includes(t))) {
          el.click();
          return true;
        }
      }
      for (const el of root.querySelectorAll('*')) {
        if (el.shadowRoot && walk(el.shadowRoot)) return true;
      }
      return false;
    };
    return walk(document);
  }, texts);

  // Method cards are not always buttons: find the smallest element whose
  // text mentions the method, then click a button inside it (or the card).
  const clickMethodCard = (texts) => page.evaluate((texts) => {
    let best = null;
    const walk = (root) => {
      for (const el of root.querySelectorAll('*')) {
        const label = (el.textContent || '').toLowerCase();
        if (texts.some((t) => label.includes(t))) {
          if (!best || (best.textContent || '').length > label.length) best = el;
        }
        if (el.shadowRoot) walk(el.shadowRoot);
      }
    };
    walk(document);
    if (!best) return false;
    let target = best;
    for (let i = 0; i < 4 && target; i++) {
      const btn = target.querySelector && target.querySelector('button, [role="button"], a');
      if (btn) { btn.click(); return true; }
      target = target.parentElement;
    }
    best.click();
    return true;
  }, texts);

  const bodyText = () => page.evaluate(() => {
    const parts = [];
    const walk = (root) => {
      for (const el of root.querySelectorAll('*')) {
        if (el.shadowRoot) walk(el.shadowRoot);
      }
      if (root.body) parts.push(root.body.innerText || '');
      else if (root.textContent) parts.push(root.textContent);
    };
    walk(document);
    return parts.join(' ').toLowerCase();
  });

  const leftLogin = () => !page.url().includes('/ui/login');

  // Step 3: Wait until we leave the login page, or a 2FA screen appears.
  let codeInput = null;
  let pickedMethod = false;
  const deadline = Date.now() + 60000;
  while (Date.now() < deadline) {
    const h = await findCodeInput();
    if (await hasHandle(h)) { codeInput = h; break; }
    if (leftLogin()) {
      // The 2FA screen may live on its own URL; give it a moment to render.
      await new Promise(r => setTimeout(r, 3000));
      const h2 = await findCodeInput();
      if (await hasHandle(h2)) codeInput = h2;
      break;
    }
    // Method-selection screen ("Verify it's you") — prefer the
    // authenticator app if it is offered alongside SMS/email.
    if (!pickedMethod) {
      const text = await bodyText();
      if (text.includes('verification method')) {
        pickedMethod = await clickMethodCard(['authenticator', 'authentication app']);
        if (!pickedMethod) {
          return {
            data: {
              error: 'SoCal Gas 2FA: only text or email codes are offered. ' +
                     'Set up an authenticator app in your SoCal Gas account security settings ' +
                     'and add its key to this integration.',
              error_type: 'auth',
            },
            type: 'application/json',
          };
        }
      }
    }
    await new Promise(r => setTimeout(r, 1000));
  }

  if (codeInput) {
    const codes = context.totp_codes;
    if (!codes) {
      return {
        data: {
          error: 'SoCal Gas requires a 2FA verification code. Add your authenticator key ' +
                 'in the integration settings (Configure → Settings).',
          error_type: 'auth',
        },
        type: 'application/json',
      };
    }
    const step = String(Math.floor(Date.now() / 30000));
    const code = codes[step];
    if (!code) {
      return {
        data: {
          error: 'SoCal Gas 2FA: no code available for the current time — check the clocks ' +
                 'of Home Assistant and Browserless.',
          error_type: 'connection',
        },
        type: 'application/json',
      };
    }
    await codeInput.focus();
    await page.keyboard.type(code, { delay: 60 });
    await new Promise(r => setTimeout(r, 500));
    if (!(await clickByText(['verify']))) {
      await page.keyboard.press('Enter');
    }
    // Success = the code box is gone and we are off the login page.
    let verified = false;
    const verifyDeadline = Date.now() + 45000;
    while (Date.now() < verifyDeadline) {
      await new Promise(r => setTimeout(r, 1500));
      const still = await hasHandle(await findCodeInput());
      if (!still && leftLogin()) { verified = true; break; }
    }
    if (!verified) {
      return {
        data: {
          error: 'SoCal Gas rejected the 2FA verification code. Check that the authenticator key ' +
                 'is the one from your current SoCal Gas authenticator setup.',
          error_type: 'auth',
        },
        type: 'application/json',
      };
    }
  } else if (!leftLogin()) {
    return {
      data: {
        error: 'Login failed — page did not redirect. Check your username and password.',
        error_type: 'auth',
      },
      type: 'application/json',
    };
  }

  // Let the page settle
  await new Promise(r => setTimeout(r, 3000));

  // Check for error page (rate limiting)
  if (page.url().includes('/ui/error')) {
    return {
      data: {
        error: 'Login redirected to error page — site may be rate-limiting. Try again in a few minutes.',
        error_type: 'connection',
      },
      type: 'application/json',
    };
  }

  // Step 3.5: Detect CCCI interstitial popup
  if (page.url().includes('/ui/interstitials')) {
    return {
      data: {
        error: 'SoCal Gas requires you to confirm account information. Please log in to socalgas.com in a browser, address the popup, then retry.',
        error_type: 'interstitial',
      },
      type: 'application/json',
    };
  }

  // Step 4: Navigate to usage page to trigger SSO + AccessToken
  await page.goto('https://myaccount.socalgas.com/ui/ways-to-save/analyze-usage', {
    waitUntil: 'networkidle2',
    timeout: 60000,
  });

  // Wait for SmartCMobile requests to fire
  await new Promise(r => setTimeout(r, 3000));

  if (!accessToken) {
    await new Promise(r => setTimeout(r, 5000));
  }

  if (!accessToken) {
    return {
      data: {
        error: 'Could not capture AccessToken from browser session. The usage page may not have loaded the energy widget.',
        error_type: 'auth',
      },
      type: 'application/json',
    };
  }

  return {
    data: { access_token: accessToken, account_number: accountNumber || '' },
    type: 'application/json',
  };
};
"""


def _build_function_url(base_url: str, timeout_ms: int = 120000) -> str:
    """Build the /function endpoint URL from the Browserless base URL.

    Handles base URLs with or without query params (e.g. token).
    Adds a timeout parameter so Browserless doesn't kill the session early.
    http://browserless:3000?token=X -> http://browserless:3000/function?token=X&timeout=120000
    """
    parsed = urlparse(base_url)
    new_path = parsed.path.rstrip("/") + "/function"
    # Merge existing query params with timeout
    params = parse_qs(parsed.query)
    params["timeout"] = [str(timeout_ms)]
    new_query = urlencode(params, doseq=True)
    return urlunparse(parsed._replace(path=new_path, query=new_query))


async def browser_authenticate(
    browserless_url: str,
    username: str,
    password: str,
    totp_secret: str | None = None,
) -> tuple[str, str]:
    """Authenticate via Browserless Chrome /function API.

    Args:
        browserless_url: Base URL of Browserless (e.g. http://browserless:3000).
        username: SoCal Gas username/email.
        password: SoCal Gas password.
        totp_secret: Optional authenticator key (base32) for SoCal Gas 2FA.

    Returns:
        Tuple of (access_token, account_number).

    Raises:
        SoCalGasAuthError: If login credentials are wrong.
        SoCalGasConnectionError: If Browserless is unreachable or browser fails.
    """
    from .api import SoCalGasAuthError, SoCalGasConnectionError

    function_url = _build_function_url(browserless_url)

    context: dict = {"username": username, "password": password}
    if totp_secret:
        from .totp import InvalidTotpSecret, totp_code_table

        try:
            # A table of codes keyed by 30-s step; the script picks the one
            # valid when it actually reaches the verification page.
            context["totp_codes"] = totp_code_table(totp_secret)
        except InvalidTotpSecret as err:
            raise SoCalGasAuthError(f"Invalid authenticator key: {err}") from err

    try:
        async with aiohttp.ClientSession() as session:
            async with session.post(
                function_url,
                json={
                    "code": _LOGIN_JS,
                    "context": context,
                },
                timeout=aiohttp.ClientTimeout(total=120),
            ) as resp:
                if resp.status == 401:
                    raise SoCalGasConnectionError(
                        "Browserless authentication failed. "
                        "If your Browserless instance requires a token, "
                        "append ?token=YOUR_TOKEN to the Browserless URL."
                    )
                if resp.status != 200:
                    text = await resp.text()
                    raise SoCalGasConnectionError(
                        f"Browserless error ({resp.status}): {text[:200]}"
                    )
                raw = await resp.json()
                # Browserless wraps the return in {"data": ..., "type": ...}
                data = raw.get("data", raw) if isinstance(raw, dict) else raw

    except SoCalGasConnectionError:
        raise
    except aiohttp.ClientError as err:
        raise SoCalGasConnectionError(
            f"Cannot connect to Browserless at {browserless_url}: {err}"
        ) from err
    except Exception as err:
        raise SoCalGasConnectionError(
            f"Browserless request failed: {err}"
        ) from err

    # Check for error responses from our JS code
    if "error" in data:
        error_msg = data["error"]
        error_type = data.get("error_type", "connection")
        if error_type in ("auth", "interstitial"):
            raise SoCalGasAuthError(error_msg)
        raise SoCalGasConnectionError(error_msg)

    access_token = data.get("access_token")
    if not access_token:
        raise SoCalGasAuthError(
            "Could not capture AccessToken from browser session."
        )

    account_number = data.get("account_number", "")
    if not account_number:
        _LOGGER.warning(
            "Could not capture account number from browser; "
            "it will need to be obtained via API"
        )

    return access_token, account_number

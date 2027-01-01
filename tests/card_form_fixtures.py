"""Synthetic card forms shared by the CDP and extension route tests. No real card data."""


# Modelled on a card form in the merchant's own main frame: plain inputs with no
# autocomplete hint, and expiry month and year as ARIA dropdown buttons whose
# listbox the page renders (into the body, a moment later) only while open.
HINTLESS = """<!doctype html><title>Synthetic hint-less card form</title>
<style>input,button{display:block;width:230px;height:25px;margin:5px}
[role=listbox]{position:absolute;left:300px;top:0;width:120px;background:#fff;border:1px solid #888}
[role=option]{height:18px}</style>
<form id=pay onsubmit="events.push('submit');return false">
<input id=pidlInput_accountToken type=text aria-label="Card number">
<input id=pidlInput_cvvToken type=text aria-label="CVV">
<input id=hint-on type=text autocomplete=on aria-label="Card number">
<input id=hint-off type=text autocomplete=off aria-label="Card number">
<input id=conflict type=text autocomplete=cc-csc aria-label="Card number">
<input id=sub-hint type=text autocomplete="shipping cc-number" aria-label="Card number">
<button type=button id=pidlInput_expiryMonth aria-haspopup=listbox aria-expanded=false aria-controls=month-list
  data-options="01 02 03 04 05 06 07 08 09 10 11 12"><span>Month</span><i>v</i></button>
<button type=button id=pidlInput_expiryYear aria-haspopup=listbox aria-expanded=false aria-controls=year-list
  data-options="2026 2027 2028 2029 2030 2031 2032 2033 2034 2035"><span>Year</span><i>v</i></button>
<button type=button id=short-year aria-haspopup=listbox aria-expanded=false aria-controls=short-list
  data-options="26 27 28 29 30 31 32 33 34 35"><span>YY</span></button>
<div id=combo-month role=combobox tabindex=0 aria-expanded=false aria-owns=combo-list
  data-options="1 2 3 4 5 6 7 8 9 10 11 12"><span>Month</span></div>
<button type=button id=ambiguous aria-haspopup=listbox aria-expanded=false aria-controls=ambiguous-list
  data-options="8 9 09 10"><span>Month</span></button>
<button type=button id=no-match aria-haspopup=listbox aria-expanded=false aria-controls=named-list
  data-options="January February March April May June July August September October November December"><span>Month</span></button>
<button type=button id=disabled-match aria-haspopup=listbox aria-expanded=false aria-controls=disabled-list
  data-options="08 09 10" data-disabled="09"><span>Month</span></button>
<button type=button id=never-opens aria-haspopup=listbox aria-expanded=false aria-controls=missing-list
  data-options="09" data-inert=1><span>Month</span></button>
<button type=button id=zero-based-names aria-haspopup=listbox aria-expanded=false aria-controls=zero-list
  data-options="January February March April May June July August September October November December"
  data-values="0 1 2 3 4 5 6 7 8 9 10 11"><span>Month</span></button>
<button type=button id=one-based-names aria-haspopup=listbox aria-expanded=false aria-controls=one-list
  data-options="January February March April May June July August September October November December"
  data-values="1 2 3 4 5 6 7 8 9 10 11 12"><span>Month</span></button>
<button type=button id=stale-label aria-haspopup=listbox aria-expanded=false aria-controls=stale-list
  data-options="1 2 3 4 5 6 7 8 9 10 11 12" data-values="0 1 2 3 4 5 6 7 8 9 10 11" data-dead=1><span>8</span></button>
<button type=button id=stale-value value=9 data-value=9 aria-haspopup=listbox aria-expanded=false
  aria-controls=stale-value-list data-options="1 2 3 4 5 6 7 8 9 10 11 12" data-values="0 1 2 3 4 5 6 7 8 9 10 11"
  data-dead=1><span>October</span></button>
<button type=button id=plain-button data-options="01 02 03 04 05 06 07 08 09 10 11 12"><span>Month</span></button>
<button id=submit-dropdown aria-haspopup=listbox aria-expanded=false aria-controls=submit-list
  data-options="01 02 03 04 05 06 07 08 09 10 11 12"><span>Month</span></button>
<button type=button id=menu-dropdown aria-haspopup=menu aria-expanded=false aria-controls=menu-list
  data-options="01 02 03 04 05 06 07 08 09 10 11 12"><span>Month</span></button>
<button type=button id=two-lists aria-haspopup=listbox aria-expanded=false aria-controls=list-a aria-owns=list-b
  data-options="01 02 03 04 05 06 07 08 09 10 11 12"><span>Month</span></button>
<button type=button role=combobox id=ms-month aria-haspopup=true aria-expanded=false aria-owns=ms-month-list
  data-options="01 02 03 04 05 06 07 08 09 10 11 12"><span>Month</span></button>
<button type=button role=combobox id=ms-menu aria-haspopup=true aria-expanded=false aria-owns=ms-menu-list><span>Month</span></button>
<ul id=ms-menu-list role=menu hidden><li role=menuitem>09</li></ul>
<button type=button role=combobox id=ms-late-menu aria-haspopup=true aria-expanded=false aria-owns=ms-late-menu-list
  data-options="01 02 03 04 05 06 07 08 09 10 11 12" data-role=menu><span>Month</span></button>
</form>
<script>
window.events = [];
document.addEventListener('input', e => events.push('input:' + e.target.id));
document.addEventListener('keydown', () => events.push('key'));
for (const button of document.querySelectorAll('[data-options]')) {
  const id = button.getAttribute('aria-controls') || button.getAttribute('aria-owns') || button.id + '-list';
  button.addEventListener('click', () => {
    const old = document.getElementById(id);
    if (button.getAttribute('aria-expanded') === 'true') {
      if (old) old.remove();
      button.setAttribute('aria-expanded', 'false'); events.push('close:' + button.id); return;
    }
    button.setAttribute('aria-expanded', 'true');
    events.push('open:' + button.id);
    // Like a framework render: the options appear after the click returns.
    setTimeout(() => {
      if (button.dataset.inert) return;
      const list = document.createElement('div');
      list.id = id; list.setAttribute('role', button.dataset.role || 'listbox');
      const values = (button.dataset.values || '').split(' ');
      for (const [index, label] of button.dataset.options.split(' ').entries()) {
        const option = document.createElement('div');
        if (button.dataset.values) option.dataset.value = values[index];
        option.setAttribute('role', 'option'); option.setAttribute('aria-selected', 'false');
        if (button.dataset.disabled === label) option.setAttribute('aria-disabled', 'true');
        option.textContent = label;
        // A widget that ignores the DOM click (it selects on another event).
        if (!button.dataset.dead) option.addEventListener('click', () => {
          button.firstElementChild.textContent = label;
          events.push('choose:' + button.id + '=' + label);
          list.remove(); button.setAttribute('aria-expanded', 'false');
        });
        list.append(option);
      }
      document.body.append(list);
    }, 40);
  });
}
</script>
"""


# ----- Amazon's own card form (synthetic) ------------------------------------
# A storefront checkout page and its `apx-security` card frame, as Amazon draws
# "Add a credit or debit card": inputs with no id or name, bound by data-testid
# and autocomplete, and a submit button in the same frame.
AMAZON_TOP_PATH = '/checkout/p/p-0123456-7890123/pay'
AMAZON_TOP_QUERY = '?pipelineType=Chewbacca&cartItemCount=1&hasWorkingJavascript=1'
AMAZON_FRAME_PATH = '/cpe/pm/register'
AMAZON_FRAME_QUERY = '?widgetInstanceId=synthetic-widget-1&locale=en_GB'
# Redirects (302) to the card frame: the iframe's src then differs from its document URL.
AMAZON_REDIRECT_PATH = '/cpe/pm/start'
# The live checkout POSTs a form into a named iframe that has no src (observed on amazon.co.uk).
AMAZON_POST_PATH = '/payments-portal/data/iris/eu-south-2/live/v1/ssr/register/pages/add-pm-page/start'
AMAZON_POST_QUERY = '?isFormRequest=true'
AMAZON_FIELD_SELECTORS = {
    'cc-number': 'input[data-testid="card-text-input"]',
    'cc-exp': 'input[data-testid="date-expiration-text-input"]',
    'cc-csc': 'input[data-testid="cvv-text-input"]',
    'cc-name': 'input[data-testid="input-text-input"]',
}
# The live form's shape (amazon.co.uk, 2026-12-06), in DOM order: a modal backdrop (click-taking,
# semi-transparent, below the dialog) holding a "pressable" click target, then the dialog. Each input's
# wrapper holds two pointer-events:none sibling outlines drawn over the input, `outline-outer` (a
# transparent focus ring, 4 px outside the wrapper) and `outline-inner` (the visible 1 px border, the
# wrapper's box), then the input (12 px in from the wrapper's left) and a 12 px padding element. The
# browser paints outline-inner over the input; akdbx's hit test skips click-through layers (0.61.4).
AMAZON_OUTLINE = ('<div data-testid="outline-outer" class="css-g5y9jx" style="position:absolute;z-index:1;'
                  'inset:-4px;border:1px solid rgba(0,0,0,0);border-radius:12px;background-color:rgba(0,0,0,0);'
                  'pointer-events:none"></div>'
                  '<div data-testid="outline-inner" class="css-g5y9jx" style="position:absolute;z-index:1;'
                  'inset:0;border:1px solid rgb(136,140,140);border-radius:8px;background-color:rgba(0,0,0,0);'
                  'outline-width:3px;pointer-events:none"></div>')
AMAZON_FRAME = '''<!doctype html><title>Add a credit or debit card</title>
<style>html,body{margin:0}
#backdrop{position:absolute;inset:0;z-index:0;background-color:rgba(15,17,17,0.6)}
#backdrop>div{position:relative;width:100%;height:100%}
#dialog{position:relative;z-index:1;background:#fff;width:600px;margin:20px auto;padding:8px 0 16px}
label{display:block;margin:8px 32px 0}
.wrap{position:relative;display:flex;width:489px;height:40px;margin:4px 32px}
.wrap input{display:block;box-sizing:border-box;flex:none;width:465px;height:40px;margin-left:12px;border:0;padding:0}
.wrap .pad{flex:none;width:12px;height:40px}</style>
<div id=backdrop><div data-testid="WebModal-pressable"></div></div>
<div id=dialog><form id=card>
<label>Card number</label><div class=wrap data-testid="card-wrapper">OUTLINE
<input type=tel data-testid="card-text-input" autocomplete="cc-number" maxlength=23><div class=pad></div></div>
<label>Expiration (MM/YY)</label><div class=wrap data-testid="date-expiration-wrapper">OUTLINE
<input type=text data-testid="date-expiration-text-input" autocomplete="cc-exp" maxlength=7><div class=pad></div></div>
<label>Security code (CVV)</label><div class=wrap data-testid="cvv-wrapper">OUTLINE
<input type=text data-testid="cvv-text-input" autocomplete="cc-csc" maxlength=4><div class=pad></div></div>
<label>Name on card</label><div class=wrap data-testid="input-wrapper">OUTLINE
<input type=text data-testid="input-text-input" autocomplete="name"><div class=pad></div></div>
<button type=submit>Add and continue</button>
</form></div>
<script>
document.getElementById('card').addEventListener('submit', e => { e.preventDefault(); document.body.dataset.submitted = '1'; });
const n = document.querySelector('[data-testid="card-text-input"]');
n.addEventListener('input', () => { n.value = n.value.replace(/[^0-9]/g, '').replace(/([0-9]{4})(?=[0-9])/g, '$1 '); });
</script>'''.replace('OUTLINE', AMAZON_OUTLINE)


def amazon_page(host, target):
    """The synthetic Amazon page for this request, or None.

    The top page's frame host follows its own storefront unless ``frame=HOST``
    names another; ``layout=nested`` puts the card frame inside a same-origin
    merchant frame instead of directly under the top page, and ``layout=both``
    adds that nested copy beside the direct one. ``owner=redirect`` gives the
    iframe a src on the card host that redirects to the card frame.
    ``owner=post`` loads the card frame as the live checkout does: a unique
    ``<form method=POST>`` whose target is the iframe's name and whose action is
    the frame URL, submitted into an iframe with no src; ``forms=2`` adds a
    second identical form.
    """
    from urllib.parse import parse_qs, urlsplit
    parts = urlsplit(target)
    host = (host or '').split(':')[0]
    query = parse_qs(parts.query)
    if parts.path in (AMAZON_FRAME_PATH, AMAZON_POST_PATH):
        return AMAZON_FRAME.encode()
    if parts.path not in (AMAZON_TOP_PATH, '/checkout/merchant-frame') or not host.startswith('www.'):
        return None
    frame_host = query.get('frame', ['apx-security.' + host[len('www.'):]])[0]
    path = AMAZON_REDIRECT_PATH if query.get('owner') == ['redirect'] else AMAZON_FRAME_PATH
    src = f'https://{frame_host}{path}{AMAZON_FRAME_QUERY}'
    nested = '/checkout/merchant-frame?frame=' + frame_host
    layout = query.get('layout', [''])[0] if parts.path == AMAZON_TOP_PATH else ''
    if query.get('owner') == ['post']:
        action = f'https://{frame_host}{AMAZON_POST_PATH}{AMAZON_POST_QUERY}'
        # The live form carries its data as hidden inputs; names like these must not hide the form's own values.
        form = (f'<form method="POST" target="apx-iframe-1" action="{action}"><input type=hidden name=action value=add>'
                '<input type=hidden name=method value=card><input type=hidden id=target value=x></form>')
        return (f'<!doctype html><title>Checkout</title><div id=popover style="position:absolute;left:24px;top:24px">'
                f'<iframe id=apx name="apx-iframe-1" aria-label="Add a card" style="width:560px;height:480px;border:0">'
                f'</iframe></div>{form * int(query.get("forms", ["1"])[0])}'
                '<script>document.forms[0].submit()</script>').encode()
    extra = (f'<iframe id=wrapper src="{nested}" style="position:absolute;left:24px;top:540px;width:600px;'
             'height:500px;border:0"></iframe>') if layout == 'both' else ''
    return (f'<!doctype html><title>Checkout</title><div id=popover style="position:absolute;left:24px;top:24px">'
            f'<iframe id=apx src="{nested if layout == "nested" else src}" style="width:560px;height:480px;border:0">'
            f'</iframe></div>{extra}').encode()


# A checkout whose top page and card form have frames between them. `/chain/B/C` on host A is a page of A with a
# frame of B, that has a frame of C. The last host serves the form: a processor's hosted card page, with the
# number in a `tel` input that has autocomplete off, inside a clipping container, as such pages have it.
# With `?blob` the page above the card form writes a document of its own into the frame, which opens the form.
CHAIN_HOSTS = ('signup.cloud.example.com', 'shop.example.com', 'pay.example.com', 'example.com', 'ads.example.net',
               'one.github.io', 'two.github.io', 'cards.processor.test')
HOSTED_CARD = """<!doctype html><title>Synthetic hosted card page</title>
<style>input,select{display:block;width:230px;height:25px;margin:5px}</style>
<div style="overflow:hidden"><form><fieldset>
<input id=card_number name=card_number type=tel autocomplete=off aria-required=true>
<select id=card_expiry_month autocomplete=cc-exp-month><option value=""></option><option value="09">09</option></select>
<select id=card_expiry_year autocomplete=cc-exp-year><option value=""></option><option value="2031">2031</option></select>
<input id=card_cvn name=card_cvn type=tel maxlength=4>
<input id=bill_to_address_postal_code autocomplete="billing postal-code">
</fieldset></form></div>"""


def chain_page(path):
    """The page of a `/chain/...` path, else None."""
    if not path.startswith('/chain/'):
        return None
    path, query, _ = path.partition('?blob')
    hosts = [host for host in path[len('/chain/'):].split('/') if host]
    if not hosts:
        return HOSTED_CARD.encode()
    size = 300 + 50 * len(hosts)  # Each frame holds the next one whole.
    if query and len(hosts) == 1:
        return (f'<!doctype html><iframe id=next style="width:{size}px;height:{size}px"></iframe><script>'
                f'const opener = "<script>location.replace(\\"https://{hosts[0]}/chain/\\")</" + "script>";'
                'document.querySelector("#next").src = URL.createObjectURL(new Blob([opener], {type: "text/html"}))'
                '</script>').encode()
    return (f'<!doctype html><iframe id=next src="https://{hosts[0]}/chain/{"/".join(hosts[1:])}{query}" '
            f'style="width:{size}px;height:{size}px"></iframe>').encode()

"""Render a captured page shape (akdbx capture-page-shape) as a page, for fixture tests. No values."""
import html
import json

# The styles a rendered element takes from its shape; geometry comes from the page's own layout.
RENDERED = ('display', 'visibility', 'opacity', 'position', 'transform', 'clip-path', 'filter', 'mask-image',
            'overflow', 'pointer-events', 'z-index', 'content-visibility')
VOID = {'input', 'br', 'img', 'hr'}


def _style(node, extra=''):
    parts = [f'{name}:{value}' for name, value in node['style'].items()
             if name in RENDERED and value and value not in ('none', 'auto', 'normal', 'static', 'visible', '1')]
    return html.escape(';'.join(parts) + extra, quote=True)


def _open(node, extra=''):
    attributes = ''.join(f' {name}="{html.escape(value, quote=True)}"' for name, value in node['attributes'].items())
    return f'<{node["tag"]}{attributes} style="{_style(node, extra)}">'


def render(shape, *, target_id=None):
    """HTML for the target in its ancestors (outermost first) with its form's other controls beside it."""
    target = shape['target']
    # A reviewed fixture may supply the ID needed by its selector. Raw
    # captures omit digit-bearing IDs even when the selector names them.
    if target_id and target['attributes'].get('id') == '[redacted]':
        target = dict(target, attributes=dict(target['attributes'], id=target_id))
    size = f';width:{max(target["rect"][2], 1)}px;height:{max(target["rect"][3], 1)}px'
    inner = _open(target, size) + ('' if target['tag'] in VOID else f'</{target["tag"]}>')
    inner = ''.join(_open(n) + ('' if n['tag'] in VOID else f'</{n["tag"]}>') for n in shape['form']
                    if n['tag'] in ('input', 'select', 'textarea', 'button')) + inner
    for node in shape['ancestors']:
        if node['tag'] in ('html', 'body'):
            continue
        inner = _open(node) + inner + f'</{node["tag"]}>'
    return inner


def load(path):
    return json.loads(path.read_text(encoding='utf-8'))

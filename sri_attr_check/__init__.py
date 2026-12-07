from html.parser import HTMLParser
from urllib.parse import urlsplit
import base64
import hashlib
from typing import Callable, Dict, List, Optional, Tuple, Union

Asset = Union[bytes, str]
AssetLoader = Callable[[List[str]], Asset]
Result = Tuple[int, str]

ALGORITHMS = ('sha256', 'sha384', 'sha512')
LENGTHS = {'sha256': (44, 32, 64), 'sha384': (64, 48, 96), 'sha512': (88, 64, 128)}
# Integrity applies to subresources. Metadata links such as canonical do not fetch one.
SUBRESOURCE_RELS = frozenset(('stylesheet', 'preload', 'modulepreload'))
MESSAGES = {
    'fail-open': 'the browser accepts this file with no check',
    'mismatch': 'the strongest hash does not match the saved bytes',
    'hex-digest': 'the strongest digest is hex, not standard base64',
    'url-safe-base64': 'the strongest digest is url-safe base64, not standard base64',
    'bad-length': 'the strongest digest is not standard base64 of the right length',
    'ignored-weaker': 'a weaker hash does not match and the browser ignores it',
    'no-crossorigin': 'an absolute URL on another host has no crossorigin attribute',
    'asset-missing': 'the saved asset file is not in the folder',
    'no-reference': 'the tag has integrity but no src or href',
    'bad-path': 'the asset path is not in the allowed path set',
    'info': 'another host is loaded with no integrity attribute',
}


def error(code: str) -> Result:
    return 2, 'error ' + code + '\nverdict error\n'


class PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: List[Tuple[int, str, Dict[str, str]]] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        if tag in ('script', 'link'):
            values: Dict[str, str] = {}
            for name, value in attrs:
                if name not in values:
                    values[name] = value or ''
            self.tags.append((self.getpos()[0], tag, values))


def digest(alg: str, data: bytes) -> str:
    return base64.b64encode(hashlib.new(alg, data).digest()).decode('ascii')


def form(alg: str, value: str) -> str:
    b64len, rawlen, hexlen = LENGTHS[alg]
    if len(value) == hexlen and all(c in '0123456789abcdefABCDEF' for c in value):
        return 'hex-digest'
    if '-' in value or '_' in value:
        return 'url-safe-base64'
    try:
        raw = base64.b64decode(value, validate=True)
        if len(value) == b64len and len(raw) == rawlen and base64.b64encode(raw).decode('ascii') == value:
            return 'canonical'
    except (ValueError, base64.binascii.Error):
        pass
    return 'bad-length'


def _origin_key(origin: Optional[str]) -> Optional[Tuple[str, str, Optional[int]]]:
    if not origin:
        return None
    try:
        url = urlsplit(origin)
    except ValueError:
        return None
    if not url.scheme or not url.hostname:
        return None
    return (url.scheme.lower(), url.hostname.lower(), _port(url.scheme.lower(), url.port))


def _port(scheme: str, port: Optional[int]) -> Optional[int]:
    if port is not None:
        return port
    if scheme == 'https':
        return 443
    if scheme == 'http':
        return 80
    return None


def _other_host(reference: str, origin: Optional[str]) -> bool:
    # A saved page has no origin unless the caller supplies one.
    # An absolute URL is not cross-origin until those hosts can be compared.
    named = _origin_key(origin)
    if named is None:
        return False
    try:
        if reference.startswith('//'):
            url = urlsplit(named[0] + ':' + reference)
        else:
            url = urlsplit(reference)
    except ValueError:
        return False
    if not url.scheme or not url.hostname:
        return False
    scheme = url.scheme.lower()
    return (scheme, url.hostname.lower(), _port(scheme, url.port)) != named


def analyze(html_text: str, load_asset: AssetLoader, origin: Optional[str] = None) -> Result:
    if len(html_text.encode('utf-8')) > 1048576:
        return error('too-large')
    parser = PageParser()
    parser.feed(html_text)
    if len(parser.tags) > 200:
        return error('too-many-tags')
    lines: List[str] = []
    findings = False
    for line, tag, attrs in parser.tags:
        if tag == 'link':
            rels = {part.lower() for part in attrs.get('rel', '').split() if part}
            if rels.isdisjoint(SUBRESOURCE_RELS):
                continue
        def emit(code: str, extra: str = '') -> None:
            nonlocal findings
            lines.append('{} {} {} {}{}\n'.format(line, tag, code, MESSAGES[code], extra))
            if code != 'info':
                findings = True
        reference = attrs.get('src' if tag == 'script' else 'href')
        if 'integrity' not in attrs:
            if reference and reference.startswith('//'):
                emit('info')
            elif reference:
                try:
                    url = urlsplit(reference)
                    if url.scheme and url.hostname:
                        emit('info')
                except ValueError:
                    pass
            continue
        if reference is None or not reference:
            emit('no-reference')
            continue
        if len(attrs['integrity']) > 2048:
            emit('bad-length')
            continue
        # urlsplit drops tab, LF, and CR before segment checks. Reject them first.
        if any(char in '\t\n\r' for char in reference):
            emit('bad-path')
            continue
        try:
            if reference.startswith('//'):
                scheme = _origin_key(origin)
                url = urlsplit((scheme[0] if scheme else 'http') + ':' + reference)
            else:
                url = urlsplit(reference)
            other = _other_host(reference, origin)
            path = url.path[1:] if url.path.startswith('/') else url.path
            segments = path.split('/')
            valid = all(s not in ('', '.', '..') and all(c in 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-' for c in s) for s in segments)
        except ValueError:
            valid = False
        if not valid:
            emit('bad-path')
            continue
        tokens = []
        for piece in attrs['integrity'].translate(str.maketrans('\t\n\r\f', '    ')).split(' '):
            item = piece.split('?', 1)[0].split('-', 1)
            if len(item) == 2 and item[0].lower() in ALGORITHMS and item[1]:
                tokens.append((item[0].lower(), item[1]))
        if not tokens:
            emit('fail-open')
        else:
            asset = load_asset(segments)
            if isinstance(asset, str):
                if asset == 'missing':
                    emit('asset-missing')
                else:
                    return error({'unreadable': 'asset-unreadable', 'symlink': 'asset-symlink', 'too-large': 'too-large'}[asset])
            else:
                if len(asset) > 4194304:
                    return error('too-large')
                strongest = max((alg for alg, _ in tokens), key=ALGORITHMS.index)
                values = [value for alg, value in tokens if alg == strongest]
                canonical = [value for value in values if form(strongest, value) == 'canonical']
                computed = digest(strongest, asset)
                if canonical and computed not in canonical:
                    emit('mismatch', ' ' + strongest + '-' + computed)
                elif not canonical:
                    emit(form(strongest, values[0]))
                if any(alg != strongest and (form(alg, value) != 'canonical' or value != digest(alg, asset)) for alg, value in tokens):
                    emit('ignored-weaker')
        if other and 'crossorigin' not in attrs:
            emit('no-crossorigin')
    lines.append('verdict ' + ('fail' if findings else 'pass') + '\n')
    return (1 if findings else 0), ''.join(lines)

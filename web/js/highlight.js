const BASH_KEYWORDS = new Set([
  'if', 'then', 'else', 'elif', 'fi', 'for', 'in', 'do', 'done', 'while',
  'case', 'esac', 'function', 'export', 'local', 'trap', 'main', 'return', 'exit'
]);

const BASH_BUILTINS = new Set([
  'apt_get', 'ensure_apt_updated', 'append_line_once', 'ensure_root_path',
  'step', 'ok', 'warn', 'ufw', 'sshd', 'systemctl', 'curl', 'fail2ban-client', 'sysctl'
]);

const TOKEN_RE = /('[^']*'|"[^"]*"|\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|--?[A-Za-z0-9-]+|\b[A-Za-z_][A-Za-z0-9_-]*\b)/g;

/**
 * Pure-DOM Bash syntax highlighter (zero innerHTML usage).
 */
export function buildHighlightedLine(text) {
  const span = document.createElement('span');
  span.className = 'code-txt';

  const trimmed = text.trimStart();
  if (trimmed.startsWith('#')) {
    const c = document.createElement('span');
    c.className = 'tok-comment';
    c.textContent = text;
    span.appendChild(c);
    return span;
  }

  TOKEN_RE.lastIndex = 0;
  let last = 0;
  let m;
  while ((m = TOKEN_RE.exec(text)) !== null) {
    if (m.index > last) {
      span.appendChild(document.createTextNode(text.slice(last, m.index)));
    }
    const tok = m[0];
    let cls = '';
    if (tok.startsWith("'") || tok.startsWith('"')) cls = 'tok-str';
    else if (tok.startsWith('$')) cls = 'tok-var';
    else if (tok.startsWith('-')) cls = 'tok-flag';
    else if (BASH_KEYWORDS.has(tok)) cls = 'tok-kw';
    else if (BASH_BUILTINS.has(tok)) cls = 'tok-fn';

    if (cls) {
      const el = document.createElement('span');
      el.className = cls;
      el.textContent = tok;
      span.appendChild(el);
    } else {
      span.appendChild(document.createTextNode(tok));
    }
    last = TOKEN_RE.lastIndex;
  }

  if (last < text.length) {
    span.appendChild(document.createTextNode(text.slice(last)));
  }
  return span;
}

export function extractPhaseAnchors(lines) {
  const anchors = { P0: 1 };
  lines.forEach((line, idx) => {
    const m = /#\s*===\s*Phase\s+([1-6]):/.exec(line);
    if (m) anchors[`P${m[1]}`] = idx + 1;
  });
  return anchors;
}

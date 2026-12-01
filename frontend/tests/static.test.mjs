// @vitest-environment node
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const root = fileURLToPath(new URL('../', import.meta.url));
const read = (p) => readFileSync(join(root, p), 'utf8');

function walk(dir, out = []) {
  for (const f of readdirSync(dir)) {
    const p = join(dir, f);
    if (statSync(p).isDirectory()) walk(p, out);
    else out.push(p);
  }
  return out;
}

const stripComments = (s) => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/.*$/gm, '$1');

describe('no third-party origins in what the browser loads', () => {
  it('index.html has no external subresource', () => {
    const html = read('index.html');
    expect(html).not.toMatch(/<(link|script|img|iframe)[^>]+(href|src)=["']https?:\/\//i);
    expect(html).not.toMatch(/fonts\.(googleapis|gstatic)\.com/i);
  });
  it('index.html has no inline script (script-src self)', () => {
    expect(read('index.html')).not.toMatch(/<script(?![^>]*\bsrc=)[^>]*>/i);
  });
  it('CSS has no @import or url() to another origin', () => {
    for (const f of walk(join(root, 'src')).filter((f) => f.endsWith('.css'))) {
      const css = readFileSync(f, 'utf8');
      expect(css, f).not.toMatch(/@import\s+(url\()?["']?https?:/i);
      expect(css, f).not.toMatch(/url\(\s*["']?https?:/i);
    }
  });
  it('the no-flash theme script is a same-origin file', () => {
    expect(read('index.html')).toMatch(/<script src="\.\/theme-init\.js"><\/script>/);
    expect(read('public/theme-init.js')).toMatch(/data-theme/);
  });
});

describe('browser code stays on the app origin', () => {
  it('no root-relative or absolute fetch outside the API client / base path helper', () => {
    const allowed = ['api/client.ts', 'utils/baseUrl.ts', 'moses-browser-logger.ts'];
    for (const f of walk(join(root, 'src')).filter((f) => /\.(ts|tsx)$/.test(f) && !/\.test\./.test(f))) {
      if (allowed.some((a) => f.endsWith(a))) continue;
      const code = stripComments(readFileSync(f, 'utf8'));
      expect(code, f).not.toMatch(/fetch\(\s*['"`]\//);
      expect(code, f).not.toMatch(/fetch\(\s*['"`]https?:/);
      expect(code, f).not.toMatch(/document\.cookie|window\.top|window\.parent/);
    }
  });
});

describe('release consistency', () => {
  it('package.json version equals the app config version', () => {
    const cfg = JSON.parse(readFileSync(join(root, '..', 'moses-app.config.json'), 'utf8'));
    expect(JSON.parse(read('package.json')).version).toBe(cfg.version);
  });
  it('main.tsx mounts the error boundary outside every provider', () => {
    expect(read('src/main.tsx')).toMatch(/<ErrorBoundary>\s*<QueryClientProvider/);
  });
});

describe('form limits mirror the backend', () => {
  it('the interval floor is 30 seconds (backend minIntervalSeconds)', () => {
    const form = read('src/components/profile/EndpointForm.tsx');
    expect(form).toMatch(/Math\.max\(30,\s*interval\)/);
    expect(form).toMatch(/type="number" min=\{30\}/);
  });
});

describe('write-role and clearing notices are shown to the person', () => {
  it('ProfilePage explains why a viewer cannot edit and where the role is granted', () => {
    const page = read('src/pages/ProfilePage.tsx');
    expect(page).toMatch(/can_write === false/);
    expect(page).toMatch(/grants it in/);
  });
  it('EndpointForm keeps the form open to show the "credentials cleared" notice', () => {
    const form = read('src/components/profile/EndpointForm.tsx');
    expect(form).toMatch(/saved\?\.notice/);
  });
});

import { describe, it, expect } from 'vitest';
import { renderTemplate, sampleContext, insertToken, TEMPLATE_VARS } from './template';

describe('renderTemplate', () => {
  it('substitutes known keys from the context', () => {
    const out = renderTemplate('{{endpoint_name}} is {{status}}', {
      endpoint_name: 'API',
      status: 'down',
    });
    expect(out).toBe('API is down');
  });

  it('uses flat snake_case tokens matching the deployed renderer', () => {
    for (const v of TEMPLATE_VARS) {
      expect(v.token).toMatch(/^\{\{[a-z_]+\}\}$/);
    }
  });

  it('tolerates whitespace inside the braces', () => {
    expect(renderTemplate('{{  status  }}', { status: 'up' })).toBe('up');
  });

  it('leaves unknown tokens verbatim so typos are visible', () => {
    expect(renderTemplate('{{nope}}', { status: 'up' })).toBe('{{nope}}');
  });

  it('renders every documented variable via the sample context', () => {
    const ctx = sampleContext();
    for (const v of TEMPLATE_VARS) {
      expect(renderTemplate(v.token, ctx)).toBe(v.sample);
    }
  });

  it('honors context overrides', () => {
    const ctx = sampleContext({ profile_name: 'Staging' });
    expect(renderTemplate('{{profile_name}}', ctx)).toBe('Staging');
  });
});

describe('insertToken', () => {
  it('inserts at the caret and returns the new caret position', () => {
    const { text, caret } = insertToken('Hello ', '{{status}}', 6, 6);
    expect(text).toBe('Hello {{status}}');
    expect(caret).toBe(6 + '{{status}}'.length);
  });

  it('replaces a selection range', () => {
    const { text } = insertToken('Hello world', '{{x}}', 6, 11);
    expect(text).toBe('Hello {{x}}');
  });

  it('clamps out-of-range indices', () => {
    const { text } = insertToken('hi', '{{x}}', 99, 99);
    expect(text).toBe('hi{{x}}');
  });
});

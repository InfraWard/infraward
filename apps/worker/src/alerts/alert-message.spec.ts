import { createHmac } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  alertLink,
  channelAccepts,
  emailContent,
  scopedSource,
  webhookPayload,
  webhookSignature,
  type AlertSource,
} from './alert-message.js';

const kev: AlertSource = {
  id: 'n1',
  kind: 'vulnerability_kev',
  assetId: 'a1',
  assetName: 'web1',
  message: 'web1: 1 CVE crítico explotado activamente (KEV) y expuesto — CVE-2026-1 (openssl)',
  items: [{ id: 'CVE-2026-1', name: 'CVE-2026-1 (openssl)', type: 'vulnerability' }],
  total: 1,
  createdAt: new Date('2026-10-29T10:00:00Z'),
};

describe('alertLink', () => {
  it('el CVE si es uno, si no el asset; sin URL pública, nada', () => {
    expect(alertLink(kev, 'https://iw.example/')).toBe('https://iw.example/vulnerabilities/CVE-2026-1');
    expect(alertLink({ ...kev, items: [] }, 'https://iw.example')).toBe('https://iw.example/assets/a1');
    expect(alertLink(kev, undefined)).toBeNull();
  });
});

describe('webhookPayload', () => {
  it('lo mismo que la campana, sin más', () => {
    expect(webhookPayload(kev, undefined)).toEqual({
      event: 'notification',
      id: 'n1',
      kind: 'vulnerability_kev',
      message: kev.message,
      asset: { id: 'a1', name: 'web1' },
      items: kev.items,
      total: 1,
      filteredFrom: null,
      createdAt: '2026-10-29T10:00:00.000Z',
      url: null,
    });
  });
});

describe('webhookSignature', () => {
  it('HMAC-SHA256 de `<fecha>.<cuerpo>`', () => {
    const expected = createHmac('sha256', 'secreto').update('1700000000.{"a":1}').digest('hex');
    expect(webhookSignature('secreto', 1_700_000_000, '{"a":1}')).toBe(`sha256=${expected}`);
  });
});

describe('channelAccepts', () => {
  const channel = { enabled: true, kinds: null, includeAdminOnly: false };
  it('activo y sin filtro: todas menos las de solo admins', () => {
    expect(channelAccepts(channel, { kind: 'asset_created', audienceRoles: null })).toBe(true);
    expect(channelAccepts(channel, { kind: 'vault_revealed', audienceRoles: ['admin'] })).toBe(false);
    expect(
      channelAccepts(
        { ...channel, includeAdminOnly: true },
        { kind: 'vault_revealed', audienceRoles: ['admin'] },
      ),
    ).toBe(true);
  });

  it('filtro de tipos y desactivado', () => {
    const only = { ...channel, kinds: ['vulnerability_kev' as const] };
    expect(channelAccepts(only, { kind: 'vulnerability_kev' })).toBe(true);
    expect(channelAccepts(only, { kind: 'asset_created' })).toBe(false);
    expect(channelAccepts({ ...channel, enabled: false }, { kind: 'asset_created' })).toBe(false);
  });
});

describe('emailContent', () => {
  it('asunto en una línea y HTML escapado', () => {
    const n = { ...kev, message: 'a\r\nb <script>', items: [{ id: 'x', name: '<b>x</b>', type: 'server' as const }] };
    const mail = emailContent(n, 'https://iw.example');
    expect(mail.subject).toBe('[InfraWard] a b <script>');
    expect(mail.html).not.toContain('<script>');
    expect(mail.html).toContain('&#60;b&#62;x&#60;/b&#62;');
    expect(mail.text).toContain('- <b>x</b>');
    expect(mail.text).toContain('https://iw.example/assets/a1');
  });

  it('en inglés, como el message: el resto de la lista y el enlace', () => {
    const mail = emailContent({ ...kev, total: 4 }, 'https://iw.example');
    expect(mail.text).toContain('… and 3 more');
    expect(mail.html).toContain('<p>… and 3 more</p>');
    expect(mail.html).toContain('>Open in InfraWard</a>');
  });
});

describe('scopedSource (filtro por asset con varios assets)', () => {
  const missing: AlertSource = {
    id: 'n2',
    kind: 'asset_missing',
    assetId: 'pve',
    assetName: 'pve-1',
    message: 'pve-1: 3 missing — web (container), db (container), cache (container)',
    items: [
      { id: 'w', name: 'web', type: 'container' },
      { id: 'd', name: 'db', type: 'container' },
      { id: 'c', name: 'cache', type: 'container' },
    ],
    total: 3,
    createdAt: new Date('2026-10-29T10:00:00Z'),
  };

  it('solo los ítems que encajan, con su total y el mensaje rehecho sin nombrar los demás', () => {
    const n = scopedSource(missing, ['w', 'c']);
    expect(n).toMatchObject({
      items: [missing.items[0], missing.items[2]],
      total: 2,
      filteredFrom: 3,
      message: 'pve-1: 2 missing — web (container), cache (container)',
    });
    const payload = webhookPayload(n, undefined);
    expect(payload).toMatchObject({ total: 2, filteredFrom: 3 });
    expect(JSON.stringify(payload)).not.toContain('db');
    const mail = emailContent(n, undefined);
    expect(mail.subject).toBe('[InfraWard] pve-1: 2 missing — web (container), cache (container)');
    expect(mail.text).toContain("Only this channel's assets: 2 of 3.");
    expect(mail.text).not.toContain('db');
    expect(mail.html).toContain('Only this channel&#39;s assets: 2 of 3.');
  });

  it('si encajan todos, la misma notificación', () => {
    expect(scopedSource(missing, ['w', 'd', 'c'])).toBe(missing);
    expect(emailContent(missing, undefined).text).not.toContain('Only this channel');
  });

  it('caducidades: conserva la fecha de las que quedan', () => {
    const expiry: AlertSource = {
      ...missing,
      kind: 'expiry_warning',
      assetId: null,
      assetName: null,
      message:
        '2 expiries: a.example (domain) expires in 7 days; b.example (certificate) expires in 1 day',
      items: [
        { id: 'a', name: 'a.example', type: 'domain' },
        { id: 'b', name: 'b.example', type: 'certificate' },
      ],
      total: 2,
    };
    expect(scopedSource(expiry, ['b']).message).toBe('Expiry: b.example (certificate) expires in 1 day');
  });

  it('registros DNS colgantes', () => {
    const dns: AlertSource = {
      ...missing,
      kind: 'dns_dangling',
      assetId: null,
      assetName: null,
      message: '2 dangling DNS records (possible subdomain takeover or retired target) — a, b',
      items: [
        { id: 'a', name: 'a', type: 'dns_record' },
        { id: 'b', name: 'b', type: 'dns_record' },
      ],
      total: 2,
    };
    expect(scopedSource(dns, ['a']).message).toBe(
      '1 dangling DNS record (possible subdomain takeover or retired target) — a',
    );
  });
});

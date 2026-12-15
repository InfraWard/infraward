import { describe, expect, it } from 'vitest';
import { ConfigError, loadConfig } from './config.js';
import { TOKEN } from './test/helpers.js';

describe('loadConfig', () => {
  it('lee la URL, el token y los valores por defecto', () => {
    const config = loadConfig({
      INFRAWARD_URL: 'https://infraward.example.com/api/',
      INFRAWARD_TOKEN: ` ${TOKEN} `,
    });
    expect(config.baseUrl.href).toBe('https://infraward.example.com/api');
    expect(config.token).toBe(TOKEN);
    expect(config.timeoutMs).toBe(30_000);
    expect(config.maxOutputChars).toBe(60_000);
  });

  it('admite el tiempo máximo y el tamaño de la salida', () => {
    const config = loadConfig({
      INFRAWARD_URL: 'http://localhost:3000',
      INFRAWARD_TOKEN: TOKEN,
      INFRAWARD_TIMEOUT_MS: '2000',
      INFRAWARD_MAX_OUTPUT_CHARS: '5000',
    });
    expect(config.timeoutMs).toBe(2000);
    expect(config.maxOutputChars).toBe(5000);
  });

  it.each([
    [{}, /INFRAWARD_URL is required/],
    [{ INFRAWARD_URL: 'no es una url' }, /not a valid URL/],
    [{ INFRAWARD_URL: 'ftp://x.example' }, /http or https/],
    [{ INFRAWARD_URL: 'https://u:p@x.example' }, /credentials/],
    [{ INFRAWARD_URL: 'https://x.example/api?a=1' }, /query string/],
    [{ INFRAWARD_URL: 'https://x.example' }, /INFRAWARD_TOKEN is required/],
    [
      { INFRAWARD_URL: 'https://x.example', INFRAWARD_TOKEN: 'secreto' },
      /does not look like/,
    ],
    [
      {
        INFRAWARD_URL: 'https://x.example',
        INFRAWARD_TOKEN: TOKEN,
        INFRAWARD_TIMEOUT_MS: '0',
      },
      /INFRAWARD_TIMEOUT_MS/,
    ],
  ])(
    'rechaza una configuración incompleta o no válida (%o)',
    (env, message) => {
      expect(() => loadConfig(env)).toThrow(ConfigError);
      expect(() => loadConfig(env)).toThrow(message);
    },
  );

  it('nunca repite el token en el error', () => {
    const bad = 'iwt_corto';
    expect(() =>
      loadConfig({ INFRAWARD_URL: 'https://x.example', INFRAWARD_TOKEN: bad }),
    ).toThrow(
      expect.objectContaining({ message: expect.not.stringContaining(bad) }),
    );
  });
});

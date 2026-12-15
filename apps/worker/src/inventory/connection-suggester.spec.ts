import { pickSuggestion, type AddressCandidate, type StalledServer } from './connection-suggester.js';

const MACHINE_ID = 'eb57e19d4b83a685907fc4121c8af3a3';

const server = (over: Partial<StalledServer> = {}): StalledServer => ({
  id: 's1',
  name: 'web-1',
  connection: { host: '192.0.2.10', port: 22, user: 'inventory' },
  facts: { machineId: MACHINE_ID, network: { hostname: 'web-1', fqdn: 'web-1.example.com' } },
  suggestion: null,
  ...over,
});

const ct = (over: Partial<AddressCandidate> = {}): AddressCandidate => ({
  id: 'c1',
  name: 'ct-101',
  source: 'proxmox',
  machineId: MACHINE_ID,
  names: ['ct-101'],
  ips: ['192.0.2.20'],
  ...over,
});

describe('pickSuggestion', () => {
  it('CT de Proxmox con el mismo machine-id y otra IP', () => {
    expect(pickSuggestion(server(), [ct()])).toMatchObject({ host: '192.0.2.20', candidate: { id: 'c1' } });
  });

  it('registro DNS con el FQDN del servidor (sin punto final)', () => {
    const record = ct({ source: 'dns', machineId: null, names: ['web-1.example.com.'], ips: ['192.0.2.30'] });
    expect(pickSuggestion(server(), [record])?.host).toBe('192.0.2.30');
  });

  it('nada si la candidata solo tiene la IP actual o es de otra familia', () => {
    expect(pickSuggestion(server(), [ct({ ips: ['192.0.2.10', '2001:db8::1'] })])).toBeNull();
  });

  it('nada si hay varias IPs distintas posibles', () => {
    const other = ct({ id: 'c2', machineId: null, names: ['web-1'], ips: ['192.0.2.40'] });
    expect(pickSuggestion(server(), [ct(), other])).toBeNull();
  });

  it('nada si no se parece al servidor', () => {
    expect(pickSuggestion(server(), [ct({ machineId: 'otro', names: ['db-1'] })])).toBeNull();
  });

  it('nada si el servidor se conecta por nombre DNS (ya se resuelve solo)', () => {
    const named = server({ connection: { host: 'web-1.example.com', port: 22, user: 'inventory' } });
    expect(pickSuggestion(named, [ct()])).toBeNull();
  });
});

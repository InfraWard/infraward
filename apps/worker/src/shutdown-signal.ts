/** ` (SIGTERM)` para los mensajes de parada, o nada si Nest no pasa la señal. */
export function signalSuffix(signal: string | undefined): string {
  return signal ? ` (${signal})` : '';
}

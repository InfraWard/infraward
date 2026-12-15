// `algo@dominio.tld`: sin espacios ni `@` de más, y el dominio lleva un punto que no es ni su primer
// ni su último carácter. El primer carácter del dominio va aparte para que `[^\s@.]*` y `\.` no se
// solapen (sin backtracking); acepta lo mismo que `/^[^\s@]+@[^\s@]+\.[^\s@]+$/`.
const EMAIL = /^[^\s@]+@[^\s@][^\s@.]*\.[^\s@]+$/;

/** Comprobación ligera del formato de un email en los formularios (la API valida de verdad). */
export function isEmail(value: string): boolean {
  return EMAIL.test(value);
}

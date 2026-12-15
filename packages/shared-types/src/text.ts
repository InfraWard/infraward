/**
 * Recortes de un carácter repetido al principio o al final, sin expresiones regulares (lo mismo
 * que `replace(/^x+/, '')`, `replace(/x+$/, '')` y `replace(/^x+|x+$/g, '')`, pero en tiempo
 * lineal). Para barras de URL y rutas (`/`) o el relleno de base64 (`=`).
 */
export function trimStartChar(value: string, char: string): string {
  let start = 0;
  while (start < value.length && value[start] === char) start++;
  return value.slice(start);
}

export function trimEndChar(value: string, char: string): string {
  let end = value.length;
  while (end > 0 && value[end - 1] === char) end--;
  return value.slice(0, end);
}

export function trimChar(value: string, char: string): string {
  return trimEndChar(trimStartChar(value, char), char);
}

# Angelitos secretos

Aplicación web propia para organizar angelitos (amigo secreto) y compartirla
por WhatsApp. Cada participante se registra desde su teléfono, crea un código
personal y, después del sorteo, descubre solo a quién le tocó regalar.

## Cómo se protege el secreto

- Cada participante genera su llave secreta en su propio teléfono.
- Su código personal cifra su llave privada. Nadie más conoce ese código.
- El sorteo se hace en la base de datos y cada resultado se guarda como un
  sobre cifrado con la llave pública de cada participante.
- La tabla de asignaciones no guarda quién regala a quién: solo guarda el
  sobre cifrado de cada participante.
- El panel del organizador muestra participantes, exclusiones y quiénes ya
  descubrieron su angelito, pero nunca los destinatarios.
- Reglas del sorteo: nadie se regala a sí mismo y se respetan las
  exclusiones en ambos sentidos. Como en un sorteo normal, dos personas
  pueden tocarse mutuamente por azar.
- El sorteo no se puede repetir. Si alguien se sale después de sortear, hay
  que crear un grupo nuevo para no romper el secreto.

Límite honesto: como en cualquier sistema web, el servidor procesa el reparto
en el momento del sorteo. Lo que queda guardado son solo sobres cifrados, sin
la relación legible de quién regala a quién.

## Estado

Construida, conectada y en publicación (18 de diciembre de 2026):

- Interfaz móvil en español: crear grupo, registrarse, lista de deseos,
  exclusiones, panel del organizador, compartir por WhatsApp y descubrir el
  angelito con código personal.
- Proyecto Supabase gratuito y separado «Angelitos Secretos»
  (ref `tkorgstdwewuaiywcghs`, región `us-east-1`), sin tocar Polanco
  Capital. Esquema ejecutado y verificado: tablas con RLS, funciones RPC
  activas y tabla de asignaciones sin columna de destinatario.
- `config.js` conectado con la URL del proyecto y la clave pública
  anon. Nunca usar la clave `service_role` en el navegador.
- Pruebas automatizadas del reparto, del cifrado y de la base de datos con
  participantes ficticios.

Pendiente:

1. Publicar esta carpeta gratis en GitHub Pages.
2. Probar el enlace publicado con un grupo ficticio antes de enviarlo al
   grupo real por WhatsApp.

## Archivos

- `index.html`, `styles.css`, `app.js`: la aplicación.
- `config.js`: conexión pública a Supabase.
- `openpgp.min.mjs`: librería de cifrado incluida en el proyecto.
- `supabase/schema.sql`: tablas, reglas y funciones del sorteo.
- `tests/`: pruebas locales. Ejecutar con `node draw.test.mjs`,
  `node crypto-compat.mjs` y `node schema.test.mjs` después de
  `npm install` en esa carpeta.

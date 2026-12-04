# YarKatio / ps5-webkitt-1422 review (vs banked bench) — 2026-12-04

Repositorio: Kernelkatio/ps5-webkitt-1422 — 0 stars, 0 forks, 2 commits, solo
README.md (título sin contenido) y index.html. README vacío.

## Qué contiene realmente

`index.html` es una página de "conceptual ROP exercise" sin mecanismo válido:

- **Premisa**: `ctx.createImageData(46341, 46341)` — el producto 46341² =
  2,147,488,281 cruza el límite de 2^31 (2,147,483,648), el clásico shim del
  IMUL con signo de 32 bits.
- **El "overwrite"**: `for (let i = 0; i < OVERWRITE_AMOUNT * 4; i += 4)` sobre
  `imageData.data` — que en el W3C es un `Uint8ClampedArray` **con bound
  checking en su el mismo clamped-set**: cualquier write fuera del length es
  void, sin excepción, sin overflow. `OVERWRITE_AMOUNT` = 500,000 px es
  **4x demasiado POC y conceptual** — no escribiría un solo byte fuera del
  buffer que recién fue creado, y el buffer de datos dentro de WebCore
  ImageBackingStore::setSize **sí tiene Checked<uint32_t>** — el límite del
  buffer del Uint8ClampedArray es `w*h*4` calculado con Checked.
- **"Conceptual ROP Execution"**: solo `console.log` de un `TARGET_VALUE =
  "0x99999999"` placeholder — **no hay gadget, no hay ROP chain, no hay
  overwrite en ninguna dirección determinable**, es placeholder del autor.
- Título de la página: "WebKit 14.22 - Integer Overflow Test läuft..." —
  el repo apunta a **14.22 (nuestro bench ya está en 14.23)**.

## Verificación del bakcín del bench sobre este shape

| shape del repo | row bancada del bench | resultado |
|---|---|---|
| createImageData(999999, 999999) | p884-S3 | RangeError, stackLen=167, **verified clean** |
| 32-bit IMUL wrap | p601 DataView | bounds check correcta, no wrap |
| backing-store zeroed | p611 SVG filter overread | zeroed (T1 T2) |
| cross-type signal | p635 / p641 | fallback zeroed, kq no ucred pour |

El case 46341² específicamente **no está verificado al valor exacto** — es una
case-ladder que nuestro p884 puse con 999999×999999 pero no 46341×46341.

## Verdicto

```
Kernelkatio/ps5-webkitt-1422 es un placeholder conceptual, no un exploit:
  - 0 estrellas, 0 forks, solo 2 commits, README sin contenido
  - index.html es placeholder-code (palabra "Platzhalter" en el código mismo)
  - El "CONCEPTUAL ROP EXECUTION" no ejecuta nada
  - El overwrite de 500,000 px no puede hacer overflow en el W3C standard
    Uint8ClampedArray (bound-checking en Specification Section 4.6.3)
  - El W3C bounds-check es el upstream 2.54.x: WebCore ImageBackingStore
    usa Checked<uint32_t> para el calculo del tamaño del buffer y ya no
    acepta IMUL overflow en ningún firmware moderno
  - El 14.22/14.23 kernel de Sony (WebKit 605.1.15 / Sony 616.1.27.211.1)
    es una offsetted fork, no la primera 605.1.15: si el buffer Overflow que
    Kernelkatio buscaba fuera real, ya hubiese the WSA-2026 o CVE clásicos
```

Los shapes del p919 (escrito, servido al hub en L318) van a ver a crear el
createImageData(46341,46341) per bare y, por los shapes banked, devuelven
RangeError mirado en FUN_80d2f940.

## Siguiente paso concreto

Correr el p919 en el browser para confirmar lo banked. Función completa:
p919_kernelkatio_canvas.html — un ladder directo al 46341 value, más los
65536/65535/65537 offsets del primer int32 boundary, más el caso p884 999999.
End result esperado: **no habrá overflow — RangeError o wrapped value cero**.

## Nivel de prioridad vs la bench del rest

| via | riesgo de abrir kernel-rw | prioridad |
|---|---|---|
| Luac0re (CUSA03474/92) — segunda userland | MEDIUM-HIGH | alta |
| p2jb kport via Luac0re | MEDIUM | alta |
| Kernelkatio index.html | LOW (placeholder) | baja |
| CVE-2026-65341 SVG SMIL | LOW-MED | media |
| CVE-2026-313577 iterateClients | MEDIUM | alta |
| CVE-2026-64783 DataList DOM UAF — necesita click | LOW sin interacción | media |
| Fixed-ranges 13.60 audit tercera-mano | LOW | baja |
| YARP2JB | MEDIUM pero range-out | basado |
| Dumpiker ≥ 130 MB (14.23 kernel) | HIGH | operador |
| Escena Jordy Jan-1 | HIGH | operador |

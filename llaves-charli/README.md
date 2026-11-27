# Llaves Charli · Sitio web (prototipo)

Sitio para **Llaves Charli**, cerrajería automotriz en Paine (Chile): llaves con chip, controles, apertura de vehículos y scanner automotriz.
Desarrollado por [Undersoftware.cl](https://undersoftware.cl).

## Qué incluye
- **Sitio público** (`index.html`): servicios con fotos, marcas, trabajos recientes, público objetivo, zona de cobertura, preguntas frecuentes y botón flotante de WhatsApp.
- **Cotizador** que arma el mensaje de WhatsApp con marca, modelo, año y sector.
- **Reserva y pago**: Apple Pay, Google Pay, tarjeta, Mercado Pago y transferencia. El modo demo simula el pago para presentaciones, y en modo real usa los links de tu pasarela.
- **Panel de administración** (`admin.html`): pedidos y cotizaciones con estados, precios y abonos, links de pago, datos del negocio y publicación de cambios.
- **SEO local + IA**: schema.org (`Locksmith`, `AutoRepair`, `FAQPage`), Open Graph, `sitemap.xml`, `robots.txt` abierto a bots de IA y `llms.txt`.
- Sin dependencias: HTML, CSS y JS puros. Se puede publicar en GitHub Pages, Netlify o Vercel.

## Probar en local
```bash
python3 -m http.server 8080
# abrir http://localhost:8080  ·  panel: http://localhost:8080/admin.html  (PIN demo: charli2026)
```

## Publicar con GitHub Pages
Settings → Pages → Deploy from branch → elegir la rama y la carpeta `/` (root).

## Antes de salir a producción
- [ ] Comprar dominio (sugerido `llavescharli.cl`) y reemplazar `https://llavescharli.cl/` en `index.html`, `robots.txt`, `sitemap.xml` y `llms.txt`.
- [ ] Validar con Charli: horarios, sectores, precios, abonos y respuestas de preguntas frecuentes.
- [ ] Reemplazar las fotos de referencia (Unsplash) por fotos reales de trabajos de Charli.
- [ ] Contratar la pasarela y pegar los links en el panel (ver `docs/PAGOS.md`).
- [ ] Cambiar el PIN o poner un inicio de sesión real en el panel.
- [ ] Para ver pedidos desde cualquier dispositivo, conectar una base de datos (Supabase o Firebase). En el prototipo se guardan en el navegador.

## Documentos
- `docs/PAGOS.md`: comparación de pasarelas y cómo conectarlas.
- `docs/MARKETING.md`: plan de promoción en Google, IA, Instagram y comunidad local.

## Créditos de imágenes
Fotos de [Unsplash](https://unsplash.com) bajo la licencia de Unsplash (uso comercial permitido): fotos 1761264889404, 1562003596, 1602529079830, 1602506608630, 1761014586544 y 1795165317596.

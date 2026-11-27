# Pagos: pasarela recomendada para Llaves Charli

## Recomendación

| Uso | Pasarela | Por qué |
|---|---|---|
| **Web con Apple Pay y Google Pay** | **Klap Checkout (Flex)** | Se presenta como la pasarela chilena que acepta Apple Pay, Google Pay y Click to Pay en compras online, integrada en el sitio, sin redirigir al cliente. Klap reporta que la mayoría de sus pagos online ya son con billeteras digitales, y Apple Pay lidera. |
| **Cobro en terreno (al terminar el trabajo)** | **SumUp Tap to Pay en iPhone** o **Klap Tap on Phone** | Charli trabaja a domicilio: cobra acercando la tarjeta o el teléfono del cliente a su celular, sin máquina. |
| **Link de pago sin programar** | **SumUp Links de pago** | Detecta la billetera del cliente y le ofrece Apple Pay o Google Pay automáticamente. Ideal para mandar por WhatsApp. |
| **Clientes que prefieren su cuenta** | **Mercado Pago** | Muy usado en Chile; permite cuotas sin tarjeta. |
| **Alternativa** | Flow, Webpay (Transbank), Getnet | Válidas si ya tienes contrato con alguna. |

> Las comisiones cambian según volumen y negociación: pide la tarifa vigente a cada proveedor antes de decidir. Si ya tienes una pasarela contratada, compárala con Klap y SumUp en estos tres puntos: (1) ¿muestra Apple Pay y Google Pay en la web?, (2) ¿cuánto demora el abono?, (3) ¿sirve para cobrar en terreno con el celular?

## Cómo se conecta en este sitio

### Fase 1 · Links de pago (sin programar, listo hoy)
1. Crea un link de pago en tu pasarela (Klap, SumUp, Mercado Pago o Flow).
2. Entra a `admin.html` → **Pagos**, pega el link en el campo correspondiente y desactiva **Modo demo**.
3. Ve a **Publicar cambios**, copia la configuración y reemplaza `config.js` en GitHub.

Desde ese momento cada botón (Apple Pay / Google Pay / Tarjeta / Mercado Pago) lleva al cliente a la página de pago seguro de la pasarela, con el código de reserva como referencia.

### Fase 2 · Checkout integrado (con backend)
Para que el monto se calcule solo y el pago se confirme automáticamente en el panel:
- Agrega una función serverless (Vercel, Netlify o Cloudflare Workers) que cree la orden en la API de la pasarela con la llave secreta (nunca en el navegador).
- Recibe el webhook de confirmación y marca el pedido como **Pagado**.
- Guarda pedidos en una base (Supabase o Firebase) para verlos desde cualquier dispositivo.
- Apple Pay en la web requiere verificar el dominio (`/.well-known/apple-developer-merchantid-domain-association`). La pasarela entrega ese archivo.

## Seguridad
- El sitio nunca recibe ni guarda datos de tarjeta: los procesa la pasarela.
- El PIN del panel de este prototipo es solo de demostración. En producción, el panel va detrás de un inicio de sesión real (Supabase Auth, Netlify Identity o Cloudflare Access).

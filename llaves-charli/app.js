/* Llaves Charli · lógica del sitio público */
{
const store = {
  get(k, d) { try { const v = localStorage.getItem(k); return v ? JSON.parse(v) : d; } catch (e) { return d; } },
  set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); return true; } catch (e) { return false; } }
};
const merge = (a, b) => {
  if (Array.isArray(a) || typeof a !== 'object' || a === null) return b === undefined ? a : b;
  const o = { ...a };
  for (const k in (b || {})) o[k] = (k in a) ? merge(a[k], b[k]) : b[k];
  return o;
};
const cfg = merge(window.LC_DEFAULT_CONFIG, store.get('lc_config', {}));
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const clp = n => new Intl.NumberFormat('es-CL', { style: 'currency', currency: 'CLP', maximumFractionDigits: 0 }).format(n);
const wa = text => `https://wa.me/${cfg.negocio.whatsapp}?text=${encodeURIComponent(text)}`;
const servicios = cfg.servicios.filter(s => s.visible !== false);
const byId = id => cfg.servicios.find(s => s.id === id);

/* Contenido dinámico */
$$('[data-services]').forEach(sel => { sel.innerHTML = servicios.map(s => `<option value="${esc(s.id)}">${esc(s.nombre)}</option>`).join(''); });
$$('[data-comunas]').forEach(sel => { sel.innerHTML = cfg.negocio.comunas.map(c => `<option>${esc(c)}</option>`).join('') + '<option>Otro sector</option>'; });
$('#comunas').innerHTML = cfg.negocio.comunas.map(c => `<span class="chip">${esc(c)}</span>`).join('');
$$('[data-price-of]').forEach(el => {
  const s = byId(el.dataset.priceOf);
  if (!s) return;
  if (s.precio) el.textContent = el.closest('.foot') ? clp(s.precio) : clp(s.precio);
  else el.innerHTML = '<small>Precio según modelo</small>';
});
$$('[data-wa]').forEach(a => a.href = wa(a.dataset.wa));
$$('[data-cfg-href]').forEach(a => { const v = cfg.negocio[a.dataset.cfgHref]; if (v) a.href = v; });
$$('[data-cfg-text]').forEach(el => { const v = cfg.negocio[el.dataset.cfgText]; if (v) el.textContent = v; });
$('#yr').textContent = new Date().getFullYear();
$('#s-prov').textContent = cfg.pagos.proveedor;
$('#demo-note').hidden = !cfg.pagos.modoDemo;
if (/^0*$/.test(cfg.pagos.transferencia.numero || '')) $('.pay[data-method=transferencia]')?.remove();

/* Ordenar billeteras según el dispositivo */
const isApple = !!window.ApplePaySession || /iPhone|iPad|Macintosh/.test(navigator.userAgent);
if (!cfg.pagos.flowPay) $$('.pay.apple,.pay.google').forEach(b => b.remove());
else { $('#paybtns').append($('.pay[data-method=tarjeta]')); if (!isApple && /Android/.test(navigator.userAgent)) $('#paybtns').prepend($('.pay.google')); }

/* Toast */
const toast = msg => { const t = $('#toast'); t.textContent = msg; t.classList.add('show'); clearTimeout(t._h); t._h = setTimeout(() => t.classList.remove('show'), 2600); };

/* Leads y pedidos (en este navegador; ver README para backend) */
const saveOrder = o => { const all = store.get('lc_orders', []); all.unshift(o); store.set('lc_orders', all.slice(0, 300)); };
const code = () => 'LC-' + Date.now().toString(36).slice(-5).toUpperCase();

/* Cotizador rápido */
const quickMsg = () => {
  const s = byId($('#q-serv').value);
  return `Hola Charli, quiero cotizar: ${s ? s.nombre : ''}.\nVehículo: ${$('#q-marca').value || '-'} ${$('#q-modelo').value || ''} ${$('#q-anio').value || ''}`.trim();
};
const syncQuick = () => { $('#q-send').href = wa(quickMsg()); };
$('#quick').addEventListener('input', syncQuick);
$('#quick').addEventListener('submit', e => e.preventDefault());
$('#q-send').addEventListener('click', () => saveOrder({ id: code(), tipo: 'Cotización', fecha: new Date().toISOString(), servicio: byId($('#q-serv').value)?.nombre, vehiculo: `${$('#q-marca').value} ${$('#q-modelo').value} ${$('#q-anio').value}`.trim(), estado: 'Nueva', monto: 0, metodo: 'WhatsApp' }));
syncQuick();

/* Formulario de reserva */
const order = $('#order');
const orderData = () => ({
  servicio: byId($('#o-serv').value),
  vehiculo: `${$('#o-marca').value} ${$('#o-modelo').value}`.trim(),
  llave: (order.querySelector('input[name=llave]:checked') || {}).value,
  comuna: $('#o-comuna').value, cuando: $('#o-cuando').value,
  nombre: $('#o-nombre').value.trim(), fono: $('#o-fono').value.trim(), nota: $('#o-nota').value.trim()
});
const orderMsg = d => `Hola Charli, soy ${d.nombre || '(nombre)'}.\nServicio: ${d.servicio?.nombre}\nVehículo: ${d.vehiculo || '-'}\nLlave: ${d.llave}\nSector: ${d.comuna} · ${d.cuando}\nTeléfono: ${d.fono || '-'}${d.nota ? '\nDetalle: ' + d.nota : ''}`;
const syncSummary = () => {
  const d = orderData(), s = d.servicio;
  $('#s-serv').textContent = s ? s.nombre : '—';
  $('#s-precio').textContent = s?.precio ? clp(s.precio) : 'Según modelo';
  const amount = s ? (s.precio && s.abono >= s.precio ? s.precio : s.abono) : 0;
  $('#s-total').textContent = clp(amount);
  $('#s-total-note').textContent = s?.id === 'scanner' ? 'Valor del scanner. El diagnóstico se entrega según el resultado.' : (s?.precio && s.abono >= s.precio ? 'Pago total del servicio.' : 'Abono de reserva. Se descuenta del total.');
  $('#o-wa').href = wa(orderMsg(d));
  return amount;
};
order.addEventListener('input', syncSummary);
order.addEventListener('change', syncSummary);
order.addEventListener('submit', e => e.preventDefault());
$('#o-wa').addEventListener('click', () => { const d = orderData(); saveOrder({ id: code(), tipo: 'Cotización', fecha: new Date().toISOString(), servicio: d.servicio?.nombre, vehiculo: d.vehiculo, cliente: d.nombre, fono: d.fono, comuna: d.comuna, estado: 'Nueva', monto: 0, metodo: 'WhatsApp' }); });
syncSummary();

$$('[data-pick]').forEach(b => b.addEventListener('click', () => {
  $('#o-serv').value = b.dataset.pick; syncSummary();
  $('#pagar').scrollIntoView({ behavior: 'smooth' });
  setTimeout(() => $('#o-marca').focus({ preventScroll: true }), 500);
}));

/* Checkout */
const modal = $('#modal'), sheet = $('#sheet');
const close = () => modal.classList.remove('open');
modal.addEventListener('click', e => { if (e.target === modal || e.target.closest('[data-close]')) close(); });
document.addEventListener('keydown', e => { if (e.key === 'Escape') close(); });
const open = html => { sheet.className = 'sheet'; sheet.innerHTML = html; modal.classList.add('open'); sheet.querySelector('button,a')?.focus(); };
const names = { apple: 'Apple Pay', google: 'Google Pay', tarjeta: 'Webpay', transferencia: 'Transferencia' };
const linkFor = (m, serv) => serv?.linkPago || '';
const success = (o) => {
  sheet.className = 'sheet';
  sheet.innerHTML = `<div class="center"><div class="check"><svg width="30" height="30" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3"><path d="M5 12l5 5 9-10"/></svg></div>
  <h3 id="m-title">¡Reserva confirmada!</h3><p class="muted">Pedido <b>${esc(o.id)}</b> · ${esc(clp(o.monto))} con ${esc(o.metodo)}.<br>Charli te escribirá para coordinar la visita.</p>
  <a class="btn btn-wa" style="width:100%" target="_blank" rel="noopener" href="${esc(wa(`Hola Charli, pagué la reserva ${o.id} (${o.servicio}). ${o.vehiculo}.`))}">Avisar por WhatsApp</a>
  <button class="btn btn-ghost" style="width:100%;margin-top:10px" data-close>Cerrar</button></div>`;
};

$$('#paybtns .pay').forEach(btn => btn.addEventListener('click', () => {
  if (!order.reportValidity()) { toast('Completa los datos del formulario primero'); return; }
  const d = orderData(), amount = syncSummary(), m = btn.dataset.method;
  const o = { id: code(), tipo: 'Reserva', fecha: new Date().toISOString(), servicio: d.servicio?.nombre, vehiculo: d.vehiculo, cliente: d.nombre, fono: d.fono, comuna: d.comuna, cuando: d.cuando, nota: d.nota, monto: amount, metodo: names[m], estado: 'Pendiente de pago' };
  const head = `<button class="close" data-close aria-label="Cerrar">×</button>`;

  if (m === 'transferencia') {
    const t = cfg.pagos.transferencia;
    const txt = `${t.titular}\nRUT ${t.rut}\n${t.banco} · ${t.tipo}\nN° ${t.numero}\n${t.email}\nMonto: ${clp(amount)}\nGlosa: ${o.id}`;
    open(`${head}<h3 id="m-title">Transferencia</h3><p class="muted">Transfiere ${esc(clp(amount))} y envía el comprobante por WhatsApp con el código <b>${esc(o.id)}</b>.</p>
      <pre style="background:var(--bg);padding:14px;border-radius:12px;white-space:pre-wrap;font:14px/1.6 ui-monospace,monospace">${esc(txt)}</pre>
      <div class="row2"><button class="btn btn-ghost" id="cp">Copiar datos</button><a class="btn btn-wa" target="_blank" rel="noopener" href="${esc(wa(`Hola Charli, transferí ${clp(amount)} por la reserva ${o.id}. Adjunto comprobante.`))}">Enviar comprobante</a></div>`);
    o.estado = 'Por confirmar transferencia'; saveOrder(o);
    $('#cp').onclick = () => navigator.clipboard?.writeText(txt).then(() => toast('Datos copiados'), () => toast('No se pudo copiar; selecciona el texto'));
    return;
  }

  const link = linkFor(m, d.servicio);
  if (!cfg.pagos.modoDemo && link) {
    saveOrder(o);
    open(`${head}<h3 id="m-title">Pagar con ${esc(m === 'tarjeta' ? 'Flow' : names[m])}</h3><p class="muted">En la página de Flow completa así:</p>
      <div class="sum-row"><span>Monto a pagar</span><b style="font-size:20px">${esc(clp(amount))}</b></div>
      <div class="sum-row"><span>Observaciones</span><b>${esc(o.id)} · ${esc(o.vehiculo || '')}</b></div>
      <p class="note" style="margin:12px 0 16px">${(m === 'apple' || m === 'google') ? 'Luego elige <b>«Tarjetas de crédito o débito, Google Pay y Apple Pay»</b>.' : 'Luego elige tu medio de pago: Webpay, Apple Pay, Google Pay, transferencia, Onepay, MACH o banca.me.'}</p>
      <div class="row2"><button class="btn btn-ghost" id="cpref" type="button">Copiar código</button><a class="btn btn-accent" href="${esc(link)}" target="_blank" rel="noopener">Ir a pagar</a></div>
      <a class="btn btn-wa" style="width:100%;margin-top:10px" target="_blank" rel="noopener" href="${esc(wa(`Hola Charli, pagué ${clp(amount)} en Flow por la reserva ${o.id} (${o.servicio}). ${o.vehiculo}.`))}">Ya pagué: avisar por WhatsApp</a>`);
    $('#cpref').onclick = () => navigator.clipboard?.writeText(`${o.id} ${o.vehiculo || ''}`.trim()).then(() => toast('Código copiado'), () => toast('Anota el código: ' + o.id));
    return;
  }
  if (!cfg.pagos.modoDemo && !link) {
    open(`${head}<h3 id="m-title">Te enviamos el link de pago</h3><p class="muted">El pago online de este servicio se activa por WhatsApp: te mandamos el link seguro de Flow con el monto exacto.</p>
      <a class="btn btn-wa" style="width:100%" target="_blank" rel="noopener" href="${esc(wa(orderMsg(d)))}">Pedir link de pago por WhatsApp</a>`);
    return;
  }

  /* Modo demo: simula la hoja de pago */
  const wallet = m === 'apple' || m === 'google';
  open(`${head}<span class="demo-pill">Simulación</span><h3 id="m-title" style="margin-top:10px">${esc(names[m])}</h3>
    <div class="cardline"><span class="mini"></span><div><b>Tarjeta •••• 4242</b><br><span class="note">Tarjeta de prueba</span></div></div>
    <div class="sum-row"><span>${esc(cfg.negocio.nombre)}</span><b>${esc(clp(amount))}</b></div>
    <div class="sum-row"><span>${esc(o.servicio || '')}</span><b>${esc(o.id)}</b></div>
    <button class="btn ${wallet ? 'btn-ink' : 'btn-accent'}" id="confirm" style="width:100%;margin-top:18px">${m === 'apple' ? 'Confirmar con Face ID' : 'Pagar ' + esc(clp(amount))}</button>
    <p class="note center" style="margin-top:12px">Al conectar ${esc(cfg.pagos.proveedor)} este paso será el pago real.</p>`);
  if (wallet) sheet.classList.add('walletsheet');
  $('#confirm').onclick = () => {
    sheet.innerHTML = `<div class="spinner" aria-label="Procesando"></div><p class="center muted">Procesando pago…</p>`;
    setTimeout(() => { o.estado = 'Pagado (demo)'; saveOrder(o); success(o); }, 1300);
  };
}));
}

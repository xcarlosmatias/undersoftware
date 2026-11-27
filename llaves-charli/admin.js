/* Llaves Charli · panel de administración (prototipo, datos en este navegador) */
{
const store = {
  get(k, d) { try { const v = localStorage.getItem(k); return v ? JSON.parse(v) : d; } catch (e) { return d; } },
  set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); return true; } catch (e) { return false; } },
  del(k) { try { localStorage.removeItem(k); } catch (e) {} }
};
const merge = (a, b) => {
  if (Array.isArray(a) || typeof a !== 'object' || a === null) return b === undefined ? a : b;
  const o = { ...a }; for (const k in (b || {})) o[k] = (k in a) ? merge(a[k], b[k]) : b[k]; return o;
};
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const clp = n => new Intl.NumberFormat('es-CL', { style: 'currency', currency: 'CLP', maximumFractionDigits: 0 }).format(n || 0);
const toast = msg => { const t = $('#toast'); t.textContent = msg; t.classList.add('show'); clearTimeout(t._h); t._h = setTimeout(() => t.classList.remove('show'), 2400); };

let cfg = merge(window.LC_DEFAULT_CONFIG, store.get('lc_config', {}));
const save = () => { store.set('lc_config', cfg) ? toast('Cambios guardados') : toast('No se pudo guardar en este navegador'); };
const ESTADOS = ['Nueva', 'Pendiente de pago', 'Por confirmar transferencia', 'Pagado (demo)', 'Pagado', 'Agendado', 'Terminado', 'Cancelado'];

/* Login */
let authed = false; try { authed = sessionStorage.getItem('lc_auth') === '1'; } catch (e) {}
const show = () => { $('#login').hidden = authed; $('#app').hidden = !authed; $('#logout').hidden = !authed; if (authed) render('resumen'); };
$('#loginf').addEventListener('submit', e => {
  e.preventDefault();
  if ($('#pin').value === cfg.admin.pin) { authed = true; try { sessionStorage.setItem('lc_auth', '1'); } catch (e) {} show(); }
  else $('#err').hidden = false;
});
$('#logout').onclick = () => { authed = false; try { sessionStorage.removeItem('lc_auth'); } catch (e) {} show(); };

/* Tabs */
$$('.side button').forEach(b => b.onclick = () => { $$('.side button').forEach(x => x.setAttribute('aria-selected', x === b)); render(b.dataset.tab); });

const views = {
  resumen() {
    const o = store.get('lc_orders', []);
    const pagados = o.filter(x => /Pagado/.test(x.estado));
    const total = pagados.reduce((a, x) => a + (x.monto || 0), 0);
    const recent = o.slice(0, 5);
    return `<h2>Hola, Charli</h2><p class="muted">Resumen de reservas y cotizaciones recibidas en este navegador.</p>
    <div class="kpis">
      <div class="kpi"><b>${o.length}</b><span>Solicitudes totales</span></div>
      <div class="kpi"><b>${o.filter(x => x.tipo === 'Cotización').length}</b><span>Cotizaciones WhatsApp</span></div>
      <div class="kpi"><b>${pagados.length}</b><span>Reservas pagadas</span></div>
      <div class="kpi"><b style="white-space:nowrap">${clp(total)}</b><span>Recaudado online</span></div>
    </div>
    <h3>Últimas solicitudes</h3>${table(recent, false)}
    <p class="note" style="margin-top:14px">Modo de pagos: <b>${cfg.pagos.modoDemo ? 'Demo (simulado)' : 'Real · ' + esc(cfg.pagos.proveedor)}</b></p>`;
  },
  pedidos() {
    const o = store.get('lc_orders', []);
    return `<h2>Pedidos y cotizaciones</h2><p class="muted">Cambia el estado a medida que avanzas con cada trabajo.</p>${table(o, true)}
      <div class="bar"><button class="btn btn-ghost" id="clear">Borrar historial de prueba</button></div>`;
  },
  servicios() {
    return `<h2>Servicios y precios</h2><p class="muted">Deja el precio vacío para mostrar “Precio según modelo”. El abono es lo que se cobra online al reservar.</p>
    <table class="stack"><thead><tr><th>Servicio</th><th>Precio (CLP)</th><th>Abono (CLP)</th><th>Visible</th></tr></thead><tbody>
    ${cfg.servicios.map((s, i) => `<tr><td><input data-s="${i}" data-k="nombre" value="${esc(s.nombre)}"></td>
      <td><input data-s="${i}" data-k="precio" inputmode="numeric" value="${s.precio ?? ''}" placeholder="Según modelo"></td>
      <td><input data-s="${i}" data-k="abono" inputmode="numeric" value="${s.abono ?? ''}"></td>
      <td><input type="checkbox" data-s="${i}" data-k="visible" ${s.visible !== false ? 'checked' : ''} style="width:22px;height:22px;min-height:0" aria-label="Visible"></td></tr>`).join('')}
    </tbody></table><div class="bar"><button class="btn btn-accent" id="saveS">Guardar precios</button></div>`;
  },
  pagos() {
    const p = cfg.pagos, t = p.transferencia;
    return `<h2>Pagos</h2><p class="muted">Pega aquí los links de pago de tu pasarela. Con el modo demo activo, los botones simulan el pago para presentaciones.</p>
    <div class="formgrid">
      <label class="switch full" style="margin-bottom:16px"><input type="checkbox" id="demo" ${p.modoDemo ? 'checked' : ''}> Modo demo (pagos simulados)</label>
      <div class="field full"><label for="prov">Pasarela principal</label>
        <select id="prov">${['Flow', 'Klap Checkout', 'SumUp', 'Mercado Pago', 'Webpay (Transbank)', 'Getnet'].map(x => `<option ${x === p.proveedor ? 'selected' : ''}>${x}</option>`).join('')}</select></div>
      <div class="field full"><label for="l-wallet">Link Apple Pay / Google Pay</label><input id="l-wallet" type="url" value="${esc(p.links.wallet)}" placeholder="https://… (Klap Checkout o link de pago SumUp)"></div>
      <p class="help full">Pega aquí el link de pago o botón de pago de Flow.</p>
      <div class="field"><label for="l-tarjeta">Link tarjeta débito/crédito</label><input id="l-tarjeta" type="url" value="${esc(p.links.tarjeta)}" placeholder="https://…"></div>
      <div class="field"><label for="l-mp">Link Mercado Pago</label><input id="l-mp" type="url" value="${esc(p.links.mercadopago)}" placeholder="https://mpago.la/…"></div>
      <h3 class="full" style="margin-top:14px">Datos para transferencia</h3>
      ${['titular', 'rut', 'banco', 'tipo', 'numero', 'email'].map(k => `<div class="field"><label for="t-${k}">${{ titular: 'Titular', rut: 'RUT', banco: 'Banco', tipo: 'Tipo de cuenta', numero: 'N° de cuenta', email: 'Email' }[k]}</label><input id="t-${k}" value="${esc(t[k])}"></div>`).join('')}
    </div><div class="bar"><button class="btn btn-accent" id="saveP">Guardar pagos</button></div>`;
  },
  negocio() {
    const n = cfg.negocio;
    return `<h2>Datos del negocio</h2><p class="muted">Se usan en los botones de WhatsApp, el pie de página y la zona de cobertura.</p>
    <div class="formgrid">
      <div class="field"><label for="n-wa">WhatsApp (solo números, con 56)</label><input id="n-wa" inputmode="numeric" value="${esc(n.whatsapp)}"></div>
      <div class="field"><label for="n-tel">Teléfono visible</label><input id="n-tel" value="${esc(n.telefonoVisible)}"></div>
      <div class="field full"><label for="n-hor">Horario</label><input id="n-hor" value="${esc(n.horario)}"></div>
      <div class="field"><label for="n-ig">Instagram llaves</label><input id="n-ig" type="url" value="${esc(n.instagram)}"></div>
      <div class="field"><label for="n-ig2">Instagram scanner</label><input id="n-ig2" type="url" value="${esc(n.instagramScanner)}"></div>
      <div class="field full"><label for="n-com">Sectores atendidos (separados por coma)</label><textarea id="n-com">${esc(n.comunas.join(', '))}</textarea></div>
      <div class="field"><label for="n-pin">Nuevo PIN del panel</label><input id="n-pin" type="password" placeholder="Dejar vacío para mantener"></div>
    </div><div class="bar"><button class="btn btn-accent" id="saveN">Guardar datos</button></div>`;
  },
  publicar() {
    const json = JSON.stringify(cfg, null, 2);
    return `<h2>Publicar cambios para todos</h2>
    <p class="muted">Los cambios del panel se ven en este navegador al instante. Para que los vean todos los clientes, copia esta configuración y reemplaza el contenido de <b>config.js</b> en GitHub (o pídeselo a Undersoftware).</p>
    <textarea id="json" style="min-height:320px;font:13px/1.5 ui-monospace,monospace">window.LC_DEFAULT_CONFIG = ${esc(json)};</textarea>
    <div class="bar"><button class="btn btn-accent" id="copy">Copiar configuración</button><button class="btn btn-ghost" id="dl">Descargar config.js</button><button class="btn btn-ghost" id="reset">Volver a la configuración publicada</button></div>`;
  }
};

function table(rows, editable) {
  if (!rows.length) return `<div class="empty">Aún no hay solicitudes. Prueba cotizar o pagar desde el sitio.</div>`;
  return `<table class="stack"><thead><tr><th>Código</th><th>Fecha</th><th>Tipo</th><th>Servicio</th><th>Cliente / vehículo</th><th>Método</th><th>Monto</th><th>Estado</th></tr></thead><tbody>
  ${rows.map(o => `<tr><td><b>${esc(o.id)}</b></td><td>${esc(new Date(o.fecha).toLocaleString('es-CL', { dateStyle: 'short', timeStyle: 'short' }))}</td><td>${esc(o.tipo)}</td><td>${esc(o.servicio)}</td>
    <td>${esc([o.cliente, o.fono, o.vehiculo, o.comuna].filter(Boolean).join(' · '))}</td><td>${esc(o.metodo)}</td><td class="num">${esc(clp(o.monto))}</td>
    <td>${editable ? `<select data-o="${esc(o.id)}">${ESTADOS.map(s => `<option ${s === o.estado ? 'selected' : ''}>${s}</option>`).join('')}</select>` : esc(o.estado)}</td></tr>`).join('')}
  </tbody></table>`;
}

function render(tab) {
  const v = $('#view'); v.innerHTML = views[tab](); v.focus?.();
  if (tab === 'pedidos') {
    $$('[data-o]').forEach(s => s.onchange = () => { const all = store.get('lc_orders', []); const o = all.find(x => x.id === s.dataset.o); if (o) { o.estado = s.value; store.set('lc_orders', all); toast('Estado actualizado'); } });
    const c = $('#clear'); if (c) c.onclick = () => { if (c.dataset.sure) { store.del('lc_orders'); render('pedidos'); toast('Historial borrado'); } else { c.dataset.sure = 1; c.textContent = '¿Seguro? Toca de nuevo para borrar'; } };
  }
  if (tab === 'servicios') $('#saveS').onclick = () => {
    $$('[data-s]').forEach(i => { const s = cfg.servicios[i.dataset.s], k = i.dataset.k;
      if (k === 'visible') s.visible = i.checked; else if (k === 'nombre') s.nombre = i.value.trim() || s.nombre;
      else { const n = parseInt(i.value.replace(/\D/g, ''), 10); s[k] = isNaN(n) ? null : n; } });
    save();
  };
  if (tab === 'pagos') $('#saveP').onclick = () => {
    const p = cfg.pagos; p.modoDemo = $('#demo').checked; p.proveedor = $('#prov').value;
    p.links = { wallet: $('#l-wallet').value.trim(), tarjeta: $('#l-tarjeta').value.trim(), mercadopago: $('#l-mp').value.trim() };
    ['titular', 'rut', 'banco', 'tipo', 'numero', 'email'].forEach(k => p.transferencia[k] = $('#t-' + k).value.trim());
    save();
  };
  if (tab === 'negocio') $('#saveN').onclick = () => {
    const n = cfg.negocio; n.whatsapp = $('#n-wa').value.replace(/\D/g, '') || n.whatsapp; n.telefonoVisible = $('#n-tel').value.trim();
    n.horario = $('#n-hor').value.trim(); n.instagram = $('#n-ig').value.trim(); n.instagramScanner = $('#n-ig2').value.trim();
    n.comunas = $('#n-com').value.split(',').map(x => x.trim()).filter(Boolean);
    if ($('#n-pin').value) cfg.admin.pin = $('#n-pin').value;
    save();
  };
  if (tab === 'publicar') {
    const txt = () => $('#json').value;
    $('#copy').onclick = () => navigator.clipboard?.writeText(txt()).then(() => toast('Configuración copiada'), () => { $('#json').select(); toast('Selecciona y copia el texto'); });
    $('#dl').onclick = () => { try { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([txt()], { type: 'text/javascript' })); a.download = 'config.js'; a.click(); } catch (e) { toast('Descarga no disponible aquí; usa Copiar'); } };
    $('#reset').onclick = () => { store.del('lc_config'); cfg = merge(window.LC_DEFAULT_CONFIG, {}); render('publicar'); toast('Configuración restablecida'); };
  }
}
show();
}

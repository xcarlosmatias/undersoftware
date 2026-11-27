/* Configuración por defecto de Llaves Charli.
   El panel /admin.html guarda cambios en este navegador y permite exportarlos
   como JSON para pegarlos aquí y publicarlos para todos los visitantes. */
window.LC_DEFAULT_CONFIG = {
  negocio: {
    nombre: "Llaves Charli",
    whatsapp: "56964945901",
    telefonoVisible: "+56 9 6494 5901",
    ciudad: "Paine",
    region: "Región Metropolitana",
    horario: "Lunes a sábado · coordina tu visita por WhatsApp",
    instagram: "https://www.instagram.com/lasllavesdecharli/",
    instagramScanner: "https://www.instagram.com/garagecharli/",
    comunas: ["Paine", "Hospital", "Champa", "Huelquén", "Pintué", "Aculeo", "Linderos", "Buin", "Alto Jahuel", "Maipo", "Angostura", "Mostazal", "San Bernardo", "Calera de Tango"]
  },
  servicios: [
    { id: "duplicado", nombre: "Duplicado de llave con chip", precio: null, abono: 10000, visible: true, linkPago: "https://www.flow.cl/btn.php?token=gd02e996f9696f7c03a33bac6789c1d0f49cc9b3" },
    { id: "perdida", nombre: "Llave perdida: fabricación y programación", precio: null, abono: 15000, visible: true, linkPago: "https://www.flow.cl/btn.php?token=gd02e996f9696f7c03a33bac6789c1d0f49cc9b3" },
    { id: "control", nombre: "Control remoto y llave navaja", precio: null, abono: 10000, visible: true, linkPago: "https://www.flow.cl/btn.php?token=gd02e996f9696f7c03a33bac6789c1d0f49cc9b3" },
    { id: "chapa", nombre: "Reparación de chapa de encendido", precio: null, abono: 10000, visible: true, linkPago: "https://www.flow.cl/btn.php?token=gd02e996f9696f7c03a33bac6789c1d0f49cc9b3" },
    { id: "apertura", nombre: "Apertura de vehículo", precio: null, abono: 10000, visible: true, linkPago: "https://www.flow.cl/btn.php?token=gd02e996f9696f7c03a33bac6789c1d0f49cc9b3" },
    { id: "scanner", nombre: "Scanner automotriz profesional", precio: 18000, abono: 18000, visible: true, linkPago: "https://www.flow.cl/btn.php?token=gd02e996f9696f7c03a33bac6789c1d0f49cc9b3" }
  ],
  pagos: {
    modoDemo: false,
    proveedor: "Flow",
    flowPay: true,    // Apple Pay / Google Pay (Flow Pay). Activar en Flow > Medios de pago
    transferencia: {
      banco: "Banco (completar en el panel)",
      tipo: "Cuenta vista / corriente",
      numero: "000000000",
      rut: "00.000.000-0",
      titular: "Llaves Charli",
      email: ""
    }
  },
  admin: { pin: "charli2026" }
};

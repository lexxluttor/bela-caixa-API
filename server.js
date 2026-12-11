import express from "express";
import cors from "cors";
import fs from "fs";
import fsp from "fs/promises";
import path from "path";
import crypto from "crypto";
import https from "https";
import forge from "node-forge";
import { SignedXml } from "xml-crypto";
import { DOMParser } from "xmldom";
import libxmljs from "libxmljs2";
import { criarServicoCancelamento } from "./services/cancelamento.js";
import { registrarConferenciaFiscal } from "./services/conferencia-fiscal.js";
import { registrarXmlContabilidade } from "./services/xml-contabilidade.js";
import { registrarInutilizacaoFiscal } from "./services/inutilizacao.js";

const app = express();
app.use(cors());
app.use(express.json({ limit: "2mb" }));

const PORT = process.env.PORT ? Number(process.env.PORT) : 10000;
const BASE_URL = process.env.BASE_URL || "https://bela-caixa-api.onrender.com";
const LOGO_URL = process.env.LOGO_URL || "";
const API_BELA_SHEETS = process.env.API_BELA_SHEETS || "";
const BELA_ADMIN_TOKEN = String(process.env.BELA_ADMIN_TOKEN || "").trim();
let consultarSituacaoFiscalOficial = null;

const DATA_DIR = path.resolve("./storage");
const NOTAS_DIR = path.join(DATA_DIR, "notas");

// ================= VALIDAÇÃO XSD NFC-e =================
const SCHEMAS_NFE_DIR = path.resolve("./schemas/nfe");
let schemaNfeCache = null;
let schemaNfePathCache = "";

function localizarSchemaNfePrincipal() {
  if (!fs.existsSync(SCHEMAS_NFE_DIR)) {
    throw new Error(`Pasta de schemas não encontrada: ${SCHEMAS_NFE_DIR}`);
  }

  const encontrados = [];
  const percorrer = (dir) => {
    for (const nome of fs.readdirSync(dir)) {
      const caminho = path.join(dir, nome);
      const stat = fs.statSync(caminho);
      if (stat.isDirectory()) percorrer(caminho);
      else if (nome.toLowerCase().endsWith(".xsd")) encontrados.push(caminho);
    }
  };
  percorrer(SCHEMAS_NFE_DIR);

  const preferidos = [
    "nfe_v4.00.xsd",
    "nfe_v4.0.xsd",
    "nfe.xsd"
  ];

  for (const preferido of preferidos) {
    const achado = encontrados.find(p => path.basename(p).toLowerCase() === preferido.toLowerCase());
    if (achado) return achado;
  }

  const candidato = encontrados.find(p => {
    const n = path.basename(p).toLowerCase();
    return n.startsWith("nfe_") && n.includes("4.00") && !n.includes("proc");
  });

  if (candidato) return candidato;
  throw new Error(`Schema principal da NFe 4.00 não encontrado em ${SCHEMAS_NFE_DIR}`);
}

function carregarSchemaNfe() {
  if (schemaNfeCache) return schemaNfeCache;

  const schemaPath = localizarSchemaNfePrincipal();
  const schemaXml = fs.readFileSync(schemaPath, "utf8");
  schemaNfeCache = libxmljs.parseXml(schemaXml, {
    baseUrl: schemaPath,
    noblanks: true,
    nonet: true
  });
  schemaNfePathCache = schemaPath;
  console.log(`✔ schema XSD carregado: ${path.relative(process.cwd(), schemaPath)}`);
  return schemaNfeCache;
}

function formatarErrosXsd(erros = []) {
  return erros.slice(0, 12).map((erro, indice) => {
    const linha = erro.line || erro.lineNumber || "?";
    const coluna = erro.column || erro.columnNumber || "?";
    const mensagem = String(erro.message || erro).replace(/\s+/g, " ").trim();
    return `${indice + 1}. linha ${linha}, coluna ${coluna}: ${mensagem}`;
  });
}

function validarXmlNfeContraXsd(xml) {
  try {
    const schema = carregarSchemaNfe();
    const documento = libxmljs.parseXml(String(xml || ""), { noblanks: true, nonet: true });
    const valido = documento.validate(schema);
    const erros = valido ? [] : formatarErrosXsd(documento.validationErrors || []);

    if (valido) {
      console.log(`✔ XML válido no XSD: ${path.basename(schemaNfePathCache)}`);
    } else {
      console.error("❌ XML inválido no XSD:");
      erros.forEach(e => console.error(`   ${e}`));
    }

    return { valido, erros, schema: schemaNfePathCache };
  } catch (erro) {
    const mensagem = `Falha ao executar validação XSD: ${erro.message}`;
    console.error(`❌ ${mensagem}`);
    return { valido: false, erros: [mensagem], schema: schemaNfePathCache };
  }
}

// ================= CERTIFICADO =================

const CERT_PATH = "/etc/secrets/certificado.pfx";
const CERT_PASSWORD = process.env.CERT_PASSWORD || process.env.CERTIFICADO_SENHA || "";
const CERTIFICADO_BASE64 = process.env.CERTIFICADO_BASE64 || "";

let certificado = null;
let certificadoFiscal = null;

function limparBase64Certificado(valor) {
  return String(valor || "")
    .replace(/-----BEGIN PKCS12-----/g, "")
    .replace(/-----END PKCS12-----/g, "")
    .replace(/-----BEGIN CERTIFICATE-----/g, "")
    .replace(/-----END CERTIFICATE-----/g, "")
    .replace(/\s+/g, "")
    .trim();
}

function pareceBase64Texto(buffer) {
  const texto = buffer.toString("utf8").trim();
  if (!texto) return false;
  if (texto.includes("-----BEGIN")) return true;
  return /^[A-Za-z0-9+/=\r\n\s]+$/.test(texto) && texto.length > 100;
}

function carregarBufferCertificado() {
  if (CERTIFICADO_BASE64) {
    const limpo = limparBase64Certificado(CERTIFICADO_BASE64);
    return Buffer.from(limpo, "base64");
  }

  const arquivo = fs.readFileSync(CERT_PATH);

  if (pareceBase64Texto(arquivo)) {
    const limpo = limparBase64Certificado(arquivo.toString("utf8"));
    return Buffer.from(limpo, "base64");
  }

  return arquivo;
}

try {
  certificado = carregarBufferCertificado();
  console.log("✔ certificado carregado");
} catch {
  console.log("⚠ certificado não encontrado");
}

function carregarCertificadoFiscal() {
  if (certificadoFiscal) return certificadoFiscal;

  if (!certificado) {
    throw new Error("Certificado A1 não encontrado. Configure /etc/secrets/certificado.pfx ou CERTIFICADO_BASE64.");
  }

  if (!CERT_PASSWORD) {
    throw new Error("Senha do certificado não configurada. Use CERT_PASSWORD ou CERTIFICADO_SENHA.");
  }

  try {
    const pfxBuffer = Buffer.from(certificado);
    const derBuffer = forge.util.createBuffer(pfxBuffer.toString("binary"));

    // strict=false evita o erro "Unparsed DER bytes remain after ASN.1 parsing"
    // em alguns PFX exportados no Windows/certificadoras brasileiras.
    const p12Asn1 = forge.asn1.fromDer(derBuffer, false);

    let p12;
    try {
      p12 = forge.pkcs12.pkcs12FromAsn1(p12Asn1, false, CERT_PASSWORD);
    } catch {
      p12 = forge.pkcs12.pkcs12FromAsn1(p12Asn1, CERT_PASSWORD);
    }

    let privateKey = null;
    let certificate = null;

    const shroudedKeyBags =
      p12.getBags({
        bagType: forge.pki.oids.pkcs8ShroudedKeyBag
      })[forge.pki.oids.pkcs8ShroudedKeyBag] || [];

    if (shroudedKeyBags.length) {
      privateKey = shroudedKeyBags[0].key;
    }

    if (!privateKey) {
      const keyBags =
        p12.getBags({
          bagType: forge.pki.oids.keyBag
        })[forge.pki.oids.keyBag] || [];

      if (keyBags.length) {
        privateKey = keyBags[0].key;
      }
    }

    const certBags =
      p12.getBags({
        bagType: forge.pki.oids.certBag
      })[forge.pki.oids.certBag] || [];

    if (certBags.length) {
      certificate = certBags[0].cert;
    }

    if (!privateKey || !certificate) {
      throw new Error("Falha ao extrair chave privada/certificado do PFX. Verifique se o certificado é A1 e se a senha está correta.");
    }

    const privateKeyPem = forge.pki.privateKeyToPem(privateKey);
    const certificatePem = forge.pki.certificateToPem(certificate);

    const certificateClean = certificatePem
      .replace(/-----BEGIN CERTIFICATE-----/g, "")
      .replace(/-----END CERTIFICATE-----/g, "")
      .replace(/\r?\n|\r/g, "");

    certificadoFiscal = {
      privateKeyPem,
      certificatePem,
      certificateClean
    };

    console.log("✔ certificado fiscal preparado");
    return certificadoFiscal;

  } catch (err) {
    console.error("ERRO CERTIFICADO:", err);
    throw err;
  }
}

// ================= EMPRESA =================

const EMPRESA = {
  razao_social: "APARECIDA DE JESUS MIRANDA",
  nome_fantasia: "BELA MODAS",
  cnpj: "19225338000170",
  ie: "0022589640048",
  crt: "1",
  regime: "Simples Nacional",
  logradouro: "AVENIDA MEXICO",
  numero: "87",
  bairro: "PETROVALE",
  cidade: "BETIM",
  uf: "MG",
  cep: "32668052",
  fone: "31997337304",
  pais: "BRASIL"
};

const SEFAZ_AMBIENTE = String(process.env.SEFAZ_AMBIENTE || "2").trim();
if (!["1", "2"].includes(SEFAZ_AMBIENTE)) {
  throw new Error("SEFAZ_AMBIENTE inválido. Use 1 para produção ou 2 para homologação.");
}

const SEFAZ_ENDPOINTS_MG = {
  "1": {
    autorizacao: "https://nfce.fazenda.mg.gov.br/nfce/services/NFeAutorizacao4",
    evento: "https://nfce.fazenda.mg.gov.br/nfce/services/NFeRecepcaoEvento4",
    consulta: "https://nfce.fazenda.mg.gov.br/nfce/services/NFeConsultaProtocolo4",
    status: "https://nfce.fazenda.mg.gov.br/nfce/services/NFeStatusServico4",
    inutilizacao: "https://nfce.fazenda.mg.gov.br/nfce/services/NFeInutilizacao4",
    portal: "https://portalsped.fazenda.mg.gov.br/portalnfce"
  },
  "2": {
    autorizacao: "https://hnfce.fazenda.mg.gov.br/nfce/services/NFeAutorizacao4",
    evento: "https://hnfce.fazenda.mg.gov.br/nfce/services/NFeRecepcaoEvento4",
    consulta: "https://hnfce.fazenda.mg.gov.br/nfce/services/NFeConsultaProtocolo4",
    status: "https://hnfce.fazenda.mg.gov.br/nfce/services/NFeStatusServico4",
    inutilizacao: "https://hnfce.fazenda.mg.gov.br/nfce/services/NFeInutilizacao4",
    portal: "https://hportalsped.fazenda.mg.gov.br/portalnfce"
  }
};

const ENDPOINTS_AMBIENTE = SEFAZ_ENDPOINTS_MG[SEFAZ_AMBIENTE];

const NFCE_CONFIG = {
  cUF: "31",
  cMunFG: "3106705",
  modelo: "65",
  seriePadrao: 1,
  tpAmb: SEFAZ_AMBIENTE, // 1=produção, 2=homologação
  tpEmis: "1", // 1=normal
  tpImp: "4", // DANFE NFC-e
  finNFe: "1",
  indFinal: "1",
  indPres: "1",
  procEmi: "0",
  verProc: "Bela Caixa 1.0",
  urlConsulta: ENDPOINTS_AMBIENTE.portal
};

// Para NFC-e real, informe no Render:
 // CSC_ID=000001
 // CSC_TOKEN=token_csc_fornecido_pela_sefaz_mg
 // Em homologação, sem CSC configurado, a API gera QR Code técnico de teste.
const SEFAZ_CONFIG = {
  habilitada: String(process.env.SEFAZ_HABILITADA || "false").toLowerCase() === "true",
  uf: process.env.SEFAZ_UF || "MG",
  ambiente: SEFAZ_AMBIENTE,
  versao: "4.00",
  idLotePrefixo: process.env.SEFAZ_ID_LOTE_PREFIXO || "1",
  autorizacaoUrl: process.env.SEFAZ_NFCE_AUTORIZACAO_URL || ENDPOINTS_AMBIENTE.autorizacao,
  eventoUrl: process.env.SEFAZ_NFCE_EVENTO_URL || ENDPOINTS_AMBIENTE.evento,
  consultaUrl: process.env.SEFAZ_NFCE_CONSULTA_URL || ENDPOINTS_AMBIENTE.consulta,
  statusUrl: process.env.SEFAZ_NFCE_STATUS_URL || ENDPOINTS_AMBIENTE.status,
  inutilizacaoUrl: process.env.SEFAZ_NFCE_INUTILIZACAO_URL || ENDPOINTS_AMBIENTE.inutilizacao,
  timeoutMs: Number(process.env.SEFAZ_TIMEOUT_MS || 30000)
};

// Enquanto SEFAZ_HABILITADA=false, o servidor NÃO transmite nota.
// Quando você liberar NFC-e na SEFAZ/MG, configuramos:
// SEFAZ_HABILITADA=true
// SEFAZ_NFCE_AUTORIZACAO_URL=endpoint homologação/produção correto

const CSC_CONFIG = {
  id: process.env.CSC_ID || "",
  token: process.env.CSC_TOKEN || ""
};

let sequencial = 1;
let filaReservaNumeroNfce = Promise.resolve();

// ================= MONITORAMENTO AUTOMÁTICO SEFAZ =================
// Uma transmissão que começou e perdeu a resposta NÃO pode liberar nem
// reutilizar o número. A nota fica persistida como incerta e este monitor
// consulta a chave automaticamente até existir um resultado fiscal conclusivo.
const SEFAZ_CONSULTA_INTERVAL_MS = Math.max(5000, Number(process.env.SEFAZ_CONSULTA_INTERVAL_MS || 15000));
const monitoramentosNfceSefaz = new Map();

async function comTravaLocalNumeroNfce(fn) {
  const anterior = filaReservaNumeroNfce;
  let liberar;
  filaReservaNumeroNfce = new Promise(resolve => { liberar = resolve; });

  await anterior;
  try {
    return await fn();
  } finally {
    liberar();
  }
}

// ================= AUXILIARES =================

function somenteDigitos(v = "") {
  return String(v || "").replace(/\D+/g, "");
}

function dinheiro(v) {
  return Number(v || 0).toFixed(2);
}

function moeda(v) {
  return Number(v || 0).toLocaleString("pt-BR", {
    minimumFractionDigits: 2,
    maximumFractionDigits: 2
  });
}

function dataMesRef(iso) {
  const d = new Date(iso || Date.now());
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}`;
}

function dataDiaRef(iso) {
  return String(iso || new Date().toISOString()).substring(0, 10);
}

function agoraBR() {
  return new Intl.DateTimeFormat("pt-BR", {
    dateStyle: "short",
    timeStyle: "medium",
    timeZone: "America/Sao_Paulo"
  }).format(new Date());
}

function formatarCNPJ(cnpj) {
  const d = somenteDigitos(cnpj);
  if (d.length !== 14) return cnpj || "";
  return d.replace(/^(\d{2})(\d{3})(\d{3})(\d{4})(\d{2})$/, "$1.$2.$3/$4-$5");
}

function formatarCEP(cep) {
  const d = somenteDigitos(cep);
  if (d.length !== 8) return cep || "";
  return d.replace(/^(\d{5})(\d{3})$/, "$1-$2");
}

function formatarTelefone(fone) {
  const d = somenteDigitos(fone);
  if (d.length === 11) return d.replace(/^(\d{2})(\d{5})(\d{4})$/, "($1) $2-$3");
  if (d.length === 10) return d.replace(/^(\d{2})(\d{4})(\d{4})$/, "($1) $2-$3");
  return fone || "";
}

function esc(s = "") {
  return String(s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function toNumber(v, padrao = 0) {
  const n = Number(v);
  return Number.isFinite(n) ? n : padrao;
}

function montarUrlAppsScript(action, params = {}) {
  if (!API_BELA_SHEETS) return "";
  const url = new URL(API_BELA_SHEETS);
  url.searchParams.set("action", action);
  Object.entries(params).forEach(([k, v]) => {
    if (v !== undefined && v !== null && v !== "") {
      url.searchParams.set(k, String(v));
    }
  });
  return url.toString();
}

async function fetchJson(url, options = {}) {
  const resp = await fetch(url, options);
  const text = await resp.text();

  let data = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    throw new Error("Resposta inválida do Apps Script");
  }

  if (!resp.ok || data.ok === false) {
    throw new Error(data.error || `Falha HTTP ${resp.status}`);
  }

  return data;
}

function pad2(v) {
  return String(v).padStart(2, "0");
}


function padLeft(v, tamanho) {
  return String(v || "").padStart(tamanho, "0");
}

function somenteNumerosValor(v, tamanho) {
  return padLeft(somenteDigitos(v), tamanho).slice(-tamanho);
}

function calcularModulo11Chave(chave43) {
  const pesos = [2, 3, 4, 5, 6, 7, 8, 9];
  let soma = 0;
  let pesoIndex = 0;

  for (let i = chave43.length - 1; i >= 0; i--) {
    soma += Number(chave43[i]) * pesos[pesoIndex];
    pesoIndex = (pesoIndex + 1) % pesos.length;
  }

  const resto = soma % 11;
  const dv = 11 - resto;

  return dv === 10 || dv === 11 ? 0 : dv;
}

function gerarCodigoNumerico(numero, vendaId) {
  const base = somenteDigitos(String(vendaId || "")) || String(numero || Date.now());
  const combinado = String(base + Date.now()).slice(-8);
  return padLeft(combinado, 8);
}

function gerarChaveAcesso({ dataEmissaoIso, numero, serie, cNF }) {
  const d = new Date(dataEmissaoIso || Date.now());
  const ano = String(d.getFullYear()).slice(-2);
  const mes = pad2(d.getMonth() + 1);

  const chave43 =
    NFCE_CONFIG.cUF +
    ano +
    mes +
    somenteNumerosValor(EMPRESA.cnpj, 14) +
    NFCE_CONFIG.modelo +
    padLeft(serie, 3) +
    padLeft(numero, 9) +
    NFCE_CONFIG.tpEmis +
    padLeft(cNF, 8);

  return chave43 + calcularModulo11Chave(chave43);
}

function formatarDhEmi(iso) {
  const d = new Date(iso || Date.now());

  const partes = new Intl.DateTimeFormat("sv-SE", {
    timeZone: "America/Sao_Paulo",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false
  }).format(d).replace(" ", "T");

  return partes + "-03:00";
}

function gtinValido(v) {
  const gtin = somenteDigitos(v || "");

  // GTIN aceitos no leiaute fiscal: GTIN-8, GTIN-12, GTIN-13 e GTIN-14.
  if (![8, 12, 13, 14].includes(gtin.length)) return false;

  const corpo = gtin.slice(0, -1);
  const digitoInformado = Number(gtin.slice(-1));

  let soma = 0;
  let peso = 3;

  // Cálculo GS1 da direita para a esquerda, alternando pesos 3 e 1.
  for (let i = corpo.length - 1; i >= 0; i--) {
    soma += Number(corpo[i]) * peso;
    peso = peso === 3 ? 1 : 3;
  }

  const digitoCalculado = (10 - (soma % 10)) % 10;
  return digitoCalculado === digitoInformado;
}

function tagEAN(v) {
  const valorOriginal = String(v || "").trim().toUpperCase();

  if (!valorOriginal || valorOriginal === "SEM GTIN") {
    return "SEM GTIN";
  }

  const ean = somenteDigitos(valorOriginal);
  return gtinValido(ean) ? ean : "SEM GTIN";
}

function quantidadeFiscal(v) {
  return Number(v || 0).toFixed(4);
}

function valorUnitarioFiscal(v) {
  return Number(v || 0).toFixed(10);
}

function calcularTotaisFiscais(nota) {
  const itens = nota.itens || [];

  const vProd = itens.reduce((s, i) => s + Number(i.valorTotal || 0), 0);
  const vDesc = Number(nota.desconto || 0);
  const vPIS = itens.reduce((s, i) => s + Number(i.valorPIS || 0), 0);
  const vCOFINS = itens.reduce((s, i) => s + Number(i.valorCOFINS || 0), 0);
  const vTotTrib = itens.reduce((s, i) => s + Number(i.vTotTrib || 0), 0);

  return {
    vBC: 0,
    vICMS: 0,
    vICMSDeson: 0,
    vFCP: 0,
    vBCST: 0,
    vST: 0,
    vFCPST: 0,
    vFCPSTRet: 0,
    vProd,
    vFrete: 0,
    vSeg: 0,
    vDesc,
    vII: 0,
    vIPI: 0,
    vIPIDevol: 0,
    vPIS,
    vCOFINS,
    vOutro: 0,
    vNF: Number(nota.total || (vProd - vDesc)),
    vTotTrib
  };
}



function sha1Hex(valor) {
  // O tipo qrCode do XSD aceita o hash em hexadecimal maiúsculo.
  return crypto
    .createHash("sha1")
    .update(String(valor), "utf8")
    .digest("hex")
    .toUpperCase();
}

function normalizarIdCsc(valor) {
  const digitos = somenteDigitos(valor || "");
  if (!digitos) return "";
  if (digitos.length > 6) {
    throw new Error("CSC_ID inválido: informe no máximo 6 dígitos.");
  }
  return digitos.padStart(6, "0");
}

function obterUrlConsultaNfce() {
  const tpAmb = String(NFCE_CONFIG.tpAmb || "2");

  return tpAmb === "2"
    ? "https://hportalsped.fazenda.mg.gov.br/portalnfce"
    : "https://portalsped.fazenda.mg.gov.br/portalnfce";
}

function obterUrlQrCodeNfce() {
  // Em Minas Gerais, o endpoint do QR Code é o mesmo
  // nos ambientes de produção e homologação.
  return "https://portalsped.fazenda.mg.gov.br/portalnfce/sistema/qrcode.xhtml";
}

function gerarUrlQRCodeNfce(nota) {
  const chave = somenteDigitos(nota.chaveAcesso || nota.chave || "");
  const versaoQrCode = "3";
  const tpAmb = String(
    (typeof NFCE_CONFIG !== "undefined" && NFCE_CONFIG.tpAmb)
      ? NFCE_CONFIG.tpAmb
      : "2"
  );
  const urlQrCode = obterUrlQrCodeNfce();

  if (chave.length !== 44) {
    throw new Error(`Chave de acesso inválida para QR Code: esperado 44 dígitos, recebido ${chave.length}.`);
  }

  if (!/^[12]$/.test(tpAmb)) {
    throw new Error(`tpAmb inválido para QR Code: ${tpAmb}. Esperado 1 ou 2.`);
  }

  // QR Code 3.0 em emissão normal/online:
  // chave de acesso | versão 3 | ambiente.
  const parametros = `${chave}|${versaoQrCode}|${tpAmb}`;

  console.log(`✔ QR Code NFC-e v3 preparado | ambiente ${tpAmb}.`);
  return `${urlQrCode}?p=${parametros}`;
}

function gerarImagemQRCodeUrl(conteudo) {
  return "https://api.qrserver.com/v1/create-qr-code/?size=180x180&data=" + encodeURIComponent(conteudo || "");
}

function textoHomologacao() {
  return String(NFCE_CONFIG.tpAmb) === "2"
    ? "EMITIDA EM AMBIENTE DE HOMOLOGACAO - SEM VALOR FISCAL"
    : "";
}


function obterIdInfNFe(xml) {
  const doc = new DOMParser().parseFromString(xml, "text/xml");
  const infNFe = doc.getElementsByTagName("infNFe")[0];

  if (!infNFe) {
    throw new Error("Tag infNFe não encontrada para assinatura");
  }

  const id = infNFe.getAttribute("Id");
  if (!id) {
    throw new Error("Atributo Id da infNFe não encontrado");
  }

  return id;
}

function compactarXmlAntesDaAssinatura(xml) {
  const original = String(xml || "");

  // Remove somente espaços, tabs e quebras de linha existentes ENTRE tags.
  // Conteúdos de campos, CDATA do QR Code e valores de atributos são preservados.
  const compacto = original
    .replace(/>\s+</g, "><")
    .trim();

  console.log("✔ XML preparado para assinatura.");

  return compacto;
}

function assinarXmlNFe(xml) {
  const cert = carregarCertificadoFiscal();
  const xmlCompacto = compactarXmlAntesDaAssinatura(xml);
  const id = obterIdInfNFe(xmlCompacto);

  const sig = new SignedXml({
    privateKey: cert.privateKeyPem,
    publicCert: cert.certificatePem,
    canonicalizationAlgorithm: "http://www.w3.org/TR/2001/REC-xml-c14n-20010315",
    signatureAlgorithm: "http://www.w3.org/2000/09/xmldsig#rsa-sha1"
  });

  sig.addReference({
    xpath: "//*[local-name(.)='infNFe']",
    uri: "#" + id,
    transforms: [
      "http://www.w3.org/2000/09/xmldsig#enveloped-signature",
      "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
    ],
    digestAlgorithm: "http://www.w3.org/2000/09/xmldsig#sha1"
  });

  sig.keyInfoProvider = {
    getKeyInfo() {
      return `<X509Data><X509Certificate>${cert.certificateClean}</X509Certificate></X509Data>`;
    }
  };

  sig.computeSignature(xmlCompacto, {
    location: {
      reference: "//*[local-name(.)='NFe']",
      action: "append"
    }
  });

  return sig.getSignedXml();
}

function tentarAssinarXmlNFe(xml) {
  try {
    return {
      xml: assinarXmlNFe(xml),
      assinado: true,
      erro: null
    };
  } catch (e) {
    console.error("⚠ falha ao assinar XML:", e.message);
    return {
      xml,
      assinado: false,
      erro: e.message
    };
  }
}

// ================= UTILITÁRIOS =================

function normalizarMes(ano, mes) {
  const a = Number(ano);
  const m = Number(mes);
  if (!Number.isInteger(a) || !Number.isInteger(m) || m < 1 || m > 12) {
    return "";
  }
  return `${a}-${pad2(m)}`;
}


// ================= SANEAMENTO FISCAL AUTOMÁTICO =================
//
// Regra importante:
// - NCM válido vindo de XML de entrada ou cadastro manual é PRESERVADO.
// - Se não houver origem marcada, NCM válido também é preservado.
// - O sistema só preenche automaticamente se estiver vazio, inválido, 00000000,
//   ou se a origem fiscal estiver marcada como "automatico".

function ncmValidoFiscal(ncm) {
  const limpo = String(ncm || "").replace(/\D+/g, "");
  return limpo.length === 8 && limpo !== "00000000";
}

function normalizarTextoFiscal(v) {
  return String(v || "")
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .trim();
}

function obterTextoProdutoFiscal(item = {}) {
  return normalizarTextoFiscal([
    item.descricao,
    item.nome,
    item.desc,
    item.cat,
    item.categoria,
    item.grupo,
    item.subcat,
    item.subcategoria,
    item.tipo,
    item.departamento
  ].join(" "));
}

function ncmPorCategoriaOuDescricao(item = {}) {
  const texto = obterTextoProdutoFiscal(item);

  // Calçados
  if (texto.includes("sandalia infantil") || texto.includes("sandalia")) return "64022000";
  if (texto.includes("chinelo infantil") || texto.includes("chinelo")) return "64022000";
  if (texto.includes("tenis infantil") || texto.includes("tenis masculino") || texto.includes("tenis feminino") || texto.includes("tenis")) return "64041100";
  if (texto.includes("sapatilha")) return "64029990";
  if (texto.includes("sapato")) return "64039990";
  if (texto.includes("bota")) return "64039990";
  if (texto.includes("calcado") || texto.includes("calcados")) return "64029990";

  // Bolsas e acessórios
  if (texto.includes("mochila")) return "42029200";
  if (texto.includes("bolsa")) return "42029200";
  if (texto.includes("carteira")) return "42023200";
  if (texto.includes("cinto")) return "42033000";
  if (texto.includes("bone")) return "65050090";

  // Peças íntimas e meias
  if (texto.includes("cueca")) return "61071100";
  if (texto.includes("calcinha")) return "61082200";
  if (texto.includes("sutia") || texto.includes("top")) return "62121000";
  if (texto.includes("meia")) return "61159600";

  // Moletom
  if (texto.includes("conjunto") && texto.includes("moletom")) return "61102000";
  if (texto.includes("blusa") && texto.includes("moletom")) return "61102000";
  if ((texto.includes("calca") || texto.includes("calça")) && texto.includes("moletom")) return "61046200";
  if (texto.includes("moletom")) return "61102000";

  // Conjuntos
  if (texto.includes("conjunto") && texto.includes("masculino")) return "61032300";
  if (texto.includes("conjunto") && texto.includes("feminino")) return "61042300";
  if (texto.includes("conjunto") && texto.includes("infantil")) return "61042300";
  if (texto.includes("conjunto")) return "61042300";

  // Roupas principais
  if (texto.includes("vestido")) return "62044300";
  if (texto.includes("jaqueta")) return "62029300";
  if (texto.includes("camiseta") || texto.includes("camisa") || texto.includes("blusa") || texto.includes("regata")) return "61091000";
  if (texto.includes("jeans") && (texto.includes("masculino") || texto.includes("homem"))) return "62034200";
  if (texto.includes("jeans")) return "62046200";
  if (texto.includes("calca") || texto.includes("calça")) return "62046200";
  if (texto.includes("bermuda") || texto.includes("short")) return "62046200";
  if (texto.includes("saia")) return "62045300";
  if (texto.includes("pijama")) return "61083100";

  return "00000000";
}

function resolverNcmFiscal(item = {}) {
  const ncmAtual = String(item.ncm || item.NCM || "").replace(/\D+/g, "");
  const origemNcm = String(
    item.ncm_origem ||
    item.origem_ncm ||
    item.origemFiscal ||
    item.origem_fiscal ||
    ""
  ).trim().toLowerCase();

  const automatico = ncmPorCategoriaOuDescricao(item);
  const automaticoValido = ncmValidoFiscal(automatico);

  // Regra principal:
  // 1) Se veio de XML de entrada com NCM válido, PRESERVA sempre.
  // 2) Se foi marcado como manual com NCM válido, PRESERVA sempre.
  // 3) Se é automático, vazio, inválido ou produto antigo sem origem, pode corrigir.
  // Isso resolve produtos antigos com NCM errado, como "meias" com NCM de vestido.
  if (
    ncmValidoFiscal(ncmAtual) &&
    (origemNcm === "xml_entrada" || origemNcm === "xml")
  ) {
    return {
      ncm: ncmAtual,
      ncm_origem: "xml_entrada"
    };
  }

  if (
    ncmValidoFiscal(ncmAtual) &&
    origemNcm === "manual"
  ) {
    return {
      ncm: ncmAtual,
      ncm_origem: "manual"
    };
  }

  // Produto antigo sem origem marcada:
  // se a descrição/categoria indicar um NCM fiscal claro e diferente, atualiza.
  if (automaticoValido) {
    if (!ncmValidoFiscal(ncmAtual) || origemNcm === "automatico" || origemNcm === "" || origemNcm === "preservado") {
      return {
        ncm: automatico,
        ncm_origem: "automatico"
      };
    }
  }

  // Se não conseguiu resolver automaticamente, mantém o que existe se for válido.
  if (ncmValidoFiscal(ncmAtual)) {
    return {
      ncm: ncmAtual,
      ncm_origem: origemNcm || "preservado"
    };
  }

  return {
    ncm: "00000000",
    ncm_origem: "pendente"
  };
}

function resolverCampoFiscalPadrao(valor, padrao) {
  const s = String(valor ?? "").trim();
  return s || padrao;
}

function numeroFiscalPadrao(valor, padrao = 0) {
  const n = Number(String(valor ?? "").replace(",", "."));
  return Number.isFinite(n) ? n : padrao;
}

function cstPisCofinsPadrao(valor) {
  const s = String(valor ?? "").replace(/\D+/g, "");
  return s || "49";
}

function csosnPadrao(valor) {
  const s = String(valor ?? "").replace(/\D+/g, "");
  return s || "102";
}

function cfopPadrao(valor) {
  const s = String(valor ?? "").replace(/\D+/g, "");
  return s || "5102";
}

function origemMercadoriaPadrao(valor) {
  const s = String(valor ?? "").replace(/\D+/g, "");
  return s !== "" ? s : "0";
}

function unidadeFiscalPadrao(valor) {
  const s = String(valor ?? "").trim().toUpperCase();
  return s || "UN";
}

function indTotPadrao(valor) {
  const s = String(valor ?? "").replace(/\D+/g, "");
  return s === "0" ? "0" : "1";
}

function resolverFiscalProdutoCompleto(item = {}) {
  const ncmResolvido = resolverNcmFiscal(item);

  const qtd = numeroFiscalPadrao(item.qtd ?? item.quantidade ?? item.qty, 1);
  const valorUnitario = numeroFiscalPadrao(item.valorUnitario ?? item.preco ?? item.valor, 0);
  const valorTotal = numeroFiscalPadrao(item.valorTotal, qtd * valorUnitario);

  const unidade = unidadeFiscalPadrao(item.unidade);
  const unidadeTrib = unidadeFiscalPadrao(item.unidadeTrib || item.unidade_trib || item.unidade);

  const ean = tagEAN(item.ean || item.codigo_barras || item.codBarras || item.codigoDeBarras || "");
  const eanTrib = tagEAN(item.eanTrib || item.ean_trib || item.ean || item.codigo_barras || item.codBarras || item.codigoDeBarras || "");

  return {
    codigo: String(item.cod || item.codigo || item.ref || item.id || "PRODUTO"),
    ean,
    eanTrib,
    descricao: String(item.descricao || item.nome || item.desc || "PRODUTO"),
    ncm: ncmResolvido.ncm,
    ncm_origem: ncmResolvido.ncm_origem,

    cfop: cfopPadrao(item.cfop),
    csosn: csosnPadrao(item.csosn),
    origem: origemMercadoriaPadrao(item.origem),

    cest: String(item.cest || ""),
    unidade,
    unidadeTrib,
    quantidade: qtd,
    quantidadeTrib: numeroFiscalPadrao(item.quantidadeTrib ?? item.quantidade_trib, qtd),
    valorUnitario,
    valorUnitarioTrib: numeroFiscalPadrao(item.valorUnitarioTrib ?? item.valor_unitario_trib, valorUnitario),
    valorTotal,
    indTot: indTotPadrao(item.indTot),

    cst_pis: cstPisCofinsPadrao(item.cst_pis || item.cstPis),
    aliq_pis: numeroFiscalPadrao(item.aliq_pis ?? item.aliqPis, 0),
    base_pis: numeroFiscalPadrao(item.base_pis ?? item.vBCPIS ?? item.vbc_pis, 0),
    valorPIS: numeroFiscalPadrao(item.valorPIS ?? item.vPIS, 0),

    cst_cofins: cstPisCofinsPadrao(item.cst_cofins || item.cstCofins),
    aliq_cofins: numeroFiscalPadrao(item.aliq_cofins ?? item.aliqCofins, 0),
    base_cofins: numeroFiscalPadrao(item.base_cofins ?? item.vBCCOFINS ?? item.vbc_cofins, 0),
    valorCOFINS: numeroFiscalPadrao(item.valorCOFINS ?? item.vCOFINS, 0),

    vTotTrib: numeroFiscalPadrao(item.vTotTrib ?? item.valorTributos, 0),
    saneamento_fiscal: true
  };
}


// ================= FORMA DE PAGAMENTO FISCAL =================

function normalizarFormaPagamentoTexto(valor = "") {
  return String(valor ?? "")
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/[_-]+/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .toUpperCase();
}

function extrairFormaPagamentoPayload(body = {}) {
  const pagamento = body.pagamento;

  const candidatos = [
    pagamento && typeof pagamento === "object" ? pagamento.tipo : "",
    pagamento && typeof pagamento === "object" ? pagamento.forma : "",
    pagamento && typeof pagamento === "object" ? pagamento.metodo : "",
    typeof pagamento === "string" ? pagamento : "",
    body.forma_pagamento,
    body.formaPagamento,
    body.tipo_pagamento,
    body.tipoPagamento,
    body.metodo_pagamento,
    body.metodoPagamento
  ];

  const encontrado = candidatos.find(v => String(v ?? "").trim() !== "");
  return encontrado || "DINHEIRO";
}

function mapearFormaPagamentoFiscal(tipo = "") {
  const t = normalizarFormaPagamentoTexto(tipo);

  const mapaExato = new Map([
    ["DINHEIRO", "01"],
    ["CREDITO", "03"],
    ["CARTAO DE CREDITO", "03"],
    ["CARTAO CREDITO", "03"],
    ["DEBITO", "04"],
    ["CARTAO DE DEBITO", "04"],
    ["CARTAO DEBITO", "04"],
    ["CREDIARIO", "05"],
    ["CREDIARIO NOVO", "05"],
    ["FIADO", "05"],
    ["VENDA FIADO", "05"],
    ["A PRAZO", "05"],
    ["PIX", "17"]
  ]);

  const codigo = mapaExato.get(t);
  if (codigo) return codigo;

  // Compatibilidade com rótulos maiores enviados pelo caixa.
  if (/\bPIX\b/.test(t)) return "17";
  if (/\bDINHEIRO\b/.test(t)) return "01";
  if (/\bDEBITO\b/.test(t)) return "04";
  if (/\bCREDITO\b/.test(t)) return "03";
  if (/\b(CREDIARIO|FIADO)\b/.test(t) || /\bA PRAZO\b/.test(t)) return "05";

  throw new Error(`Forma de pagamento fiscal não reconhecida: "${tipo}".`);
}

function gerarUmDetalhePagamentoFiscal(formaRecebida, valorRecebido) {
  const tPag = mapearFormaPagamentoFiscal(formaRecebida);
  const vPag = dinheiro(valorRecebido);
  const exigeGrupoCard = tPag === "03" || tPag === "04" || tPag === "17";
  const indPag = tPag === "05" ? "1" : "0";

  // REGRA JÁ EXISTENTE PRESERVADA:
  // Crédito, débito e PIX usam grupo <card>; demais formas não usam.
  const grupoCartao = exigeGrupoCard
    ? `<card><tpIntegra>2</tpIntegra></card>`
    : "";

  console.log(
    `[NFC-e] Pagamento recebido: ${normalizarFormaPagamentoTexto(formaRecebida)} | tPag ${tPag} | card ${exigeGrupoCard ? "SIM" : "NÃO"}`
  );

  return `<detPag><indPag>${indPag}</indPag><tPag>${tPag}</tPag><vPag>${vPag}</vPag>${grupoCartao}</detPag>`;
}

function gerarDetalhePagamentoFiscal(nota = {}) {
  const formaRecebida = nota.pagamento?.tipo || "";
  const formaNormalizada = normalizarFormaPagamentoTexto(formaRecebida);

  if (formaNormalizada === "DIVIDIDO" || formaNormalizada === "PAGAMENTO DIVIDIDO") {
    const detalhes = Array.isArray(nota.pagamento?.detalhes)
      ? nota.pagamento.detalhes.filter(p => Number(p?.valor || 0) > 0)
      : [];

    if (!detalhes.length) {
      throw new Error(
        "Pagamento dividido informado, mas as formas/valores individuais não foram recebidos pelo servidor."
      );
    }

    const somaCentavos = detalhes.reduce(
      (soma, p) => soma + Math.round(Number(p.valor || 0) * 100),
      0
    );
    const totalCentavos = Math.round(Number(nota.total || 0) * 100);

    if (somaCentavos !== totalCentavos) {
      throw new Error(
        `Pagamento dividido não confere com o total da NFC-e: pagamentos R$ ${(somaCentavos / 100).toFixed(2)} | total R$ ${(totalCentavos / 100).toFixed(2)}.`
      );
    }

    console.log(
      `[NFC-e] Pagamento dividido: ${detalhes.length} forma(s) | total R$ ${(somaCentavos / 100).toFixed(2)}`
    );

    return detalhes
      .map(p => gerarUmDetalhePagamentoFiscal(p.tipo, p.valor))
      .join("");
  }

  return gerarUmDetalhePagamentoFiscal(
    formaRecebida,
    nota.pagamento?.valor ?? nota.total
  );
}

// ================= APPS SCRIPT / XML / NOTAS =================

async function obterNumeroNfceRemoto() {
  if (!API_BELA_SHEETS) throw new Error("API_BELA_SHEETS não configurada");

  const url = montarUrlAppsScript("getProximoNumeroNfce");
  const data = await fetchJson(url);

  return {
    numero: toNumber(data.numero, 1),
    serie: toNumber(data.serie, 1)
  };
}

async function reservarNumeroNfceRemoto({ minimo = 0, vendaId = "", token = "" } = {}) {
  if (!API_BELA_SHEETS) throw new Error("API_BELA_SHEETS não configurada");

  const data = await fetchJson(API_BELA_SHEETS, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      action: "reservarNumeroNfce",
      minimo: Number(minimo || 0),
      vendaId: String(vendaId || ""),
      token: String(token || "")
    })
  });

  return {
    numero: toNumber(data.numero, 1),
    serie: toNumber(data.serie, 1),
    proximoNumero: toNumber(data.proximoNumero, 0),
    maiorConsumido: toNumber(data.maiorConsumido, 0),
    reservaStatus: String(data.reservaStatus || "reservada")
  };
}

async function alterarReservaNumeroNfceRemoto(action, reserva, motivo = "") {
  if (!reserva || !reserva.numero || !reserva.token) return null;
  if (!API_BELA_SHEETS) throw new Error("API_BELA_SHEETS não configurada");

  return await fetchJson(API_BELA_SHEETS, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      action,
      numero: Number(reserva.numero),
      token: String(reserva.token),
      motivo: String(motivo || "")
    }),
    signal: AbortSignal.timeout(30000)
  });
}

async function confirmarNumeroNfceRemoto(reserva, motivo = "") {
  return await alterarReservaNumeroNfceRemoto("confirmarNumeroNfce", reserva, motivo);
}

async function regularizarNumeroNfceRemoto({ numero, serie = 1, chave = "", protocolo = "", cStat = "100", motivo = "" } = {}) {
  if (!numero) return null;
  if (!API_BELA_SHEETS) throw new Error("API_BELA_SHEETS não configurada");

  return await fetchJson(API_BELA_SHEETS, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      action: "regularizarNumeroNfce",
      numero: Number(numero),
      serie: Number(serie || 1),
      chave: String(chave || ""),
      protocolo: String(protocolo || ""),
      cStat: String(cStat || ""),
      motivo: String(motivo || "")
    })
  });
}

async function liberarNumeroNfceRemoto(reserva, motivo = "") {
  return await alterarReservaNumeroNfceRemoto("liberarNumeroNfce", reserva, motivo);
}

async function bloquearNumeroNfceRemoto(reserva, motivo = "") {
  return await alterarReservaNumeroNfceRemoto("bloquearNumeroNfce", reserva, motivo);
}

async function registrarInutilizacaoNfceRemoto(dados = {}) {
  if (!API_BELA_SHEETS) {
    throw new Error("API_BELA_SHEETS não configurada");
  }

  return await fetchJson(API_BELA_SHEETS, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      action: "registrarInutilizacaoNfce",
      numeroInicial: Number(dados.numeroInicial || 0),
      numeroFinal: Number(dados.numeroFinal || 0),
      serie: Number(dados.serie || 1),
      ano: Number(dados.ano || 0),
      ambiente: String(dados.ambiente || ""),
      ambienteNome: String(dados.ambienteNome || ""),
      protocolo: String(dados.protocolo || ""),
      dhRecbto: String(dados.dhRecbto || ""),
      cStat: String(dados.cStat || ""),
      xMotivo: String(dados.xMotivo || ""),
      justificativa: String(dados.justificativa || ""),
      idPedido: String(dados.idPedido || ""),
      xmlPedido: String(dados.xmlPedido || ""),
      xmlRetorno: String(dados.xmlRetorno || "")
    })
  });
}

async function listarInutilizacoesNfceRemotas() {
  if (!API_BELA_SHEETS) return [];

  const url = montarUrlAppsScript("listarNfceInutilizacoes");
  const data = await fetchJson(url);
  return Array.isArray(data.rows) ? data.rows : [];
}

async function obterNumeroNfceSeguro({ minimo = 0, vendaId = "", token = "" } = {}) {
  return await comTravaLocalNumeroNfce(async () => {
    if (!API_BELA_SHEETS) {
      throw new Error("Numeração fiscal segura indisponível: API_BELA_SHEETS não configurada.");
    }

    const locais = await listarNotasLocal();
    for (const nota of locais) {
      if (nota.status !== "rejeitada" || !nota.reservaNfce?.token || !nota.sefaz?.cStatProtocolo || cStatConsomeNumeroNfce(nota.sefaz.cStat) || nota.reservaNfce.resolvidaEm) continue;
      const finalizacao = await finalizarReservaAposRetornoSefaz(nota.reservaNfce, nota.sefaz);
      if (finalizacao.ok) {
        nota.reservaNfce.finalizacaoPendente = false;
        nota.reservaNfce.resolvidaEm = new Date().toISOString();
        await salvarNota(nota);
      }
    }
    const reservado = await reservarNumeroNfceRemoto({ minimo, vendaId, token });

    console.log(
      `[NFC-e] Número reservado temporariamente: ${reservado.numero} série ${reservado.serie}` +
      `${reservado.maiorConsumido ? ` | maior consumido ${reservado.maiorConsumido}` : ""}.`
    );

    return reservado;
  });
}

function cStatConsomeNumeroNfce(cStat = "") {
  return ["100", "110", "301", "302", "204", "539"].includes(String(cStat || "").trim());
}

async function liberarReservaComRetryNfce(reserva, motivo) {
  let ultimoErro;
  for (let tentativa = 1; tentativa <= 3; tentativa++) {
    try {
      return await liberarNumeroNfceRemoto(reserva, motivo);
    } catch (e) {
      ultimoErro = e;
      console.warn(`[NFC-e] Liberação ${reserva.numero}, tentativa ${tentativa}: ${e.message}`);
      if (tentativa < 3) await new Promise(resolve => setTimeout(resolve, tentativa * 1000));
    }
  }
  throw ultimoErro;
}

async function finalizarReservaAposRetornoSefaz(reserva, retorno = {}) {
  if (!reserva) return { ok: true, alterado: false };

  const cStat = String(retorno.cStat || "").trim();
  const motivo = String(retorno.xMotivo || "").trim();

  try {
    if (retorno.autorizado || cStatConsomeNumeroNfce(cStat)) {
      try {
        await confirmarNumeroNfceRemoto(
          reserva,
          retorno.autorizado ? "Autorizada pela SEFAZ" : `Número fiscalmente ocupado: cStat ${cStat} ${motivo}`
        );
        console.log(`[NFC-e] Número ${reserva.numero} confirmado como consumido.`);
        return { ok: true, alterado: true, metodo: "confirmarNumeroNfce" };
      } catch (erroConfirmacao) {
        console.warn(
          `[NFC-e] Confirmação da reserva ${reserva.numero} falhou: ${erroConfirmacao.message}. ` +
          `Tentando regularização pelo resultado fiscal confirmado.`
        );

        // A autorização da SEFAZ já é definitiva. Se a chamada original
        // perdeu a janela do LockService, regularizamos pelo documento fiscal
        // já salvo, sem depender do token da tentativa original.
        const chave = String(retorno.chNFe || retorno.chave || "").trim();
        const protocolo = String(retorno.nProt || retorno.protocolo || "").trim();
        let ultimoErro = erroConfirmacao;

        for (let tentativa = 1; tentativa <= 3; tentativa++) {
          try {
            const regularizado = await regularizarNumeroNfceRemoto({
              numero: reserva.numero,
              serie: reserva.serie || 1,
              chave,
              protocolo,
              cStat,
              motivo: retorno.autorizado ? "Autorizada pela SEFAZ; consolidação posterior da reserva." : motivo
            });

            if (regularizado && regularizado.ok) {
              console.log(
                `[NFC-e] Número ${reserva.numero} regularizado após falha da confirmação original ` +
                `(tentativa ${tentativa}).`
              );
              return { ok: true, alterado: true, metodo: "regularizarNumeroNfce" };
            }
          } catch (erroRegularizacao) {
            ultimoErro = erroRegularizacao;
            if (tentativa < 3) await new Promise(resolve => setTimeout(resolve, 800 * tentativa));
          }
        }

        console.error(
          `[NFC-e] Número ${reserva.numero} permanece pendente de consolidação. ` +
          `A nota já foi confirmada pela SEFAZ. Último erro: ${ultimoErro.message}`
        );
        return { ok: false, alterado: false, pendente: true, erro: ultimoErro.message };
      }
    }

    if (retorno.transmitido && cStat) {
      if (!retorno.cStatProtocolo || ["100","103","104","105","106","108","109","128","217","999"].includes(cStat)) {
        throw new Error("Resultado individual não conclusivo para liberação.");
      }
      await liberarReservaComRetryNfce(reserva, `Rejeição SEFAZ cStat ${cStat}: ${motivo}`);
      console.log(`[NFC-e] Número ${reserva.numero} liberado após rejeição da SEFAZ.`);
      return { ok: true, alterado: true, metodo: "liberarNumeroNfce" };
    }

    if (!retorno.transmitido) {
      await liberarNumeroNfceRemoto(reserva, motivo || "Tentativa não transmitida à SEFAZ");
      console.log(`[NFC-e] Número ${reserva.numero} liberado; não houve transmissão à SEFAZ.`);
      return { ok: true, alterado: true, metodo: "liberarNumeroNfce" };
    }

    await bloquearNumeroNfceRemoto(reserva, "Transmissão realizada sem resultado fiscal conclusivo.");
    console.error(`[NFC-e] Número ${reserva.numero} BLOQUEADO por resultado fiscal incerto.`);
    return { ok: true, alterado: true, metodo: "bloquearNumeroNfce" };
  } catch (e) {
    console.error(
      `[NFC-e] Falha ao finalizar reserva do número ${reserva.numero}. ` +
      `A emissão seguinte deve permanecer bloqueada até conferência: ${e.message}`
    );
    return { ok: false, alterado: false, pendente: true, erro: e.message };
  }
}

async function numeroNfceOcupadoPorOutraAutorizada(nota = {}) {
  const numero = Number(nota.numero || 0);
  if (!numero || !API_BELA_SHEETS) return false;

  try {
    const notas = await listarNfceNotasRemotas({});
    const idAtual = String(nota.id || "");
    const vendaAtual = String(nota.vendaId || "");

    return notas.some(registro => {
      if (Number(registro.numero || 0) !== numero) return false;

      const status = String(registro.status || "").toLowerCase();
      if (!status.includes("autoriz")) return false;

      const idRegistro = String(registro.id || "");
      const vendaRegistro = String(registro.vendaId || "");

      const mesmaNota =
        idRegistro === idAtual &&
        vendaRegistro === vendaAtual;

      return !mesmaNota;
    });
  } catch (e) {
    console.warn(
      `[NFC-e] Não foi possível verificar ocupação do número ${numero}: ${e.message}`
    );
    return false;
  }
}

function notaTemRejeicaoDuplicidade(nota = {}) {
  const cStat = String(
    nota.sefaz?.cStat ||
    nota.cStat ||
    ""
  ).trim();

  const motivo = String(
    nota.sefaz?.xMotivo ||
    nota.xMotivo ||
    nota.motivo ||
    ""
  ).toLowerCase();

  return cStat === "539" || motivo.includes("duplicidade");
}

async function renumerarNotaSeNumeroOcupadoOuDuplicidade(nota) {
  const duplicidadeSefaz = notaTemRejeicaoDuplicidade(nota);
  const numeroOcupado = await numeroNfceOcupadoPorOutraAutorizada(nota);

  if (!duplicidadeSefaz && !numeroOcupado) return false;

  const numeroAnterior = Number(nota.numero || 0);
  const chaveAnterior = somenteDigitos(nota.chaveAcesso || nota.chave || "");
  const reservado = await obterNumeroNfceSeguro({
    minimo: numeroAnterior + 1,
    vendaId: nota.vendaId || nota.id || "",
    token: crypto.randomUUID()
  });
  const novoNumero = Number(reservado.numero || numeroAnterior + 1);

  const agoraIso = new Date().toISOString();
  const novoCnf = gerarCodigoNumerico(
    novoNumero,
    `${nota.id || nota.vendaId || "nfce"}-${Date.now()}`
  );
  const novaChave = gerarChaveAcesso({
    dataEmissaoIso: agoraIso,
    numero: novoNumero,
    serie: reservado.serie || nota.serie || 1,
    cNF: novoCnf
  });

  nota.numero_anterior = numeroAnterior;
  nota.chave_anterior = chaveAnterior;
  nota.numero = novoNumero;
  nota.serie = reservado.serie || nota.serie || 1;
  nota.cNF = novoCnf;
  nota.cDV = novaChave.slice(-1);
  nota.chaveAcesso = novaChave;
  nota.chave = novaChave;
  nota.qrCodeUrl = gerarUrlQRCodeNfce({ chaveAcesso: novaChave });
  nota.dataEmissaoIso = agoraIso;
  nota.dataEmissaoBR = agoraBR();
  nota.mesRef = dataMesRef(agoraIso);
  nota.diaRef = dataDiaRef(agoraIso);
  nota.status = "pendente_reenvio_renumerada";
  nota.protocolo = "";
  nota.xml_autorizado = "";
  nota.sefaz = {
    transmitido: false,
    autorizado: false,
    cStat: "",
    xMotivo: "",
    nProt: "",
    dhRecbto: ""
  };

  nota.pdf_url = `${BASE_URL}/nfce/${encodeURIComponent(nota.id)}/pdf`;
  nota.xml_url = `${BASE_URL}/nfce/${encodeURIComponent(nota.id)}/xml`;

  console.warn(
    `[NFC-e] Numeração ocupada/duplicidade detectada. Nota ${numeroAnterior} renumerada ` +
    `com segurança para ${novoNumero}.`
  );

  return true;
}

async function salvarXmlNfceRemoto(nota, xml, timeoutMs = 60000) {
  if (!API_BELA_SHEETS) throw new Error("API_BELA_SHEETS não configurada");

  const payload = {
    action: "salvarNfceXml",
    id: nota.id,
    vendaId: nota.vendaId || nota.id,
    numero: nota.numero,
    serie: nota.serie,
    dataEmissao: nota.dataEmissaoIso,
    dataEmissaoBR: nota.dataEmissaoBR || "",
    cliente: nota.cliente?.nome || "",
    cpf: nota.cliente?.cpf || "",
    total: nota.total || 0,
    status: nota.status || "emitida_homologacao",
    chave: nota.chave || nota.id,
    pagamentoTipo: nota.pagamento?.tipo || "",
    pdfUrl: nota.pdf_url || "",
    xmlUrl: nota.xml_url || "",
    protocolo: nota.protocolo || nota.sefaz?.nProt || "",
    cStat: nota.sefaz?.cStat || "",
    xMotivo: nota.sefaz?.xMotivo || "",
    dhRecbto: nota.sefaz?.dhRecbto || "",
    autorizado: nota.sefaz?.autorizado === true || nota.status === "autorizada",
    xmlAutorizado: nota.xml_autorizado || "",
    notaJson: JSON.stringify(nota),
    xml
  };

  return await fetchJson(API_BELA_SHEETS, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(timeoutMs)
  });
}

async function salvarCancelamentoNfceRemoto(nota, dados = {}) {
  if (!API_BELA_SHEETS) {
    throw new Error("API_BELA_SHEETS não configurada");
  }

  const cancelado = dados.cancelado === true;
  const payload = {
    action: "salvarCancelamentoNfce",
    id: nota.id,
    nfceId: nota.id,
    vendaId: nota.vendaId || nota.id,
    numero: nota.numero,
    serie: nota.serie || 1,
    chave: somenteDigitos(nota.chaveAcesso || nota.chave || ""),
    protocoloAutorizacao:
      nota.protocolo ||
      nota.sefaz?.nProt ||
      "",
    motivo: dados.motivo || dados.justificativa || "",
    justificativa: dados.motivo || dados.justificativa || "",
    status: cancelado
      ? "cancelada"
      : "cancelamento_rejeitado_ou_pendente",
    cancelado,
    cStat: dados.cStat || "",
    xMotivo: dados.xMotivo || "",
    nProtCancelamento: dados.nProt || dados.nProtCancelamento || "",
    nProt: dados.nProt || dados.nProtCancelamento || "",
    dhRegEvento: dados.dhRegEvento || "",
    xmlEvento: dados.xmlEvento || "",
    xmlRetorno: dados.xmlRetorno || ""
  };

  const resposta = await fetchJson(API_BELA_SHEETS, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  });

  console.log(
    `[NFC-e] Cancelamento sincronizado no Apps Script | ` +
    `nota ${nota.numero} | status ${payload.status} | ` +
    `protocolo ${payload.nProtCancelamento || "sem protocolo"}.`
  );

  return resposta;
}

async function listarXmlMesRemoto(mes) {
  if (!API_BELA_SHEETS) throw new Error("API_BELA_SHEETS não configurada");

  const url = montarUrlAppsScript("listarNfceXmlMes", { mes });
  const data = await fetchJson(url);
  return Array.isArray(data.rows) ? data.rows : [];
}

async function listarXmlPeriodoRemoto(inicio, fim) {
  if (!API_BELA_SHEETS) throw new Error("API_BELA_SHEETS não configurada");

  const url = montarUrlAppsScript("listarNfceXmlPeriodo", { inicio, fim });
  const data = await fetchJson(url);
  return Array.isArray(data.rows) ? data.rows : [];
}

async function getNfceNotaRemota(id) {
  if (!API_BELA_SHEETS) throw new Error("API_BELA_SHEETS não configurada");

  const url = montarUrlAppsScript("getNfceNota", { id });
  const data = await fetchJson(url);
  return data.nota || null;
}

async function getVendaRemota(id) {
  if (!API_BELA_SHEETS) throw new Error("API_BELA_SHEETS não configurada");

  const url = montarUrlAppsScript("getVenda", { id });
  const data = await fetchJson(url);
  return data.venda || null;
}

function sanitizarTextoFiscalReemissao(valor = "") {
  return String(valor ?? "")
    .replace(/[\u2010-\u2015\u2212]/g, "-")
    .replace(/\u00A0/g, " ")
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "")
    .replace(/\s+/g, " ")
    .trim();
}

function prepararItemReemissao(item = {}) {
  const quantidade = numeroFiscalPadrao(item.qtd ?? item.quantidade ?? item.qty, 1);
  const valorUnitario = numeroFiscalPadrao(
    item.valorUnitario ?? item.preco ?? item.valor_unitario ?? item.valor,
    0
  );
  const valorTotalRecebido = numeroFiscalPadrao(
    item.valorTotal ?? item.total_item ?? item.totalItem,
    0
  );
  const valorTotal = valorTotalRecebido > 0
    ? valorTotalRecebido
    : Number((quantidade * valorUnitario).toFixed(2));

  const descricao = sanitizarTextoFiscalReemissao(
    item.descricao || item.nome || item.desc || "PRODUTO"
  );

  return {
    ...item,
    descricao,
    nome: descricao,
    desc: descricao,
    qtd: quantidade,
    quantidade,
    valorUnitario,
    preco: valorUnitario,
    valorTotal
  };
}

function montarPayloadReemissaoVenda(venda = {}, vendaId = "", notasAnteriores = []) {
  const itensOriginais = Array.isArray(venda.itens) ? venda.itens : [];

  if (!itensOriginais.length) {
    throw new Error("A venda foi encontrada, mas não possui itens para recriar a NFC-e.");
  }

  const itens = itensOriginais.map(prepararItemReemissao);
  const totalItens = itens.reduce((soma, item) => soma + Number(item.valorTotal || 0), 0);
  const totalVenda = Number(venda.total || totalItens || 0);

  console.log(
    `[NFC-e] Reemissão reconstruída: ${itens.length} item(ns) | total itens R$ ${totalItens.toFixed(2)} | total venda R$ ${totalVenda.toFixed(2)}`
  );

  const idVenda = String(venda.vendaId || venda.id || vendaId);
  const tipo = venda.forma_pagamento || venda.formaPagamento || venda.pagamento?.tipo || "DINHEIRO";
  const pagamento = { tipo, valor: totalVenda };
  if (["DIVIDIDO", "PAGAMENTO DIVIDIDO"].includes(normalizarFormaPagamentoTexto(tipo))) {
    const totalCentavos = Math.round(totalVenda * 100);
    const candidatos = [venda, ...notasAnteriores.filter(n => n && String(n.vendaId || n.id || "") === idVenda && Math.round(Number(n.total) * 100) === totalCentavos)];
    const validos = candidatos.map(extrairDetalhesPagamentoDividido).filter(lista => lista.length >= 2 && lista.every(p => Number.isFinite(p.valor) && p.valor > 0) && lista.reduce((s, p) => s + Math.round(p.valor * 100), 0) === totalCentavos);
    if (!validos.length) throw new Error("Pagamento dividido: valores originais indisponíveis. Confira a venda no caixa antes de emitir novamente.");
    const assinatura = lista => JSON.stringify(lista.map(p => [mapearFormaPagamentoFiscal(p.tipo), Math.round(p.valor * 100)]).sort((a,b) => a[0].localeCompare(b[0]) || a[1]-b[1]));
    if (validos.some(lista => assinatura(lista) !== assinatura(validos[0]))) throw new Error("Pagamento dividido: registros originais divergentes. Confira os valores antes de emitir.");
    pagamento.detalhes = validos[0];
    console.log(`[NFC-e] Reemissão: ${pagamento.detalhes.length} pagamentos originais recuperados.`);
  }
  return {
    vendaId: idVenda,
    dataVenda: venda.dataVenda || venda.data || new Date().toISOString(),
    cliente: venda.cliente || "CONSUMIDOR NAO IDENTIFICADO",
    itens,
    total: totalVenda,
    pagamento
  };
}

function notaLocalSemTransmissaoPodeSerRecriada(nota = {}) {
  const status = String(nota.status || "").trim().toLowerCase();
  const sefaz = nota.sefaz || {};
  const protocolo = String(nota.protocolo || sefaz.nProt || "").trim();
  const autorizada =
    status === "autorizada" ||
    sefaz.autorizado === true ||
    protocolo !== "";
  const transmitida = sefaz.transmitido === true;
  const cStat = String(sefaz.cStat || nota.cStat || "").trim();
  const denegada = ["110", "301", "302"].includes(cStat) || status.includes("deneg");
  const respostaIncerta = transmitida && !cStat;

  if (autorizada || denegada || respostaIncerta) return false;

  // Erro local OU rejeição oficial: o número não fica preso à venda.
  // No reenvio a venda entra novamente no fluxo normal e recebe o número
  // atualmente disponível, que pode ser o mesmo se ninguém o consumiu.
  if (status === "rejeitada" && cStat) return true;

  return [
    "emitida_homologacao",
    "emitida",
    "pendente",
    "erro_xsd",
    "rejeitada_schema_local",
    "xml_invalido",
    "rejeitada_localmente"
  ].includes(status) && !transmitida;
}

async function recriarEEmitirNfcePorVenda(vendaId, notaAnterior = null) {
  const venda = await getVendaRemota(vendaId);
  if (!venda) return null;

  const notaLocal = await lerNotaLocal(vendaId);
  const payload = montarPayloadReemissaoVenda(venda, vendaId, [notaAnterior, notaLocal]);
  const resposta = await fetch(`${BASE_URL}/nfce/emitir`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  });

  const texto = await resposta.text();
  let dados = {};
  try {
    dados = texto ? JSON.parse(texto) : {};
  } catch {
    dados = { ok: false, error: "Resposta inválida ao recriar a NFC-e." };
  }

  dados.recriada = true;
  dados.vendaId = String(vendaId);
  dados.mensagem_recriacao = "A nota original não foi encontrada. Uma nova NFC-e foi gerada a partir da venda salva.";

  return {
    status: resposta.status,
    dados
  };
}

async function listarNfceNotasRemotas({ dia = "", mes = "" } = {}) {
  if (!API_BELA_SHEETS) throw new Error("API_BELA_SHEETS não configurada");

  const url = montarUrlAppsScript("listarNfceNotas", { dia, mes });
  const data = await fetchJson(url);
  return Array.isArray(data.rows) ? data.rows : [];
}

// ================= STORAGE LOCAL =================

async function ensureDirs() {
  await fsp.mkdir(NOTAS_DIR, { recursive: true });
}

function caminhoNota(id) {
  return path.join(NOTAS_DIR, `${id}.json`);
}

async function salvarNota(nota) {
  await ensureDirs();
  await fsp.writeFile(caminhoNota(nota.id), JSON.stringify(nota, null, 2), "utf-8");
}

async function lerNotaLocal(id) {
  try {
    const raw = await fsp.readFile(caminhoNota(id), "utf-8");
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

async function listarNotasLocal() {
  await ensureDirs();

  const arquivos = await fsp.readdir(NOTAS_DIR);
  const lista = [];

  for (const arq of arquivos) {
    if (!arq.endsWith(".json")) continue;

    try {
      const raw = await fsp.readFile(path.join(NOTAS_DIR, arq), "utf-8");
      lista.push(JSON.parse(raw));
    } catch {}
  }

  lista.sort((a, b) => new Date(a.dataEmissaoIso || a.data || 0) - new Date(b.dataEmissaoIso || b.data || 0));
  return lista;
}

async function carregarSequencial() {
  const notas = await listarNotasLocal();
  const max = notas.reduce((m, n) => Math.max(m, Number(n.numero || 0)), 0);
  sequencial = max + 1;
}

// ================= NORMALIZAR VENDA =================

function obterProdutoFiscal(item = {}) {
  return resolverFiscalProdutoCompleto(item);
}

function extrairDetalhesPagamentoDividido(body = {}) {
  const pagamento = body.pagamento && typeof body.pagamento === "object"
    ? body.pagamento
    : {};

  const candidatosArray = [
    pagamento.detalhes,
    pagamento.pagamentos,
    pagamento.formas,
    pagamento.itens,
    pagamento.divisao,
    body.pagamentos,
    body.pagamentos_divididos,
    body.pagamentosDivididos
  ];

  const lista = candidatosArray.find(Array.isArray);

  if (Array.isArray(lista)) {
    return lista
      .map(item => {
        if (!item || typeof item !== "object") return null;

        const tipo =
          item.tipo ??
          item.forma ??
          item.metodo ??
          item.nome ??
          item.label ??
          "";

        const valor =
          item.valor ??
          item.valorPago ??
          item.valor_pago ??
          item.amount ??
          item.total ??
          0;

        const valorNumero = Number(String(valor).replace(",", "."));

        if (!String(tipo || "").trim() || !Number.isFinite(valorNumero) || valorNumero <= 0) {
          return null;
        }

        return {
          tipo: normalizarFormaPagamentoTexto(tipo),
          valor: valorNumero
        };
      })
      .filter(Boolean);
  }

  const chavesDiretas = [
    ["dinheiro", "DINHEIRO"],
    ["pix", "PIX"],
    ["credito", "CREDITO"],
    ["crédito", "CREDITO"],
    ["debito", "DEBITO"],
    ["débito", "DEBITO"],
    ["crediario", "CREDIARIO"],
    ["crediário", "CREDIARIO"],
    ["fiado", "FIADO"]
  ];

  const diretos = [];
  for (const [chave, tipo] of chavesDiretas) {
    if (pagamento[chave] == null) continue;
    const valor = Number(String(pagamento[chave]).replace(",", "."));
    if (Number.isFinite(valor) && valor > 0) diretos.push({ tipo, valor });
  }

  return diretos;
}

function normalizarPayload(body = {}) {
  const itens = (Array.isArray(body.itens) ? body.itens : []).map(obterProdutoFiscal);

  const subtotal = itens.reduce(
    (s, i) => s + Number(i.valorTotal || (i.quantidade * i.valorUnitario) || 0),
    0
  );

  const desconto = Number(body.desconto || 0);
  const totalCalculado = subtotal - desconto;

  const total = body.total != null ? Number(body.total) : totalCalculado;
  const pagamentoObjeto = body.pagamento && typeof body.pagamento === "object" ? body.pagamento : {};
  const pagamentoValor =
    pagamentoObjeto.valor != null
      ? Number(pagamentoObjeto.valor)
      : body.valor_pagamento != null
        ? Number(body.valor_pagamento)
        : total;
  const pagamentoTipo = extrairFormaPagamentoPayload(body);
  const pagamentoTipoNormalizado = normalizarFormaPagamentoTexto(pagamentoTipo);
  const pagamentoDetalhes =
    pagamentoTipoNormalizado === "DIVIDIDO" ||
    pagamentoTipoNormalizado === "PAGAMENTO DIVIDIDO"
      ? extrairDetalhesPagamentoDividido(body)
      : [];

  return {
    vendaId: String(body.vendaId || body.id || `nfce-${Date.now()}`),
    dataVenda: body.dataVenda || new Date().toISOString(),
    cliente: {
      nome: String((body.cliente && body.cliente.nome) || body.cliente || "CONSUMIDOR NAO IDENTIFICADO"),
      cpf: somenteDigitos((body.cliente && body.cliente.cpf) || body.cpf || "")
    },
    itens,
    subtotal,
    desconto,
    total,
    pagamento: {
      tipo: pagamentoTipoNormalizado,
      valor: pagamentoValor,
      ...(pagamentoDetalhes.length ? { detalhes: pagamentoDetalhes } : {})
    }
  };
}

// ================= XML =================

function distribuirDescontoFiscalNosItens(itens = [], descontoTotal = 0) {
  const lista = Array.isArray(itens) ? itens : [];
  const descontoCentavos = Math.max(0, Math.round(Number(descontoTotal || 0) * 100));
  const produtosCentavos = lista.map(item =>
    Math.max(0, Math.round(Number(item.valorTotal || 0) * 100))
  );
  const somaProdutos = produtosCentavos.reduce((s, v) => s + v, 0);

  if (!descontoCentavos || !lista.length || !somaProdutos) {
    return lista.map(item => ({ ...item, descontoFiscal: 0 }));
  }

  if (descontoCentavos > somaProdutos) {
    throw new Error("Desconto fiscal não pode ser maior que o total dos produtos.");
  }

  let distribuido = 0;

  return lista.map((item, idx) => {
    let parcela;

    if (idx === lista.length - 1) {
      parcela = descontoCentavos - distribuido;
    } else {
      parcela = Math.floor((descontoCentavos * produtosCentavos[idx]) / somaProdutos);
      parcela = Math.min(parcela, produtosCentavos[idx]);
      distribuido += parcela;
    }

    return {
      ...item,
      descontoFiscal: parcela / 100
    };
  });
}

function gerarXML(nota) {
  const chave = nota.chaveAcesso || nota.chave || "";
  const infNFeId = "NFe" + chave;
  const dhEmi = formatarDhEmi(nota.dataEmissaoIso);
  const itensComDesconto = distribuirDescontoFiscalNosItens(
    nota.itens || [],
    nota.desconto || 0
  );
  const notaFiscal = { ...nota, itens: itensComDesconto };
  const totais = calcularTotaisFiscais(notaFiscal);
  const qrCodeUrl = nota.qrCodeUrl || gerarUrlQRCodeNfce(nota);

  const somaDescontoItens = itensComDesconto.reduce(
    (s, item) => s + Number(item.descontoFiscal || 0),
    0
  );

  if (Math.round(somaDescontoItens * 100) !== Math.round(Number(totais.vDesc || 0) * 100)) {
    throw new Error("Falha ao distribuir o desconto fiscal entre os itens.");
  }

  const itensXml = itensComDesconto.map((item, idx) => {
    const descricaoProduto =
      String(NFCE_CONFIG.tpAmb) === "2" && idx === 0
        ? "NOTA FISCAL EMITIDA EM AMBIENTE DE HOMOLOGACAO - SEM VALOR FISCAL"
        : sanitizarTextoFiscalReemissao(item.descricao || "PRODUTO");

    const cestXml = item.cest ? `
        <CEST>${esc(item.cest)}</CEST>` : "";

    const cstPis = esc(item.cst_pis || "49");
    const aliqPis = dinheiro(item.aliq_pis || 0);
    const cstCofins = esc(item.cst_cofins || "49");
    const aliqCofins = dinheiro(item.aliq_cofins || 0);

    const vTotTribXml = Number(item.vTotTrib || 0) > 0
      ? `
        <vTotTrib>${dinheiro(item.vTotTrib)}</vTotTrib>`
      : "";

    return `
    <det nItem="${idx + 1}">
      <prod>
        <cProd>${esc(item.codigo || String(idx + 1))}</cProd>
        <cEAN>${esc(item.ean || "SEM GTIN")}</cEAN>
        <xProd>${esc(descricaoProduto)}</xProd>
        <NCM>${esc(item.ncm)}</NCM>${cestXml}
        <CFOP>${esc(item.cfop)}</CFOP>
        <uCom>${esc(item.unidade)}</uCom>
        <qCom>${quantidadeFiscal(item.quantidade)}</qCom>
        <vUnCom>${valorUnitarioFiscal(item.valorUnitario)}</vUnCom>
        <vProd>${dinheiro(item.valorTotal)}</vProd>
        <cEANTrib>${esc(item.eanTrib || item.ean || "SEM GTIN")}</cEANTrib>
        <uTrib>${esc(item.unidadeTrib || item.unidade)}</uTrib>
        <qTrib>${quantidadeFiscal(item.quantidadeTrib || item.quantidade)}</qTrib>
        <vUnTrib>${valorUnitarioFiscal(item.valorUnitarioTrib || item.valorUnitario)}</vUnTrib>${Number(item.descontoFiscal || 0) > 0 ? `
        <vDesc>${dinheiro(item.descontoFiscal)}</vDesc>` : ""}
        <indTot>${esc(item.indTot || "1")}</indTot>
      </prod>
      <imposto>${vTotTribXml}
        <ICMS>
          <ICMSSN102>
            <orig>${esc(item.origem)}</orig>
            <CSOSN>${esc(item.csosn || "102")}</CSOSN>
          </ICMSSN102>
        </ICMS>
        <PIS>
          <PISOutr>
            <CST>${cstPis}</CST>
            <vBC>${dinheiro(item.base_pis || 0)}</vBC>
            <pPIS>${aliqPis}</pPIS>
            <vPIS>${dinheiro(item.valorPIS || 0)}</vPIS>
          </PISOutr>
        </PIS>
        <COFINS>
          <COFINSOutr>
            <CST>${cstCofins}</CST>
            <vBC>${dinheiro(item.base_cofins || 0)}</vBC>
            <pCOFINS>${aliqCofins}</pCOFINS>
            <vCOFINS>${dinheiro(item.valorCOFINS || 0)}</vCOFINS>
          </COFINSOutr>
        </COFINS>
      </imposto>
    </det>
  `;
  }).join("");

  if (Number(totais.vDesc || 0) > 0) {
    console.log(
      `[NFC-e] Desconto fiscal distribuído nos itens: R$ ${dinheiro(totais.vDesc)} | ${itensComDesconto.length} item(ns).`
    );
  }

  const destCpf = somenteDigitos(nota.cliente?.cpf || "");

  const destXml = destCpf
    ? `
    <dest>
      <CPF>${esc(destCpf)}</CPF>
      <xNome>${esc(nota.cliente?.nome || "CONSUMIDOR")}</xNome>
      <indIEDest>9</indIEDest>
    </dest>`
    : "";

  return `<?xml version="1.0" encoding="UTF-8"?>
<NFe xmlns="http://www.portalfiscal.inf.br/nfe">
  <infNFe Id="${infNFeId}" versao="4.00">
    <ide>
      <cUF>${NFCE_CONFIG.cUF}</cUF>
      <cNF>${esc(nota.cNF)}</cNF>
      <natOp>VENDA DE MERCADORIA</natOp>
      <mod>${NFCE_CONFIG.modelo}</mod>
      <serie>${nota.serie}</serie>
      <nNF>${nota.numero}</nNF>
      <dhEmi>${dhEmi}</dhEmi>
      <tpNF>1</tpNF>
      <idDest>1</idDest>
      <cMunFG>${NFCE_CONFIG.cMunFG}</cMunFG>
      <tpImp>${NFCE_CONFIG.tpImp}</tpImp>
      <tpEmis>${NFCE_CONFIG.tpEmis}</tpEmis>
      <cDV>${esc(nota.cDV)}</cDV>
      <tpAmb>${NFCE_CONFIG.tpAmb}</tpAmb>
      <finNFe>${NFCE_CONFIG.finNFe}</finNFe>
      <indFinal>${NFCE_CONFIG.indFinal}</indFinal>
      <indPres>${NFCE_CONFIG.indPres}</indPres>
      <procEmi>${NFCE_CONFIG.procEmi}</procEmi>
      <verProc>${esc(NFCE_CONFIG.verProc)}</verProc>
    </ide>
    <emit>
      <CNPJ>${EMPRESA.cnpj}</CNPJ>
      <xNome>${esc(EMPRESA.razao_social)}</xNome>
      <xFant>${esc(EMPRESA.nome_fantasia)}</xFant>
      <enderEmit>
        <xLgr>${esc(EMPRESA.logradouro)}</xLgr>
        <nro>${esc(EMPRESA.numero)}</nro>
        <xBairro>${esc(EMPRESA.bairro)}</xBairro>
        <cMun>${NFCE_CONFIG.cMunFG}</cMun>
        <xMun>${esc(EMPRESA.cidade)}</xMun>
        <UF>${esc(EMPRESA.uf)}</UF>
        <CEP>${esc(EMPRESA.cep)}</CEP>
        <cPais>1058</cPais>
        <xPais>${esc(EMPRESA.pais)}</xPais>
        <fone>${esc(EMPRESA.fone)}</fone>
      </enderEmit>
      <IE>${esc(EMPRESA.ie)}</IE>
      <CRT>${esc(EMPRESA.crt)}</CRT>
    </emit>${destXml}
${itensXml}
    <total>
      <ICMSTot>
        <vBC>${dinheiro(totais.vBC)}</vBC>
        <vICMS>${dinheiro(totais.vICMS)}</vICMS>
        <vICMSDeson>${dinheiro(totais.vICMSDeson)}</vICMSDeson>
        <vFCP>${dinheiro(totais.vFCP)}</vFCP>
        <vBCST>${dinheiro(totais.vBCST)}</vBCST>
        <vST>${dinheiro(totais.vST)}</vST>
        <vFCPST>${dinheiro(totais.vFCPST)}</vFCPST>
        <vFCPSTRet>${dinheiro(totais.vFCPSTRet)}</vFCPSTRet>
        <vProd>${dinheiro(totais.vProd)}</vProd>
        <vFrete>${dinheiro(totais.vFrete)}</vFrete>
        <vSeg>${dinheiro(totais.vSeg)}</vSeg>
        <vDesc>${dinheiro(totais.vDesc)}</vDesc>
        <vII>${dinheiro(totais.vII)}</vII>
        <vIPI>${dinheiro(totais.vIPI)}</vIPI>
        <vIPIDevol>${dinheiro(totais.vIPIDevol)}</vIPIDevol>
        <vPIS>${dinheiro(totais.vPIS)}</vPIS>
        <vCOFINS>${dinheiro(totais.vCOFINS)}</vCOFINS>
        <vOutro>${dinheiro(totais.vOutro)}</vOutro>
        <vNF>${dinheiro(totais.vNF)}</vNF>
        <vTotTrib>${dinheiro(totais.vTotTrib)}</vTotTrib>
      </ICMSTot>
    </total>
    <transp>
      <modFrete>9</modFrete>
    </transp>
    <pag>
      ${gerarDetalhePagamentoFiscal(nota)}
    </pag>
    <infAdic>
      <infCpl>DOCUMENTO EMITIDO POR ME OU EPP OPTANTE PELO SIMPLES NACIONAL.${textoHomologacao() ? " " + textoHomologacao() + "." : ""}</infCpl>
    </infAdic>
  </infNFe>
  <infNFeSupl>
    <qrCode><![CDATA[${qrCodeUrl}]]></qrCode>
    <urlChave>${obterUrlConsultaNfce()}</urlChave>
  </infNFeSupl>
</NFe>`;
}

function extrairIdentificacaoXmlNfce(xml = "") {
  const texto = String(xml || "");
  const numero = texto.match(/<nNF>(\d+)<\/nNF>/i)?.[1] || "";
  const serie = texto.match(/<serie>(\d+)<\/serie>/i)?.[1] || "";
  const chave =
    texto.match(/<chNFe>(\d{44})<\/chNFe>/i)?.[1] ||
    texto.match(/<infNFe\b[^>]*\bId=["']NFe(\d{44})["']/i)?.[1] ||
    "";

  return { numero, serie, chave };
}

function nomeArquivoXML(nota = {}, xml = "") {
  const identificacao = extrairIdentificacaoXmlNfce(xml);
  const serie = String(
    identificacao.serie ||
    nota.serie ||
    1
  ).padStart(3, "0");
  const numero = String(
    identificacao.numero ||
    nota.numero ||
    0
  ).padStart(9, "0");
  const chave = somenteDigitos(
    identificacao.chave ||
    nota.chaveAcesso ||
    nota.chave ||
    ""
  );

  // A chave é a identidade fiscal mais segura e evita nomes ambíguos.
  if (chave.length === 44) {
    return `NFCe_${numero}_${chave}.xml`;
  }

  return `${EMPRESA.cnpj}65${serie}${numero}.xml`;
}

// Geração ZIP e nomes do relatório movidos para services/xml-contabilidade.js

// ================= HTML CUPOM =================

function gerarHTML(nota) {
  const itens = (nota.itens || []).map((item) => {
    return `
<tr>
  <td class="desc">${esc(item.descricao)}</td>
  <td class="qtd">${Number(item.quantidade || 0).toLocaleString("pt-BR", { minimumFractionDigits: 0, maximumFractionDigits: 3 })}</td>
  <td class="vl">R$ ${moeda(item.valorTotal || 0)}</td>
</tr>
<tr>
  <td colspan="3" class="cod">${esc(item.ean || item.codigo || "-")}</td>
</tr>`;
  }).join("");

  const qtdItens = (nota.itens || []).reduce((s, item) => s + Number(item.quantidade || 0), 0);
  const chave = nota.chaveAcesso || nota.chave || nota.id || "";
  const chaveFormatada = String(chave).replace(/\D/g, "").replace(/(.{4})/g, "$1 ").trim();
  const protocolo = nota.protocolo || nota.sefaz?.nProt || "";
  const ambiente = NFCE_CONFIG.tpAmb === "1" ? "PRODUÇÃO" : "HOMOLOGAÇÃO";

  return `<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8">
<title>NFC-e ${nota.numero}</title>
<style>
*{box-sizing:border-box;}
body{margin:0;padding:0;background:#f4f4f4;color:#000;font-family:Arial, Helvetica, sans-serif;}
.cupom{width:80mm;max-width:80mm;margin:8px auto;background:#fff;padding:7px;font-size:11px;line-height:1.25;}
.center{text-align:center;}
.loja{font-size:20px;font-weight:900;letter-spacing:.4px;margin-bottom:3px;}
.empresa{font-size:10.5px;line-height:1.35;}
.sep{border-top:1px dashed #000;margin:7px 0;}
.titulo{text-align:center;font-size:12px;font-weight:900;line-height:1.25;margin:4px 0;}
.subtitulo{text-align:center;font-size:10px;line-height:1.25;}
.info{font-size:10.5px;line-height:1.5;}
table{width:100%;border-collapse:collapse;font-size:10.5px;}
th{border-bottom:1px solid #000;padding:3px 0;font-size:9.5px;text-align:left;}
td{padding:2px 0;vertical-align:top;}
.desc{width:auto;}
.qtd{width:35px;text-align:center;}
.vl{width:70px;text-align:right;font-weight:700;}
.cod{color:#555;font-size:9px;padding-bottom:4px;}
.linha{display:flex;justify-content:space-between;gap:10px;margin:3px 0;font-size:11px;}
.total{display:flex;justify-content:space-between;align-items:center;border-top:1px dashed #000;border-bottom:1px dashed #000;padding:6px 0;margin:6px 0;}
.total .label{font-size:15px;font-weight:900;}
.total .valor{font-size:18px;font-weight:900;}
.pagamento{font-size:10.5px;line-height:1.45;}
.chave{text-align:center;font-size:9.5px;word-break:break-word;line-height:1.35;}
.qrcode{text-align:center;margin:8px 0 5px;}
.qrcode img{width:112px;height:112px;}
.qr-info{font-size:9.5px;text-align:center;line-height:1.35;}
.msg{text-align:center;font-size:10.5px;line-height:1.45;}
.deus{font-size:12px;font-weight:900;}
.redes{margin-top:5px;font-size:10px;font-weight:700;}
.rodape{text-align:center;font-size:9px;line-height:1.35;color:#333;}
.btns{margin:12px auto;display:flex;justify-content:center;gap:8px;}
button{border:none;background:#111;color:#fff;padding:8px 12px;border-radius:6px;cursor:pointer;font-size:12px;}
@page{size:80mm auto;margin:2mm;}
@media print{body{background:#fff;}.cupom{width:80mm;max-width:80mm;margin:0 auto;}.btns{display:none;}}
</style>
</head>
<body>
<div class="cupom">
  <div class="center">
    <div class="loja">BELA MODAS</div>
    <div class="empresa">
      ${esc(EMPRESA.razao_social)}<br>
      CNPJ ${formatarCNPJ(EMPRESA.cnpj)} &nbsp; IE ${esc(EMPRESA.ie)}<br>
      ${esc(EMPRESA.logradouro)}, ${esc(EMPRESA.numero)} - ${esc(EMPRESA.bairro)}<br>
      ${esc(EMPRESA.cidade)}/${esc(EMPRESA.uf)} - CEP ${formatarCEP(EMPRESA.cep)}<br>
      Tel ${formatarTelefone(EMPRESA.fone)}
    </div>
  </div>
  <div class="sep"></div>
  <div class="titulo">DANFE NFC-e</div>
  <div class="subtitulo">Documento Auxiliar da Nota Fiscal de Consumidor Eletrônica</div>
  <div class="sep"></div>
  <div class="info">
    <strong>Nº:</strong> ${nota.numero} &nbsp; <strong>Série:</strong> ${nota.serie}<br>
    <strong>Emissão:</strong> ${esc(nota.dataEmissaoBR)}<br>
    <strong>Cliente:</strong> ${esc(nota.cliente?.nome || "Consumidor")}
  </div>
  <div class="sep"></div>
  <table>
    <thead><tr><th>Descrição</th><th class="qtd">Qtd</th><th class="vl">Total</th></tr></thead>
    <tbody>${itens}</tbody>
  </table>
  <div class="sep"></div>
  <div class="linha"><span>Qtd. itens</span><strong>${qtdItens}</strong></div>
  <div class="linha"><span>Subtotal</span><strong>R$ ${moeda(nota.subtotal || nota.total || 0)}</strong></div>
  <div class="linha"><span>Desconto</span><strong>R$ ${moeda(nota.desconto || 0)}</strong></div>
  <div class="total"><span class="label">TOTAL</span><span class="valor">R$ ${moeda(nota.total || 0)}</span></div>
  <div class="pagamento">
    <strong>Forma de pagamento:</strong> ${esc(nota.pagamento?.tipo || "DINHEIRO")}<br>
    <strong>Valor pago:</strong> R$ ${moeda(nota.pagamento?.valor || nota.total || 0)}
  </div>
  <div class="sep"></div>
  <div class="qrcode">${nota.qrCodeUrl ? `<img src="${gerarImagemQRCodeUrl(nota.qrCodeUrl)}" alt="QR Code NFC-e">` : "QR CODE NFC-e"}</div>
  <div class="qr-info">Consulte pela chave de acesso em:<br>${esc(obterUrlConsultaNfce())}</div>
  <div class="chave"><strong>CHAVE DE ACESSO</strong><br>${esc(chaveFormatada || chave)}</div>
  <div class="qr-info" style="margin-top:5px;">${protocolo ? `Protocolo: ${esc(protocolo)}<br>` : ""}Ambiente: ${esc(ambiente)} · XML 4.00</div>
  <div class="sep"></div>
  <div class="msg">
    <div class="deus">DEUS É FIEL</div>
    Agradecemos a preferência! Volte sempre!<br>
    Aceitamos trocas em até 15 dias mediante apresentação deste cupom.
    <div class="redes">@bela_modas9169<br>@belamodaspetro<br>WhatsApp (31) 99733-7304</div>
  </div>
  <div class="sep"></div>
  <div class="rodape">
    Documento emitido por ME/EPP optante pelo Simples Nacional.<br>
    ${textoHomologacao() ? esc(textoHomologacao()) + ".<br>" : ""}
    Impresso em ${esc(nota.dataEmissaoBR)}
  </div>
</div>
<div class="btns"><button onclick="window.print()">Imprimir</button><button onclick="window.close()">Fechar</button></div>
</body>
</html>`;
}

// Filtro e exportação contábil movidos para services/xml-contabilidade.js

// ================= ESTABILIDADE NFC-E =================

function notaJaAutorizada(nota = {}) {
  return !!(
    String(nota.status || "").toLowerCase() === "autorizada" ||
    String(nota.sefaz?.cStat || "") === "100" ||
    obterProtocoloAutorizacao(nota)
  );
}

function notaJaCancelada(nota = {}) {
  const status = String(nota.status || "").toLowerCase();
  return (
    status.includes("cancel") ||
    String(nota.cancelamento?.cStat || "") === "135" ||
    String(nota.cancelamento?.cStat || "") === "155"
  );
}

function criarResumoFiscal(nota = {}) {
  return {
    status: nota.status || "",
    numero: nota.numero || "",
    serie: nota.serie || "",
    chave: nota.chaveAcesso || nota.chave || "",
    protocolo: nota.protocolo || nota.sefaz?.nProt || "",
    autorizada: notaJaAutorizada(nota),
    cancelada: notaJaCancelada(nota),
    cStat: nota.sefaz?.cStat || "",
    xMotivo: nota.sefaz?.xMotivo || ""
  };
}


// ================= SEFAZ / AUTORIZAÇÃO NFC-E =================
//
// Camada preparada para transmissão SEFAZ.
// Segurança: enquanto SEFAZ_HABILITADA=false, não envia nada.

function gerarIdLoteNfce(nota = {}) {
  const numero = String(nota.numero || Date.now()).replace(/\D+/g, "");
  const base = String(SEFAZ_CONFIG.idLotePrefixo || "1") + numero;
  return base.slice(-15).padStart(15, "0");
}

function montarEnvelopeSoapNfeAutorizacao(xmlAssinado, idLote) {
  const xmlLimpo = String(xmlAssinado || "")
    .replace(/<\?xml[^>]*\?>/i, "")
    .trim();

  return `<?xml version="1.0" encoding="utf-8"?>
<soap12:Envelope xmlns:soap12="http://www.w3.org/2003/05/soap-envelope">
  <soap12:Body>
    <nfeDadosMsg xmlns="http://www.portalfiscal.inf.br/nfe/wsdl/NFeAutorizacao4">
      <enviNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00">
        <idLote>${esc(idLote)}</idLote>
        <indSinc>1</indSinc>
        ${xmlLimpo}
      </enviNFe>
    </nfeDadosMsg>
  </soap12:Body>
</soap12:Envelope>`;
}

function httpsPostComCertificado(url, body, headers = {}) {
  return new Promise(function(resolve, reject) {
    let credenciaisTls;

    try {
      // O PFX já foi lido pelo node-forge para assinar o XML. Para a conexão
      // HTTPS, usamos a chave e o certificado em PEM, evitando que o OpenSSL
      // do Node tente interpretar novamente o PKCS#12 e gere
      // "Unsupported PKCS12 PFX data".
      credenciaisTls = carregarCertificadoFiscal();
    } catch (err) {
      return reject(new Error("Não foi possível preparar o certificado para a conexão SEFAZ: " + err.message));
    }

    const parsed = new URL(url);

    console.log(`[SEFAZ] Conectando a ${parsed.hostname}:${parsed.port || 443} com certificado A1.`);

    const options = {
      protocol: parsed.protocol,
      hostname: parsed.hostname,
      port: parsed.port || 443,
      path: parsed.pathname + parsed.search,
      method: "POST",
      key: credenciaisTls.privateKeyPem,
      cert: credenciaisTls.certificatePem,
      rejectUnauthorized: true,
      timeout: SEFAZ_CONFIG.timeoutMs,
      headers: Object.assign({
        "Content-Type": "application/soap+xml; charset=utf-8",
        "Content-Length": Buffer.byteLength(body, "utf8")
      }, headers)
    };

    // Diagnóstico de transporte: registra exatamente o destino e os headers
    // enviados, sem expor chave privada, certificado ou senha.
    console.log("========== REQUISIÇÃO HTTPS SEFAZ ====================");
    console.log({
      method: options.method,
      url: parsed.toString(),
      protocol: options.protocol,
      hostname: options.hostname,
      port: options.port,
      path: options.path,
      timeoutMs: options.timeout,
      headers: options.headers,
      bodyBytes: Buffer.byteLength(body, "utf8")
    });
    console.log("======================================================");

    const req = https.request(options, function(res) {
      let chunks = "";
      res.setEncoding("utf8");

      res.on("data", function(chunk) {
        chunks += chunk;
      });

      res.on("end", function() {
        console.log("========== RESPOSTA HTTPS SEFAZ ======================");
        console.log({
          statusCode: res.statusCode,
          headers: res.headers,
          bodyBytes: Buffer.byteLength(chunks, "utf8")
        });
        console.log(chunks);
        console.log("======================================================");

        resolve({
          statusCode: res.statusCode,
          headers: res.headers,
          body: chunks
        });
      });
    });

    req.on("timeout", function() {
      req.destroy(new Error("Timeout ao conectar na SEFAZ."));
    });

    req.on("error", reject);
    req.write(body, "utf8");
    req.end();
  });
}

function extrairTagXml(texto, tag) {
  const re = new RegExp("<(?:\\w+:)?" + tag + "[^>]*>([\\s\\S]*?)</(?:\\w+:)?" + tag + ">", "i");
  const m = String(texto || "").match(re);
  return m ? m[1].trim() : "";
}

function extrairRetornoSefaz(xmlRetorno) {
  const xml = String(xmlRetorno || "");

  // A resposta pode trazer dois cStat:
  // - retEnviNFe: 104 (lote processado)
  // - protNFe/infProt: 100 (NFC-e autorizada)
  // O status real da nota deve vir de infProt, não do lote.
  const protMatch = xml.match(/<(?:\w+:)?protNFe\b[\s\S]*?<\/(?:\w+:)?protNFe>/i);
  const xmlProtocolo = protMatch ? protMatch[0] : "";

  const cStatLote = extrairTagXml(xml, "cStat");
  const xMotivoLote = extrairTagXml(xml, "xMotivo");

  const cStatProtocolo = xmlProtocolo ? extrairTagXml(xmlProtocolo, "cStat") : "";
  const xMotivoProtocolo = xmlProtocolo ? extrairTagXml(xmlProtocolo, "xMotivo") : "";

  const cStat = cStatProtocolo || cStatLote;
  const xMotivo = xMotivoProtocolo || xMotivoLote;
  const nRec = extrairTagXml(xml, "nRec");
  const nProt = extrairTagXml(xmlProtocolo || xml, "nProt");
  const chNFe = extrairTagXml(xmlProtocolo || xml, "chNFe");
  const dhRecbto = extrairTagXml(xmlProtocolo || xml, "dhRecbto");

  // Só existe autorização fiscal quando o protocolo individual da nota
  // retorna cStat 100 e traz número de protocolo. O cStat 104 significa
  // apenas que o lote foi processado e nunca deve virar status autorizado.
  const autorizado = cStatProtocolo === "100" && !!nProt;

  return {
    cStat,
    xMotivo,
    cStatLote,
    xMotivoLote,
    cStatProtocolo,
    xMotivoProtocolo,
    nRec,
    nProt,
    chNFe,
    dhRecbto,
    autorizado,
    recebido: cStatLote === "103" || cStatLote === "104" || !!nRec
  };
}

function montarNfeProc(xmlAssinado, xmlRetorno) {
  const protMatch = String(xmlRetorno || "").match(/<(?:\w+:)?protNFe\b[\s\S]*?<\/(?:\w+:)?protNFe>/i);
  if (!protMatch) return "";

  const nfeSemDecl = String(xmlAssinado || "").replace(/<\?xml[^>]*\?>/i, "").trim();

  return `<?xml version="1.0" encoding="UTF-8"?>
<nfeProc xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00">
${nfeSemDecl}
${protMatch[0]}
</nfeProc>`;
}

async function transmitirNfceSefaz(nota, xmlAssinado) {
  if (!SEFAZ_CONFIG.habilitada) {
    return {
      ok: false,
      transmitido: false,
      pendente_habilitacao: true,
      cStat: "",
      xMotivo: "SEFAZ ainda não habilitada no sistema. Configure SEFAZ_HABILITADA=true somente após liberar NFC-e na SEFAZ.",
      xmlRetorno: "",
      nfeProc: ""
    };
  }

  if (!SEFAZ_CONFIG.autorizacaoUrl) {
    return {
      ok: false,
      transmitido: false,
      pendente_configuracao: true,
      cStat: "",
      xMotivo: "SEFAZ_NFCE_AUTORIZACAO_URL não configurada no Render.",
      xmlRetorno: "",
      nfeProc: ""
    };
  }

  carregarCertificadoFiscal();

  const idLote = gerarIdLoteNfce(nota);
  const envelope = montarEnvelopeSoapNfeAutorizacao(xmlAssinado, idLote);

  const resposta = await httpsPostComCertificado(SEFAZ_CONFIG.autorizacaoUrl, envelope, {
    "SOAPAction": ""
  });

  const retorno = extrairRetornoSefaz(resposta.body);
  console.log(
    `[SEFAZ] NFC-e ${nota.numero}: HTTP ${resposta.statusCode} | cStat ${retorno.cStat || "?"} | ${retorno.xMotivo || "sem motivo"}${retorno.nProt ? ` | protocolo ${retorno.nProt}` : ""}`
  );
  const nfeProc = retorno.autorizado ? montarNfeProc(xmlAssinado, resposta.body) : "";

  return {
    ok: resposta.statusCode >= 200 && resposta.statusCode < 300,
    transmitido: true,
    idLote,
    httpStatus: resposta.statusCode,
    ...retorno,
    xmlRetorno: resposta.body,
    nfeProc
  };
}

async function obterXmlAssinadoPersistido(nota = {}) {
  if (nota.xml_assinado_conteudo) return String(nota.xml_assinado_conteudo);

  if (!API_BELA_SHEETS) return "";

  try {
    const mes = nota.mesRef || dataMesRef(nota.dataEmissaoIso || nota.dataEmissao || Date.now());
    const rows = await listarXmlMesRemoto(mes);
    const registro = rows.find(row => String(row.id || "") === String(nota.id || ""));
    return String(registro?.xml || "");
  } catch (e) {
    console.warn(`[SEFAZ] Não foi possível recuperar o XML assinado da NFC-e ${nota.numero || nota.id}: ${e.message}`);
    return "";
  }
}

function montarNfeProcDaConsulta(xmlAssinado, xmlConsulta) {
  const infProtMatch = String(xmlConsulta || "").match(/<(?:\w+:)?infProt\b[\s\S]*?<\/(?:\w+:)?infProt>/i);
  if (!infProtMatch || !xmlAssinado) return "";

  const nfeSemDecl = String(xmlAssinado).replace(/<\?xml[^>]*\?>/i, "").trim();
  const infProt = infProtMatch[0];

  return `<?xml version="1.0" encoding="UTF-8"?>\n<nfeProc xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00">\n${nfeSemDecl}\n<protNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00">${infProt}</protNFe>\n</nfeProc>`;
}

function retornoSefazDaConsulta(nota, consulta, xmlAssinado = "") {
  const autorizacao = consulta?.autorizacao || {};
  const cStat = String(autorizacao.cStat || consulta?.cStat || "").trim();
  const xMotivo = String(autorizacao.xMotivo || consulta?.xMotivo || "").trim();
  const autorizado = cStat === "100" && !!autorizacao.nProt;

  return {
    ok: !!consulta?.ok,
    transmitido: true,
    resultadoIncerto: false,
    consultaAutomatica: true,
    httpStatus: consulta?.httpStatus || "",
    cStat,
    xMotivo,
    cStatLote: consulta?.cStat || "",
    cStatProtocolo: autorizacao.cStat || "",
    xMotivoProtocolo: autorizacao.xMotivo || "",
    nProt: autorizacao.nProt || "",
    chNFe: autorizacao.chNFe || consulta?.chNFe || nota.chaveAcesso || nota.chave || "",
    dhRecbto: autorizacao.dhRecbto || "",
    autorizado,
    xmlRetorno: consulta?.xmlRetorno || "",
    nfeProc: autorizado ? montarNfeProcDaConsulta(xmlAssinado, consulta.xmlRetorno) : ""
  };
}

function consultaSefazEhDefinitiva(consulta = {}) {
  const cStatProtocolo = String(consulta.autorizacao?.cStat || "").trim();

  // A existência de infProt significa que a SEFAZ já definiu o destino
  // daquela chave, seja autorização, rejeição ou outro resultado fiscal.
  if (cStatProtocolo) return true;

  // Sem infProt, códigos como 217/108/109 indicam que a consulta ainda não
  // conseguiu obter a situação definitiva. Continuamos consultando.
  return false;
}

async function marcarNfceAguardandoConsultaSefaz(nota, reserva, erro = "") {
  const atual = await lerNotaLocal(nota.id) || nota;

  atual.status = "pendente_sefaz";
  atual.sefaz = Object.assign({}, atual.sefaz || {}, {
    transmitido: true,
    autorizado: false,
    resultadoIncerto: true,
    aguardandoConsulta: true,
    cStat: "",
    xMotivo: "A transmissão foi iniciada, mas a resposta fiscal não chegou. A SEFAZ será consultada automaticamente.",
    erroTransporte: String(erro || ""),
    atualizadoEm: new Date().toISOString()
  });

  atual.reservaNfce = {
    numero: Number(reserva?.numero || atual.numero || 0),
    serie: Number(reserva?.serie || atual.serie || 1),
    token: String(reserva?.token || ""),
    vendaId: String(reserva?.vendaId || atual.vendaId || atual.id || "")
  };

  atual.resumoFiscal = criarResumoFiscal(atual);
  await salvarNota(atual);

  if (API_BELA_SHEETS) {
    try {
      await salvarXmlNfceRemoto(atual, atual.xml_assinado_conteudo || atual.xml || "");
    } catch (e) {
      console.error("⚠ não foi possível persistir o estado pendente no Apps Script:", e.message);
    }
  }

  try {
    await bloquearNumeroNfceRemoto(atual.reservaNfce,
      `Resultado fiscal incerto após transmissão: ${String(erro || "sem detalhe")}`
    );
  } catch (e) {
    console.error("❌ Falha ao bloquear a numeração durante resultado incerto:", e.message);
  }

  return atual;
}

async function concluirMonitoramentoNfceSefaz(nota, reserva, consulta) {
  const xmlAssinado = await obterXmlAssinadoPersistido(nota);
  const retorno = retornoSefazDaConsulta(nota, consulta, xmlAssinado);
  const atualizada = await salvarRetornoSefazLocal(nota, retorno);

  const reservaEfetiva = reserva || nota.reservaNfce || null;
  if (reservaEfetiva?.token) {
    const finalizacao = await finalizarReservaAposRetornoSefaz(reservaEfetiva, retorno);
    if (!finalizacao.ok) throw new Error("Resultado fiscal salvo; finalização da reserva ainda pendente.");
  } else {
    console.warn(`[SEFAZ] NFC-e ${nota.numero}: resultado concluído, mas não foi encontrada a reserva persistida para finalizar.`);
  }

  atualizada.reservaNfce = Object.assign({}, atualizada.reservaNfce || {}, {
    resolvidaEm: new Date().toISOString()
  });
  atualizada.sefaz = Object.assign({}, atualizada.sefaz || {}, {
    aguardandoConsulta: false,
    resultadoIncerto: false,
    consultaAutomatica: true
  });
  await salvarNota(atualizada);

  return { atualizada, retorno };
}

async function monitorarNfceAteResultado(idNota) {
  const id = String(idNota || "").trim();
  if (!id) return;

  if (monitoramentosNfceSefaz.has(id)) {
    return monitoramentosNfceSefaz.get(id);
  }

  const tarefa = (async () => {
    console.log(`[SEFAZ-MONITOR] Iniciado para NFC-e ${id}. Intervalo ${SEFAZ_CONSULTA_INTERVAL_MS} ms.`);

    while (true) {
      let nota = await lerNotaCompleta(id);

      if (!nota) {
        console.warn(`[SEFAZ-MONITOR] NFC-e ${id} não encontrada. Nova tentativa em ${SEFAZ_CONSULTA_INTERVAL_MS} ms.`);
        await new Promise(resolve => setTimeout(resolve, SEFAZ_CONSULTA_INTERVAL_MS));
        continue;
      }

      if (nota.status === "autorizada" || nota.sefaz?.autorizado === true) {
        console.log(`[SEFAZ-MONITOR] NFC-e ${nota.numero} já consta como autorizada. Monitoramento encerrado.`);
        return nota;
      }

      try {
        const consulta = await consultarSituacaoNfceSefaz(nota);

        if (consultaSefazEhDefinitiva(consulta)) {
          const reserva = nota.reservaNfce || null;
          const resultado = await concluirMonitoramentoNfceSefaz(nota, reserva, consulta);
          console.log(
            `[SEFAZ-MONITOR] NFC-e ${nota.numero} concluída: cStat=${resultado.retorno.cStat || ""} ` +
            `autorizada=${resultado.retorno.autorizado ? "sim" : "não"}.`
          );
          return resultado.atualizada;
        }

        console.log(
          `[SEFAZ-MONITOR] NFC-e ${nota.numero} ainda sem protocolo definitivo: ` +
          `cStatConsulta=${consulta.cStat || ""} ${consulta.xMotivo || ""}.`
        );
      } catch (e) {
        console.warn(`[SEFAZ-MONITOR] Falha na consulta da NFC-e ${nota.numero}: ${e.message}`);
      }

      await new Promise(resolve => setTimeout(resolve, SEFAZ_CONSULTA_INTERVAL_MS));
    }
  })().finally(() => {
    monitoramentosNfceSefaz.delete(id);
  });

  monitoramentosNfceSefaz.set(id, tarefa);
  return tarefa;
}

async function iniciarMonitoramentoPendentesNfce() {
  try {
    const ids = new Set();
    const locais = await listarNotasLocal();

    for (const nota of locais) {
      if (nota?.sefaz?.aguardandoConsulta === true || nota?.sefaz?.resultadoIncerto === true || nota?.status === "pendente_sefaz") {
        if (nota.id) ids.add(String(nota.id));
      }
    }

    if (API_BELA_SHEETS) {
      try {
        const remotas = await listarNfceNotasRemotas({});
        for (const resumo of remotas) {
          if (!resumo?.id || !String(resumo.status || "").toLowerCase().includes("pendente")) continue;

          try {
            const nota = await getNfceNotaRemota(resumo.id);
            if (nota?.sefaz?.aguardandoConsulta === true || nota?.sefaz?.resultadoIncerto === true || nota?.status === "pendente_sefaz") {
              ids.add(String(nota.id));
            }
          } catch (e) {
            console.warn(`[SEFAZ-MONITOR] Não foi possível recuperar a NFC-e ${resumo.id} do Apps Script: ${e.message}`);
          }
        }
      } catch (e) {
        console.warn(`[SEFAZ-MONITOR] Falha ao procurar pendências no Apps Script: ${e.message}`);
      }
    }

    if (!ids.size) {
      console.log("[SEFAZ-MONITOR] Nenhuma NFC-e pendente encontrada na inicialização.");
      return;
    }

    console.log(`[SEFAZ-MONITOR] Retomando ${ids.size} NFC-e(s) pendente(s) após inicialização.`);
    for (const id of ids) {
      monitorarNfceAteResultado(id).catch(e => {
        console.error(`[SEFAZ-MONITOR] Erro inesperado ao monitorar ${id}:`, e.message);
      });
    }
  } catch (e) {
    console.error("❌ Falha ao iniciar monitoramento automático de NFC-e:", e.message);
  }
}

async function salvarRetornoSefazLocal(nota, retornoSefaz) {
  const atual = await lerNotaLocal(nota.id) || nota;

  atual.sefaz = {
    transmitido: !!retornoSefaz.transmitido,
    autorizado: !!retornoSefaz.autorizado,
    cStat: retornoSefaz.cStat || "",
    xMotivo: retornoSefaz.xMotivo || "",
    nRec: retornoSefaz.nRec || "",
    nProt: retornoSefaz.nProt || "",
    chNFe: retornoSefaz.chNFe || "",
    dhRecbto: retornoSefaz.dhRecbto || "",
    httpStatus: retornoSefaz.httpStatus || "",
    atualizadoEm: new Date().toISOString(),
    cStatProtocolo: retornoSefaz.cStatProtocolo || ""
  };

  if (retornoSefaz.autorizado) {
    atual.status = "autorizada";
    atual.protocolo = retornoSefaz.nProt || "";
    atual.xml_autorizado = retornoSefaz.nfeProc || "";
    atual.autorizada_em = new Date().toISOString();
  } else if (retornoSefaz.transmitido) {
    atual.status = retornoSefaz.cStat ? "rejeitada" : "pendente";
  }

  atual.resumoFiscal = criarResumoFiscal(atual);

  await salvarNota(atual);

  // Atualiza no Apps Script a mesma nota após o retorno da SEFAZ.
  // Isso preserva protocolo, cStat e XML autorizado para cancelamento/reimpressão.
  if (API_BELA_SHEETS) {
    let ultimoErro = null;

    for (let tentativa = 1; tentativa <= 3; tentativa++) {
      try {
        await salvarXmlNfceRemoto(
          atual,
          atual.xml_autorizado || atual.xml || ""
        );
        ultimoErro = null;
        break;
      } catch (e) {
        ultimoErro = e;
        if (tentativa < 3) {
          await new Promise(resolve => setTimeout(resolve, tentativa * 1000));
        }
      }
    }

    if (ultimoErro) {
      console.error(
        "⚠ autorização salva localmente, mas não foi atualizada no Apps Script:",
        ultimoErro.message
      );
    }
  }

  return atual;
}





// ================= VALIDAÇÃO XSD EVENTO DE CANCELAMENTO =================


function obterUrlConsultaProtocoloSefaz() {
  if (SEFAZ_CONFIG.consultaUrl) {
    return SEFAZ_CONFIG.consultaUrl;
  }

  // Tenta aproveitar o mesmo host/caminho configurado para Recepção de Evento.
  // Exemplo:
  // .../NFeRecepcaoEvento4 -> .../NFeConsultaProtocolo4
  if (SEFAZ_CONFIG.eventoUrl) {
    const inferida = String(SEFAZ_CONFIG.eventoUrl)
      .replace(/NFeRecepcaoEvento4/gi, "NFeConsultaProtocolo4")
      .replace(/RecepcaoEvento4/gi, "NFeConsultaProtocolo4");

    if (inferida !== SEFAZ_CONFIG.eventoUrl) {
      return inferida;
    }
  }

  return "";
}

function montarEnvelopeSoapConsultaProtocolo(chave) {
  const chaveLimpa = somenteDigitos(chave || "");

  if (chaveLimpa.length !== 44) {
    throw new Error("Chave de acesso inválida para consulta na SEFAZ.");
  }

  return `<?xml version="1.0" encoding="utf-8"?>
<soap12:Envelope xmlns:soap12="http://www.w3.org/2003/05/soap-envelope">
  <soap12:Body>
    <nfeDadosMsg xmlns="http://www.portalfiscal.inf.br/nfe/wsdl/NFeConsultaProtocolo4">
      <consSitNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00">
        <tpAmb>${NFCE_CONFIG.tpAmb}</tpAmb>
        <xServ>CONSULTAR</xServ>
        <chNFe>${chaveLimpa}</chNFe>
      </consSitNFe>
    </nfeDadosMsg>
  </soap12:Body>
</soap12:Envelope>`;
}

function nomeLocalXml(no) {
  return no
    ? (no.localName || String(no.nodeName || "").split(":").pop())
    : "";
}

function textoFilhoDiretoXml(elemento, nomeTag) {
  if (!elemento) return "";

  for (let i = 0; i < elemento.childNodes.length; i++) {
    const filho = elemento.childNodes[i];
    if (filho.nodeType === 1 && nomeLocalXml(filho) === nomeTag) {
      return String(filho.textContent || "").trim();
    }
  }

  return "";
}

function primeiroDescendenteXml(elemento, nomeTag) {
  if (!elemento) return null;

  const todos = elemento.getElementsByTagName("*");
  for (let i = 0; i < todos.length; i++) {
    if (nomeLocalXml(todos[i]) === nomeTag) {
      return todos[i];
    }
  }

  return null;
}

function extrairConsultaProtocoloSefaz(xmlRetorno) {
  const xml = String(xmlRetorno || "");
  const doc = new DOMParser().parseFromString(xml, "text/xml");
  const todos = doc.getElementsByTagName("*");

  let retConsSitNFe = null;

  for (let i = 0; i < todos.length; i++) {
    if (nomeLocalXml(todos[i]) === "retConsSitNFe") {
      retConsSitNFe = todos[i];
      break;
    }
  }

  if (!retConsSitNFe) {
    throw new Error("A SEFAZ respondeu sem a tag retConsSitNFe.");
  }

  const protocoloNFe = primeiroDescendenteXml(retConsSitNFe, "infProt");

  const autorizacao = protocoloNFe
    ? {
        cStat: textoFilhoDiretoXml(protocoloNFe, "cStat"),
        xMotivo: textoFilhoDiretoXml(protocoloNFe, "xMotivo"),
        chNFe: textoFilhoDiretoXml(protocoloNFe, "chNFe"),
        nProt: textoFilhoDiretoXml(protocoloNFe, "nProt"),
        dhRecbto: textoFilhoDiretoXml(protocoloNFe, "dhRecbto")
      }
    : null;

  const eventos = [];

  for (let i = 0; i < todos.length; i++) {
    const nome = nomeLocalXml(todos[i]);
    if (nome !== "procEventoNFe" && nome !== "retEvento") continue;

    const infEvento = primeiroDescendenteXml(todos[i], "infEvento");
    if (!infEvento) continue;

    const evento = {
      cStat: textoFilhoDiretoXml(infEvento, "cStat"),
      xMotivo: textoFilhoDiretoXml(infEvento, "xMotivo"),
      chNFe: textoFilhoDiretoXml(infEvento, "chNFe"),
      tpEvento: textoFilhoDiretoXml(infEvento, "tpEvento"),
      xEvento: textoFilhoDiretoXml(infEvento, "xEvento"),
      nSeqEvento: textoFilhoDiretoXml(infEvento, "nSeqEvento"),
      nProt: textoFilhoDiretoXml(infEvento, "nProt"),
      dhRegEvento: textoFilhoDiretoXml(infEvento, "dhRegEvento")
    };

    const duplicado = eventos.some(item =>
      item.tpEvento === evento.tpEvento &&
      item.nSeqEvento === evento.nSeqEvento &&
      item.nProt === evento.nProt
    );

    if (!duplicado) eventos.push(evento);
  }

  const cStatConsulta = textoFilhoDiretoXml(retConsSitNFe, "cStat");
  const xMotivoConsulta = textoFilhoDiretoXml(retConsSitNFe, "xMotivo");

  const cancelamentos = eventos.filter(evento =>
    evento.tpEvento === "110111" ||
    String(evento.xEvento || "").toUpperCase().includes("CANCEL")
  );

  const canceladaPorEvento = cancelamentos.some(evento =>
    evento.cStat === "135" ||
    evento.cStat === "155" ||
    !!evento.nProt ||
    String(evento.xMotivo || "").toUpperCase().includes("REGISTRADO")
  );

  const canceladaPorSituacao =
    cStatConsulta === "101" ||
    String(xMotivoConsulta || "").toUpperCase().includes("CANCELAMENTO");

  return {
    tpAmb: textoFilhoDiretoXml(retConsSitNFe, "tpAmb"),
    verAplic: textoFilhoDiretoXml(retConsSitNFe, "verAplic"),
    cStat: cStatConsulta,
    xMotivo: xMotivoConsulta,
    chNFe: textoFilhoDiretoXml(retConsSitNFe, "chNFe"),
    autorizacao,
    eventos,
    cancelamentos,
    cancelada: canceladaPorEvento || canceladaPorSituacao
  };
}

async function consultarSituacaoNfceSefaz(nota = {}) {
  if (!SEFAZ_CONFIG.habilitada) {
    throw new Error("SEFAZ ainda não habilitada no sistema.");
  }

  const consultaUrl = obterUrlConsultaProtocoloSefaz();

  if (!consultaUrl) {
    throw new Error(
      "URL de consulta não configurada. Defina SEFAZ_NFCE_CONSULTA_URL no Render."
    );
  }

  const chave = somenteDigitos(nota.chaveAcesso || nota.chave || "");
  const envelope = montarEnvelopeSoapConsultaProtocolo(chave);

  console.log(`→ Consulta SEFAZ NFC-e ${nota.numero || ""} | chave ${chave}`);

  const resposta = await httpsPostComCertificado(consultaUrl, envelope, {
    "SOAPAction": ""
  });

  console.log("================ RETORNO CONSULTA SEFAZ ================");
  console.log(resposta.body);
  console.log("========================================================");

  const dados = extrairConsultaProtocoloSefaz(resposta.body);
  const httpOk = resposta.statusCode >= 200 && resposta.statusCode < 300;

  return {
    ok: httpOk,
    transmitido: true,
    httpStatus: resposta.statusCode,
    consultaUrl,
    ...dados,
    xmlRetorno: resposta.body
  };
}


function obterTokenAdministrativo(req) {
  const cabecalho = String(req.headers["x-bela-admin-token"] || "").trim();
  const bearer = String(req.headers.authorization || "").match(/^Bearer\s+(.+)$/i)?.[1] || "";
  const query = String(req.query?.token || "").trim();
  const corpo = String(req.body?.adminToken || "").trim();
  return cabecalho || bearer || query || corpo;
}

function protegerModuloConferencia(req, res, next) {
  // Compatibilidade: sem BELA_ADMIN_TOKEN, o módulo continua funcionando
  // como antes. O Render registra um aviso para lembrar que a proteção está
  // disponível e ainda não foi ativada.
  if (!BELA_ADMIN_TOKEN) return next();

  const recebido = obterTokenAdministrativo(req);
  const esperado = Buffer.from(BELA_ADMIN_TOKEN);
  const informado = Buffer.from(recebido);

  const valido =
    esperado.length === informado.length &&
    crypto.timingSafeEqual(esperado, informado);

  if (!valido) {
    return res.status(401).json({
      ok: false,
      error: "Token administrativo inválido ou não informado."
    });
  }

  return next();
}


// Conferência fiscal registrada pelo módulo externo.


const conferenciaFiscal = registrarConferenciaFiscal({
  app,
  crypto,
  API_BELA_SHEETS,
  BELA_ADMIN_TOKEN,
  protegerModuloConferencia,
  SEFAZ_CONFIG,
  SEFAZ_ENDPOINTS_MG,
  somenteDigitos,
  httpsPostComCertificado,
  extrairConsultaProtocoloSefaz,
  listarNfceNotasRemotas,
  listarNotasLocal,
  lerNotaCompleta,
  salvarNota,
  salvarXmlNfceRemoto,
  salvarCancelamentoNfceRemoto,
  extrairIdentificacaoXmlNfce
});

consultarSituacaoFiscalOficial =
  conferenciaFiscal.consultarChaveConferenciaFiscal;

if (
  typeof consultarSituacaoFiscalOficial !== "function" ||
  typeof conferenciaFiscal.extrairXmlPersistidoConferencia !== "function"
) {
  throw new Error(
    "Contrato entre Conferência Fiscal e Relatório XML não foi inicializado."
  );
}

registrarXmlContabilidade({
  app,
  API_BELA_SHEETS,
  normalizarMes,
  somenteDigitos,
  extrairIdentificacaoXmlNfce,
  nomeArquivoXML,
  listarXmlMesRemoto,
  listarXmlPeriodoRemoto,
  listarNfceNotasRemotas,
  getNfceNotaRemota,
  extrairXmlPersistidoConferencia:
    conferenciaFiscal.extrairXmlPersistidoConferencia,
  listarNotasLocal,
  consultarSituacaoFiscalOficial
});

registrarInutilizacaoFiscal({
  app,
  protegerModuloConferencia,
  NFCE_CONFIG,
  EMPRESA,
  SEFAZ_CONFIG,
  carregarCertificadoFiscal,
  httpsPostComCertificado,
  extrairTagXml,
  listarNfceNotasRemotas,
  registrarInutilizacaoNfceRemoto,
  listarInutilizacoesNfceRemotas
});

// ================= CANCELAMENTO NFC-E =================
//
// Preparado para cancelamento por evento 110111.
// Segurança: enquanto SEFAZ_HABILITADA=false, não transmite cancelamento.


// Inicializa o módulo de cancelamento com as dependências já usadas pelo servidor.
// A emissão permanece no server.js sem alteração de lógica.
const {
  motivoCancelamentoValido,
  obterProtocoloAutorizacao,
  notaEstaAutorizadaParaCancelar,
  gerarXmlEventoCancelamento,
  tentarAssinarXmlEvento,
  transmitirCancelamentoSefaz,
  salvarCancelamentoLocal
} = criarServicoCancelamento({
  NFCE_CONFIG,
  EMPRESA,
  SEFAZ_CONFIG,
  esc,
  formatarDhEmi,
  compactarXmlAntesDaAssinatura,
  carregarCertificadoFiscal,
  extrairTagXml,
  httpsPostComCertificado,
  lerNotaLocal,
  salvarNota,
  notaJaCancelada
});

// ================= ROTAS =================

app.get("/", (req, res) => {
  res.send("API Bela Modas online");
});

app.get("/health", async (req, res) => {
  let remoto = null;
  if (API_BELA_SHEETS) {
    try {
      remoto = await obterNumeroNfceRemoto();
    } catch (e) {
      remoto = { erro: e.message };
    }
  }

  let totalRemoto = null;
  try {
    const notasRemotas = API_BELA_SHEETS ? await listarNfceNotasRemotas({}) : [];
    totalRemoto = notasRemotas.length;
  } catch {
    totalRemoto = null;
  }

  const notasLocal = await listarNotasLocal();

  res.json({
    status: "ok",
    empresa: EMPRESA.nome_fantasia,
    total_notas_local: notasLocal.length,
    total_notas_remoto: totalRemoto,
    proximo_numero_local: sequencial,
    proximo_numero_remoto: remoto?.numero ?? null,
    serie_remota: remoto?.serie ?? null,
    apps_script_configurado: !!API_BELA_SHEETS,
    certificado: certificado ? true : false,
    cert_password_configurada: !!CERT_PASSWORD,
    assinatura_xml_disponivel: certificado && CERT_PASSWORD ? true : false
  });
});

app.get("/certificado/status", (req, res) => {
  res.json({
    ok: certificado ? true : false,
    mensagem: certificado ? "certificado carregado" : "certificado nao encontrado"
  });
});

app.get("/assinatura/status", (req, res) => {
  try {
    carregarCertificadoFiscal();
    res.json({
      ok: true,
      certificado: true,
      senha_configurada: !!CERT_PASSWORD,
      assinatura_disponivel: true
    });
  } catch (e) {
    res.status(400).json({
      ok: false,
      certificado: !!certificado,
      senha_configurada: !!CERT_PASSWORD,
      assinatura_disponivel: false,
      error: e.message
    });
  }
});

app.get("/assinatura/debug", (req, res) => {
  res.json({
    ok: true,
    certificado_carregado: !!certificado,
    tamanho_certificado_bytes: certificado ? certificado.length : 0,
    senha_configurada: !!CERT_PASSWORD,
    usando_certificado_base64_env: !!CERTIFICADO_BASE64,
    tem_arquivo_certificado: fs.existsSync(CERT_PATH)
  });
});


app.get("/xsd/status", (req, res) => {
  try {
    carregarSchemaNfe();
    res.json({
      ok: true,
      pasta: SCHEMAS_NFE_DIR,
      schema_principal: schemaNfePathCache,
      carregado: true
    });
  } catch (e) {
    res.status(500).json({
      ok: false,
      pasta: SCHEMAS_NFE_DIR,
      carregado: false,
      error: e.message
    });
  }
});

app.get("/sefaz/status", (req, res) => {
  res.json({
    ok: true,
    uf: SEFAZ_CONFIG.uf,
    ambiente: SEFAZ_CONFIG.ambiente,
    habilitada: SEFAZ_CONFIG.habilitada,
    autorizacao_url_configurada: !!SEFAZ_CONFIG.autorizacaoUrl,
    evento_url_configurada: !!SEFAZ_CONFIG.eventoUrl,
    certificado_carregado: !!certificado,
    senha_configurada: !!CERT_PASSWORD,
    pronto_para_transmitir: !!(SEFAZ_CONFIG.habilitada && SEFAZ_CONFIG.autorizacaoUrl && certificado && CERT_PASSWORD),
    aviso: SEFAZ_CONFIG.habilitada
      ? "SEFAZ habilitada para tentativa de transmissão."
      : "SEFAZ ainda bloqueada por segurança. Configure SEFAZ_HABILITADA=true apenas quando liberar NFC-e na SEFAZ."
  });
});

function atualizarDataHoraReenvioNfce(nota) {
  if (!nota) return nota;

  const autorizado =
    nota.status === "autorizada" ||
    nota.sefaz?.autorizado === true ||
    String(nota.sefaz?.cStat || "") === "100" ||
    !!(nota.protocolo || nota.sefaz?.nProt);

  if (autorizado) {
    throw new Error("NFC-e já autorizada. O reenvio foi bloqueado para evitar duplicidade.");
  }

  const dataAnterior = nota.dataEmissaoIso || "";
  const chaveAnterior = somenteDigitos(nota.chaveAcesso || nota.chave || "");
  const agoraIso = new Date().toISOString();

  nota.dataEmissaoIso = agoraIso;
  nota.dataEmissaoBR = agoraBR();
  nota.mesRef = dataMesRef(agoraIso);
  nota.diaRef = dataDiaRef(agoraIso);

  // A chave contém ano e mês. Se o reenvio ocorrer em outro mês,
  // gera nova chave para manter coerência com a nova dhEmi.
  const aammAnterior = chaveAnterior.slice(2, 6);
  const aammAtual = agoraIso.slice(2, 7).replace("-", "");

  if (!chaveAnterior || aammAnterior !== aammAtual) {
    nota.cNF = gerarCodigoNumerico(nota.numero, nota.id || nota.vendaId || Date.now());
    const novaChave = gerarChaveAcesso({
      dataEmissaoIso: agoraIso,
      numero: nota.numero,
      serie: nota.serie || 1,
      cNF: nota.cNF
    });

    nota.chaveAcesso = novaChave;
    nota.chave = novaChave;
    nota.cDV = novaChave.slice(-1);
    nota.qrCodeUrl = gerarUrlQRCodeNfce({ chaveAcesso: novaChave });
  }

  console.log(
    `[NFC-e] Data-hora atualizada para reenvio: ${dataAnterior || "sem data"} -> ${agoraIso}`
  );

  return nota;
}

app.post("/nfce/:id/enviar-sefaz", async (req, res) => {
  try {
    const nota = await lerNotaCompleta(req.params.id);
    if (!nota) {
      console.warn(`[NFC-e] Nota ${req.params.id} não encontrada. Tentando recriar pela venda original.`);

      const recriacao = await recriarEEmitirNfcePorVenda(req.params.id);
      if (!recriacao) {
        return res.status(404).json({
          ok: false,
          error: "Nota e venda original não encontradas. Não foi possível recriar a NFC-e."
        });
      }

      return res.status(recriacao.status).json(recriacao.dados);
    }

    // Erro local ou rejeição oficial libera a numeração. No reenvio, a venda
    // volta ao fluxo normal e usa o número atualmente disponível. Se nenhuma
    // outra nota o consumiu, o mesmo número será naturalmente reutilizado.
    if (notaLocalSemTransmissaoPodeSerRecriada(nota)) {
      const vendaId = String(nota.vendaId || req.params.id);
      console.warn(
        `[NFC-e] Tentativa ${req.params.id} não consumiu numeração fiscal. ` +
        `Recriando pela venda ${vendaId} com o próximo número disponível.`
      );

      const recriacao = await recriarEEmitirNfcePorVenda(vendaId, nota);
      if (recriacao) {
        recriacao.dados.tentativa_local_descartada = true;
        recriacao.dados.id_tentativa_anterior = String(req.params.id);
        return res.status(recriacao.status).json(recriacao.dados);
      }

      console.warn(
        `[NFC-e] Venda ${vendaId} não encontrada para recriação. ` +
        "Mantendo o fluxo da nota existente."
      );
    }

    const cStatAtual = String(nota.sefaz?.cStat || nota.cStat || "").trim();
    const respostaFiscalIncerta = nota.sefaz?.transmitido === true && !cStatAtual;

    if (respostaFiscalIncerta) {
      return res.status(409).json({
        ok: false,
        pendente_consulta_sefaz: true,
        error: "A transmissão anterior ficou sem resultado fiscal conclusivo. Consulte a chave na SEFAZ antes de reenviar ou liberar este número."
      });
    }

    const numeroOcupado = await numeroNfceOcupadoPorOutraAutorizada(nota);
    const duplicidadeSefaz = notaTemRejeicaoDuplicidade(nota);
    if (numeroOcupado || duplicidadeSefaz) {
      const vendaId = String(nota.vendaId || req.params.id);
      console.warn(
        `[NFC-e] Número ${nota.numero} já está ocupado/duplicado. ` +
        `Recriando a venda ${vendaId} pelo fluxo de numeração disponível.`
      );
      const recriacao = await recriarEEmitirNfcePorVenda(vendaId, nota);
      if (recriacao) {
        recriacao.dados.renumerada = true;
        recriacao.dados.numeroAnterior = nota.numero;
        return res.status(recriacao.status).json(recriacao.dados);
      }
      return res.status(409).json({
        ok: false,
        error: "A numeração desta tentativa está ocupada e a venda original não foi encontrada para recriação segura."
      });
    }

    const foiRenumerada = false;
    atualizarDataHoraReenvioNfce(nota);
    await salvarNota(nota);

    const xmlOriginal = gerarXML(nota);
    const assinatura = tentarAssinarXmlNFe(xmlOriginal);

    if (!assinatura.assinado) {
      return res.status(400).json({
        ok: false,
        error: "XML não foi assinado. Não é seguro enviar para a SEFAZ.",
        erro_assinatura: assinatura.erro
      });
    }

    try {
      if (API_BELA_SHEETS) {
        await salvarXmlNfceRemoto(nota, assinatura.xml, 20000);
      }
    } catch (e) {
      console.warn("⚠ não foi possível atualizar o XML de reenvio no Apps Script:", e.message);
    }

    const validacaoXsd = validarXmlNfeContraXsd(assinatura.xml);
    if (!validacaoXsd.valido) {
      return res.status(400).json({
        ok: false,
        error: "XML assinado inválido no schema XSD. A NFC-e não foi enviada à SEFAZ.",
        erros_xsd: validacaoXsd.erros,
        schema_xsd: validacaoXsd.schema ? path.basename(validacaoXsd.schema) : ""
      });
    }

    const idadeReenvioMs = Date.now() - Date.parse(nota.dataEmissaoIso);
    if (!Number.isFinite(idadeReenvioMs) || idadeReenvioMs < 0 || idadeReenvioMs > 120000) {
      throw new Error("Data-hora fiscal fora da margem de segurança. Reenvio não transmitido.");
    }
    const retornoSefaz = await transmitirNfceSefaz(nota, assinatura.xml);
    await salvarRetornoSefazLocal(nota, retornoSefaz);

    res.json({
      ok: retornoSefaz.ok,
      transmitido: retornoSefaz.transmitido,
      autorizado: retornoSefaz.autorizado,
      pendente_habilitacao: !!retornoSefaz.pendente_habilitacao,
      pendente_configuracao: !!retornoSefaz.pendente_configuracao,
      cStat: retornoSefaz.cStat,
      xMotivo: retornoSefaz.xMotivo,
      nRec: retornoSefaz.nRec,
      nProt: retornoSefaz.nProt,
      chNFe: retornoSefaz.chNFe,
      dhRecbto: retornoSefaz.dhRecbto,
      httpStatus: retornoSefaz.httpStatus || null,
      renumerada: !!foiRenumerada,
      numeroAnterior: foiRenumerada ? nota.numero_anterior : null,
      numeroAtual: nota.numero,
      chaveAtual: nota.chaveAcesso || nota.chave
    });
  } catch (e) {
    res.status(400).json({
      ok: false,
      error: e.message || "Erro ao enviar NFC-e para SEFAZ."
    });
  }
});


app.get("/empresa", (req, res) => {
  res.json(EMPRESA);
});

app.post("/nfce/emitir", async (req, res) => {
  let reservaNumero = null;
  let transmissaoIniciada = false;

  try {
    const venda = normalizarPayload(req.body);
    const id = String(req.body.vendaId || req.body.id || venda.vendaId || `nfce-${Date.now()}`);

    let numero;
    let serie;
    const numeracaoOrigem = "apps_script_reserva_temporaria";
    const tokenReserva = crypto.randomUUID();

    const remoto = await obterNumeroNfceSeguro({
      vendaId: id,
      token: tokenReserva
    });
    numero = remoto.numero;
    serie = remoto.serie;
    reservaNumero = { numero, serie, token: tokenReserva, vendaId: id };

    const dataEmissaoIso = new Date().toISOString();
    const cNF = gerarCodigoNumerico(numero, id);
    const chaveAcesso = gerarChaveAcesso({
      dataEmissaoIso,
      numero,
      serie,
      cNF
    });

    const nota = {
      ...venda,
      id,
      numero,
      serie,
      cNF,
      cDV: chaveAcesso.slice(-1),
      chaveAcesso,
      qrCodeUrl: gerarUrlQRCodeNfce({ chaveAcesso }),
      dataEmissaoIso,
      dataEmissaoBR: agoraBR(),
      mesRef: dataMesRef(dataEmissaoIso),
      diaRef: dataDiaRef(dataEmissaoIso),
      status: "emitida_homologacao",
      chave: chaveAcesso
    };

    nota.pdf_url = `${BASE_URL}/nfce/${encodeURIComponent(id)}/pdf`;
    nota.xml_url = `${BASE_URL}/nfce/${encodeURIComponent(id)}/xml`;

    const inicioPreparacaoFiscal = Date.now();
    const xmlOriginal = gerarXML(nota);
    const assinatura = tentarAssinarXmlNFe(xmlOriginal);
    const xml = assinatura.xml;

    nota.xml_assinado = assinatura.assinado;
    nota.erro_assinatura = assinatura.erro;
    nota.xml_assinado_conteudo = assinatura.assinado ? xml : "";
    nota.reservaNfce = { ...reservaNumero };

    await salvarNota(nota);

    let xmlSalvoNoAppsScript = false;
    let erroAppsScript = null;

    try {
      if (!API_BELA_SHEETS) throw new Error("API_BELA_SHEETS não configurada");
      await salvarXmlNfceRemoto(nota, xml, 20000);
      xmlSalvoNoAppsScript = true;
    } catch (e) {
      erroAppsScript = e.message;
      console.error("⚠ falha ao salvar XML/nota no Apps Script:", e.message);
    }

    if (!assinatura.assinado) {
      await liberarNumeroNfceRemoto(reservaNumero, "Falha local de assinatura antes da transmissão");
      console.log(`[NFC-e] Número ${numero} liberado após falha local de assinatura.`);
      reservaNumero = null;

      return res.status(400).json({
        ok: false,
        mensagem: "O XML foi gerado, mas não pôde ser assinado. A NFC-e não foi enviada à SEFAZ.",
        nfce: {
          id: nota.id,
          numero: nota.numero,
          serie: nota.serie,
          chave: nota.chave,
          status: nota.status,
          pdf_url: nota.pdf_url,
          xml_url: nota.xml_url,
          numeracao_origem: numeracaoOrigem,
          xml_salvo_apps_script: xmlSalvoNoAppsScript,
          xml_assinado: false,
          erro_assinatura: assinatura.erro,
          erro_apps_script: erroAppsScript,
          sefaz_auto_envio: false,
          numero_liberado: true
        }
      });
    }

    const validacaoXsd = validarXmlNfeContraXsd(xml);
    if (!validacaoXsd.valido) {
      nota.status = "rejeitada_schema_local";
      nota.erro_xsd = validacaoXsd.erros;
      await salvarNota(nota);

      await liberarNumeroNfceRemoto(reservaNumero, "Falha local XSD antes da transmissão");
      console.log(`[NFC-e] Número ${numero} liberado após falha XSD local.`);
      reservaNumero = null;

      return res.status(400).json({
        ok: false,
        mensagem: "O XML assinado não passou na validação XSD e não foi enviado à SEFAZ.",
        erros_xsd: validacaoXsd.erros,
        schema_xsd: validacaoXsd.schema ? path.basename(validacaoXsd.schema) : "",
        nfce: {
          id: nota.id,
          numero: nota.numero,
          serie: nota.serie,
          chave: nota.chave,
          status: nota.status,
          numero_liberado: true
        }
      });
    }

    const idadeEmissaoMs = Date.now() - Date.parse(nota.dataEmissaoIso);
    console.log(`[NFC-e] Preparação ${Date.now() - inicioPreparacaoFiscal} ms | idade emissão ${idadeEmissaoMs} ms`);
    if (!Number.isFinite(idadeEmissaoMs) || idadeEmissaoMs < 0 || idadeEmissaoMs > 120000) {
      throw new Error("Data-hora fiscal fora da margem de segurança. XML não transmitido; tente emitir novamente.");
    }
    console.log(`→ Enviando NFC-e ${nota.numero} série ${nota.serie} para a SEFAZ...`);
    transmissaoIniciada = true;

    let retornoSefaz;
    try {
      retornoSefaz = await transmitirNfceSefaz(nota, xml);
    } catch (erroTransmissao) {
      // A transmissão já começou. Não liberamos o número e não reenviamos a
      // mesma chave. Persistimos o estado incerto e iniciamos consulta automática.
      const pendente = await marcarNfceAguardandoConsultaSefaz(
        nota,
        reservaNumero,
        erroTransmissao.message || "Falha de comunicação com a SEFAZ"
      );

      monitorarNfceAteResultado(nota.id).catch(e => {
        console.error(`[SEFAZ-MONITOR] Falha inesperada na NFC-e ${nota.numero}:`, e.message);
      });

      return res.status(202).json({
        ok: false,
        pendente_consulta_sefaz: true,
        mensagem: "A transmissão foi iniciada, mas a resposta da SEFAZ não chegou. A nota permanece reservada e será consultada automaticamente até obter um resultado definitivo.",
        nfce: {
          id: pendente.id,
          numero: pendente.numero,
          serie: pendente.serie,
          chave: pendente.chaveAcesso || pendente.chave,
          status: pendente.status,
          pdf_url: pendente.pdf_url,
          xml_url: pendente.xml_url,
          numeracao_origem: numeracaoOrigem,
          xml_salvo_apps_script: xmlSalvoNoAppsScript,
          xml_assinado: true,
          transmitido: true,
          autorizado: false,
          resultado_incerto: true,
          consulta_automatica: true,
          numero_reservado: true,
          erro_transmissao: erroTransmissao.message || "Falha de comunicação com a SEFAZ"
        }
      });
    }

    // A SEFAZ pode aceitar/processar o lote sem devolver ainda o protocolo
    // individual. Nesse caso o número continua reservado e a chave passa a ser
    // acompanhada automaticamente pela consulta de protocolo.
    if (retornoSefaz.recebido && !retornoSefaz.cStatProtocolo && !retornoSefaz.autorizado) {
      const pendente = await marcarNfceAguardandoConsultaSefaz(
        nota,
        reservaNumero,
        `SEFAZ recebeu/processou o lote (${retornoSefaz.cStatLote || retornoSefaz.cStat}), mas ainda não devolveu o protocolo individual.`
      );

      monitorarNfceAteResultado(nota.id).catch(e => {
        console.error(`[SEFAZ-MONITOR] Falha inesperada na NFC-e ${nota.numero}:`, e.message);
      });

      return res.status(202).json({
        ok: false,
        pendente_consulta_sefaz: true,
        mensagem: "A SEFAZ recebeu a transmissão, mas ainda não devolveu o resultado individual da NFC-e. A nota permanece reservada e será consultada automaticamente.",
        nfce: {
          id: pendente.id,
          numero: pendente.numero,
          serie: pendente.serie,
          chave: pendente.chaveAcesso || pendente.chave,
          status: pendente.status,
          pdf_url: pendente.pdf_url,
          xml_url: pendente.xml_url,
          numeracao_origem: numeracaoOrigem,
          xml_salvo_apps_script: xmlSalvoNoAppsScript,
          xml_assinado: true,
          transmitido: true,
          autorizado: false,
          resultado_incerto: true,
          consulta_automatica: true,
          numero_reservado: true,
          cStat: retornoSefaz.cStat || "",
          xMotivo: retornoSefaz.xMotivo || ""
        }
      });
    }

    const notaAtualizada = await salvarRetornoSefazLocal(nota, retornoSefaz);
    const resultadoReserva = await finalizarReservaAposRetornoSefaz(reservaNumero, retornoSefaz);
    notaAtualizada.sefaz = Object.assign({}, notaAtualizada.sefaz || {}, {
      aguardandoConsulta: false,
      resultadoIncerto: false,
      consultaAutomatica: false
    });
    notaAtualizada.reservaNfce = Object.assign({}, notaAtualizada.reservaNfce || {}, {
      resolvidaEm: resultadoReserva.ok ? new Date().toISOString() : null,
      finalizacaoPendente: !resultadoReserva.ok
    });
    await salvarNota(notaAtualizada);
    reservaNumero = null;

    console.log(
      `← SEFAZ NFC-e ${nota.numero}: cStat=${retornoSefaz.cStat || "sem cStat"} ` +
      `xMotivo=${retornoSefaz.xMotivo || "sem motivo"}`
    );

    const statusHttp = retornoSefaz.autorizado
      ? 200
      : retornoSefaz.transmitido
        ? 422
        : 503;

    return res.status(statusHttp).json({
      ok: !!retornoSefaz.autorizado,
      mensagem: retornoSefaz.autorizado
        ? "NFC-e autorizada pela SEFAZ."
        : "A NFC-e foi processada, mas não foi autorizada.",
      nfce: {
        id: notaAtualizada.id,
        numero: notaAtualizada.numero,
        serie: notaAtualizada.serie,
        chave: notaAtualizada.chave,
        status: notaAtualizada.status,
        pdf_url: notaAtualizada.pdf_url,
        xml_url: notaAtualizada.xml_url,
        numeracao_origem: numeracaoOrigem,
        xml_salvo_apps_script: xmlSalvoNoAppsScript,
        xml_assinado: true,
        erro_assinatura: null,
        erro_apps_script: erroAppsScript,
        sefaz_auto_envio: true,
        transmitido: !!retornoSefaz.transmitido,
        autorizado: !!retornoSefaz.autorizado,
        cStat: retornoSefaz.cStat || "",
        xMotivo: retornoSefaz.xMotivo || "",
        nRec: retornoSefaz.nRec || "",
        nProt: retornoSefaz.nProt || "",
        chNFe: retornoSefaz.chNFe || "",
        dhRecbto: retornoSefaz.dhRecbto || "",
        httpStatus: retornoSefaz.httpStatus || null,
        pendente_habilitacao: !!retornoSefaz.pendente_habilitacao,
        pendente_configuracao: !!retornoSefaz.pendente_configuracao,
        numero_consumido: !!(retornoSefaz.autorizado || cStatConsomeNumeroNfce(retornoSefaz.cStat)),
        reserva_finalizacao_pendente: !resultadoReserva.ok,
        numero_liberado: resultadoReserva.ok && resultadoReserva.metodo === "liberarNumeroNfce"
      }
    });
  } catch (e) {
    // Só libera automaticamente se a transmissão ainda não começou.
    if (reservaNumero && !transmissaoIniciada) {
      try {
        await liberarNumeroNfceRemoto(reservaNumero, `Erro local antes da transmissão: ${e.message || "sem detalhe"}`);
        console.log(`[NFC-e] Número ${reservaNumero.numero} liberado após erro local.`);
      } catch (erroLiberacao) {
        console.error("❌ Falha ao liberar reserva após erro local:", erroLiberacao.message);
      }
    }

    res.status(400).json({
      ok: false,
      error: e.message || "Erro ao estruturar NFC-e."
    });
  }
});

app.get("/nfce/lista", async (req, res) => {
  const dia = String(req.query.dia || "");
  const mes = String(req.query.mes || "");

  try {
    if (API_BELA_SHEETS) {
      const notas = await listarNfceNotasRemotas({ dia, mes });
      return res.json({ ok: true, total: notas.length, notas });
    }
  } catch (e) {
    console.error("⚠ falha ao listar notas remotas:", e.message);
  }

  const notasLocal = await listarNotasLocal();
  const notasResumo = notasLocal.map(n => ({
    id: n.id,
    numero: n.numero,
    serie: n.serie,
    data: n.dataEmissaoIso || n.data,
    total: n.total,
    cliente: n.cliente?.nome || "",
    status: n.status,
    xml_url: n.xml_url,
    pdf_url: n.pdf_url,
    mesRef: n.mesRef,
    diaRef: n.diaRef || dataDiaRef(n.dataEmissaoIso || n.data || "")
  }));

  return res.json({ ok: true, total: notasResumo.length, notas: notasResumo });
});

async function lerNotaCompleta(id) {
  try {
    if (API_BELA_SHEETS) {
      const notaRemota = await getNfceNotaRemota(id);
      if (notaRemota) return notaRemota;
    }
  } catch (e) {
    console.error("⚠ falha ao ler nota remota:", e.message);
  }

  return await lerNotaLocal(id);
}

app.get("/nfce/:id", async (req, res) => {
  const nota = await lerNotaCompleta(req.params.id);
  if (!nota) return res.status(404).json({ ok: false, error: "Nota não encontrada." });
  res.json({ ok: true, nfce: nota });
});

app.get("/nfce/:id/xml", async (req, res) => {
  const nota = await lerNotaCompleta(req.params.id);

  if (!nota) {
    return res.status(404).type("application/xml")
      .send("<erro>Nota não encontrada</erro>");
  }

  const xmlPersistido = conferenciaFiscal.extrairXmlPersistidoConferencia(nota);

  if (xmlPersistido) {
    const nomeArquivo = nomeArquivoXML(nota, xmlPersistido);
    res.setHeader("Content-Disposition", `attachment; filename="${nomeArquivo}"`);
    res.setHeader("X-Bela-Xml-Origem", "persistido");
    return res.type("application/xml").send(xmlPersistido);
  }

  const autorizada =
    String(nota.status || "").toLowerCase() === "autorizada" ||
    String(nota.sefaz?.cStat || "") === "100" ||
    !!(nota.protocolo || nota.sefaz?.nProt);

  if (autorizada) {
    return res.status(409).json({
      ok: false,
      error:
        "A nota está autorizada, mas o XML transmitido não foi encontrado no armazenamento persistente. " +
        "O servidor não irá regenerar um XML fiscal diferente do original."
    });
  }

  // Apenas notas ainda não autorizadas podem gerar um rascunho técnico.
  const xmlRascunho = tentarAssinarXmlNFe(gerarXML(nota)).xml;
  const nomeArquivo = nomeArquivoXML(nota, xmlRascunho)
    .replace(/\.xml$/i, "_RASCUNHO_NAO_AUTORIZADO.xml");

  res.setHeader("Content-Disposition", `attachment; filename="${nomeArquivo}"`);
  res.setHeader("X-Bela-Xml-Origem", "rascunho-nao-autorizado");
  return res.type("application/xml").send(xmlRascunho);
});

app.get("/nfce/:id/pdf", async (req, res) => {
  const nota = await lerNotaCompleta(req.params.id);
  if (!nota) return res.status(404).send("nota nao encontrada");
  if (!nota.qrCodeUrl && (nota.chaveAcesso || nota.chave)) {
    nota.qrCodeUrl = gerarUrlQRCodeNfce(nota);
  }
  res.type("html").send(gerarHTML(nota));
});



app.get("/nfce/:id/eventos", async (req, res) => {
  try {
    const nota = await lerNotaCompleta(req.params.id);

    if (!nota) {
      return res.status(404).json({
        ok: false,
        error: "Nota não encontrada."
      });
    }

    const consulta = await consultarSituacaoNfceSefaz(nota);

    return res.status(consulta.ok ? 200 : 502).json({
      ok: consulta.ok,
      id: nota.id,
      numero: nota.numero,
      serie: nota.serie,
      chave: consulta.chNFe || somenteDigitos(nota.chaveAcesso || nota.chave || ""),
      situacao: {
        cStat: consulta.cStat,
        xMotivo: consulta.xMotivo,
        cancelada: consulta.cancelada
      },
      autorizacao: consulta.autorizacao,
      eventos: consulta.eventos,
      cancelamentos: consulta.cancelamentos,
      httpStatus: consulta.httpStatus,
      consultaUrl: consulta.consultaUrl
    });
  } catch (e) {
    console.error("⚠ falha na consulta de eventos da NFC-e:", e.message);

    return res.status(400).json({
      ok: false,
      error: e.message || "Falha ao consultar a NFC-e na SEFAZ."
    });
  }
});


// Evita que dois cliques/requisições simultâneas enviem o mesmo evento duas vezes.
// No cancelamento, nSeqEvento=1 é correto; uma segunda transmissão pode retornar 594.
const cancelamentosEmAndamento = new Set();

app.post("/nfce/:id/cancelar", async (req, res) => {
  const idNota = String(req.params.id || "").trim();
  let sincronizadoPlanilha = false;
  let erroSincronizacaoPlanilha = "";

  if (cancelamentosEmAndamento.has(idNota)) {
    return res.status(409).json({
      ok: false,
      cancelado: false,
      em_andamento: true,
      error: "O cancelamento desta NFC-e já está sendo processado. Aguarde o retorno da SEFAZ."
    });
  }

  cancelamentosEmAndamento.add(idNota);

  try {
    const notaRemota = await lerNotaCompleta(idNota);
    const notaLocal = await lerNotaLocal(idNota);

    // A leitura normal prioriza o Apps Script. Para cancelamento, o arquivo local
    // também precisa ser consultado, pois ele recebe o retorno da SEFAZ primeiro.
    const nota = notaRemota || notaLocal;
    if (!nota) {
      return res.status(404).json({ ok: false, error: "Nota não encontrada." });
    }

    if (notaLocal && notaJaCancelada(notaLocal)) {
      return res.json({
        ok: true,
        transmitido: true,
        cancelado: true,
        ja_cancelado: true,
        mensagem: "Esta NFC-e já foi cancelada pela SEFAZ.",
        cStat: notaLocal.cancelamento?.cStat || "",
        xMotivo: notaLocal.cancelamento?.xMotivo || "",
        nProt: notaLocal.cancelamento?.nProt || "",
        dhRegEvento: notaLocal.cancelamento?.dhRegEvento || "",
        httpStatus: notaLocal.cancelamento?.httpStatus || null
      });
    }

    const motivo = String(req.body?.motivo || req.body?.justificativa || "").trim();

    if (!motivoCancelamentoValido(motivo)) {
      return res.status(400).json({
        ok: false,
        error: "Informe o motivo do cancelamento com 15 a 255 caracteres."
      });
    }

    if (!notaEstaAutorizadaParaCancelar(nota)) {
      return res.status(400).json({
        ok: false,
        error: "Só é possível cancelar NFC-e autorizada e com protocolo salvo.",
        status_atual: nota.status || "",
        protocolo: obterProtocoloAutorizacao(nota) || ""
      });
    }

    const xmlEvento = gerarXmlEventoCancelamento(nota, motivo);
    const assinatura = tentarAssinarXmlEvento(xmlEvento);

    if (!assinatura.assinado) {
      return res.status(400).json({
        ok: false,
        error: "Evento de cancelamento não foi assinado.",
        erro_assinatura: assinatura.erro
      });
    }

    const retorno = await transmitirCancelamentoSefaz(nota, assinatura.xml);

    const dadosCancelamento = {
      ...retorno,
      motivo,
      xmlEvento: assinatura.xml
    };

    await salvarCancelamentoLocal(nota, dadosCancelamento);

    // Quando a SEFAZ confirma o evento, sincroniza também a linha principal
    // de nfce_notas no Apps Script. A aba nfce_cancelamentos continua como
    // histórico do evento, mas nfce_notas passa a refletir a situação atual.
    if (retorno.cancelado) {
      nota.status = "cancelada";
      nota.status_nfce = "cancelada";
      nota.protocolo_cancelamento = retorno.nProt || "";
      nota.cancelada_em = retorno.dhRegEvento || new Date().toISOString();
      nota.cancelamento = {
        ...(nota.cancelamento || {}),
        ...dadosCancelamento,
        cancelado: true,
        cStat: retorno.cStat,
        xMotivo: retorno.xMotivo,
        nProt: retorno.nProt,
        dhRegEvento: retorno.dhRegEvento,
        tpEvento: retorno.tpEvento || "110111",
        nSeqEvento: retorno.nSeqEvento || "1"
      };

      // Mantém os dados da autorização original para auditoria.
      nota.sefaz = {
        ...(nota.sefaz || {}),
        cancelada: true,
        situacaoAtual: "cancelada",
        cStatAtual: "101",
        xMotivoAtual: "Cancelamento de NF-e homologado"
      };

      try {
        await salvarNota(nota);
      } catch (erroLocal) {
        console.warn(
          "⚠ cancelamento autorizado, mas falhou ao atualizar o cache local:",
          erroLocal.message
        );
      }

      if (API_BELA_SHEETS) {
        try {
          await salvarCancelamentoNfceRemoto(nota, dadosCancelamento);
          sincronizadoPlanilha = true;
        } catch (erroRemoto) {
          erroSincronizacaoPlanilha = erroRemoto.message || "Falha desconhecida";
          console.error(
            "⚠ cancelamento autorizado pela SEFAZ, mas falhou ao gravar " +
            "nfce_cancelamentos e atualizar nfce_notas:",
            erroSincronizacaoPlanilha
          );
        }
      } else {
        erroSincronizacaoPlanilha = "API_BELA_SHEETS não configurada";
      }
    }

    const respostaCancelamento = {
      ok: !!retorno.cancelado,
      transmitido: retorno.transmitido,
      cancelado: !!retorno.cancelado,
      mensagem: retorno.cancelado
        ? "Cancelamento autorizado pela SEFAZ."
        : "A SEFAZ respondeu, mas não autorizou o cancelamento.",
      error: retorno.cancelado
        ? ""
        : (retorno.xMotivo || "Cancelamento não autorizado pela SEFAZ."),
      pendente_habilitacao: !!retorno.pendente_habilitacao,
      pendente_configuracao: !!retorno.pendente_configuracao,
      cStat: retorno.cStat,
      xMotivo: retorno.xMotivo,
      nProt: retorno.nProt,
      dhRegEvento: retorno.dhRegEvento,
      httpStatus: retorno.httpStatus || null,
      canceladoNaSefaz: !!retorno.cancelado,
      sincronizadoNaPlanilha: retorno.cancelado ? sincronizadoPlanilha : false,
      avisoSincronizacao:
        retorno.cancelado && !sincronizadoPlanilha
          ? `Cancelamento fiscal confirmado, mas a planilha não foi atualizada: ${erroSincronizacaoPlanilha}`
          : ""
    };

    // Retorna sucesso HTTP somente quando a SEFAZ confirmou o cancelamento.
    // Isso impede interfaces antigas de marcar a venda como cancelada
    // apenas porque a requisição recebeu uma resposta do servidor.
    const statusResposta = retorno.cancelado ? 200 : 422;
    return res.status(statusResposta).json(respostaCancelamento);
  } catch (e) {
    return res.status(400).json({
      ok: false,
      cancelado: false,
      error: e.message || "Erro ao cancelar NFC-e."
    });
  } finally {
    cancelamentosEmAndamento.delete(idNota);
  }
});

app.get("/nfce/:id/cancelamento", async (req, res) => {
  const nota = await lerNotaCompleta(req.params.id);
  if (!nota) {
    return res.status(404).json({ ok: false, error: "Nota não encontrada." });
  }

  res.json({
    ok: true,
    id: nota.id,
    status: nota.status || "",
    protocolo_autorizacao: obterProtocoloAutorizacao(nota),
    cancelamento: nota.cancelamento || null
  });
});


// Rotas do relatório XML registradas por services/xml-contabilidade.js

// ================= START =================

ensureDirs()
  .then(carregarSequencial)
  .then(() => {
    
app.get("/nfce/:id/status", async (req, res) => {
  try {
    const idConsulta = String(req.params.id || "").trim();
    let nota = null;
    let origem = "";

    // O Apps Script é a fonte persistente. O disco do Render é apenas cache.
    if (API_BELA_SHEETS) {
      try {
        nota = await getNfceNotaRemota(idConsulta);
        if (nota) {
          origem = "apps_script";

          // Recria o cache local quando o Render reiniciou ou perdeu o arquivo.
          try {
            if (nota.id) await salvarNota(nota);
          } catch (erroCache) {
            console.warn("⚠ não foi possível atualizar cache local da NFC-e:", erroCache.message);
          }
        }
      } catch (erroRemoto) {
        console.warn("⚠ consulta de status no Apps Script falhou:", erroRemoto.message);
      }
    }

    if (!nota) {
      nota = await lerNotaLocal(idConsulta);
      if (nota) origem = "local";
    }

    if (!nota) {
      return res.status(404).json({
        ok: false,
        error: "NFC-e não encontrada no Apps Script nem no armazenamento local."
      });
    }

    return res.json({
      ok: true,
      origem,
      resumoFiscal: criarResumoFiscal(nota),
      sefaz: nota.sefaz || {},
      cancelamento: nota.cancelamento || {}
    });
  } catch (e) {
    return res.status(500).json({
      ok: false,
      error: e.message
    });
  }
});


function validarAmbienteSefazNaInicializacao() {
  const ambiente = String(NFCE_CONFIG.tpAmb);
  const urls = [
    SEFAZ_CONFIG.autorizacaoUrl,
    SEFAZ_CONFIG.eventoUrl,
    SEFAZ_CONFIG.consultaUrl
  ].filter(Boolean);

  const possuiHomologacao = urls.some(url => /:\/\/hnfce\./i.test(url));
  const possuiProducao = urls.some(url => /:\/\/nfce\./i.test(url) && !/:\/\/hnfce\./i.test(url));

  if (ambiente === "1" && possuiHomologacao) {
    throw new Error("Configuração bloqueada: SEFAZ_AMBIENTE=1 com URL de homologação.");
  }
  if (ambiente === "2" && possuiProducao) {
    throw new Error("Configuração bloqueada: SEFAZ_AMBIENTE=2 com URL de produção.");
  }
}

validarAmbienteSefazNaInicializacao();

// Retoma automaticamente notas que ficaram sem resposta fiscal caso o
// Render reinicie ou a conexão do cliente seja encerrada durante a emissão.
setTimeout(() => {
  iniciarMonitoramentoPendentesNfce().catch(e => {
    console.error("❌ Erro no monitoramento inicial das NFC-e:", e.message);
  });
}, 3000);

app.listen(PORT, () => {
      console.log(`Bela Caixa API rodando na porta ${PORT}`);
  console.log(`[NFC-e] Ambiente ${NFCE_CONFIG.tpAmb === "1" ? "PRODUÇÃO" : "HOMOLOGAÇÃO"} | XSD ativo | transmissão ${SEFAZ_CONFIG.habilitada ? "habilitada" : "desabilitada"} | autorização ${SEFAZ_CONFIG.autorizacaoUrl}.`);
      console.log(`Apps Script configurado: ${API_BELA_SHEETS ? "sim" : "não"}`);
      console.log(`[SEGURANÇA] Conferência fiscal: ${BELA_ADMIN_TOKEN ? "protegida por token" : "sem token administrativo configurado"}.`);
      console.log(
        `[XML CONTABILIDADE] Consulta oficial compartilhada: ` +
        `${typeof consultarSituacaoFiscalOficial === "function" ? "ativa" : "INATIVA"}`
      );
    });
  })
  .catch(err => {
    console.error("Falha ao iniciar API:", err);
    process.exit(1);
  });

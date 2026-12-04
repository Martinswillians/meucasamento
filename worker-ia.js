/**
 * Worker (Cloudflare) que escreve o convite com IA — SEM chave da Anthropic e SEM cobrança por uso.
 *
 * Usa o Workers AI da Cloudflare, que no plano Workers FREE inclui 10.000 "Neurons" por dia.
 * Acabou a cota do dia? A IA para de responder até a meia-noite (UTC) e o app usa o gerador
 * automático interno — nada é cobrado enquanto você ficar no plano Free (não faça upgrade).
 *
 * Só atende quem está logado no seu Firebase e vem do seu site.
 *
 * Passo a passo (uma vez) — cole este arquivo num Worker novo e escolha UM dos jeitos abaixo:
 *
 *  JEITO A (binding) — se o painel mostrar a opção:
 *    Worker → Bindings (ou Settings → Bindings) → Add binding → Workers AI → nome: AI → Deploy.
 *
 *  JEITO B (sem binding) — funciona em qualquer painel:
 *    1. dash.cloudflare.com → Workers AI → "Use REST API" → "Create a Workers AI API Token"
 *       → Create API Token → copie o token. Copie também o Account ID mostrado na mesma tela.
 *    2. No Worker: Settings → Variables and Secrets → Add:
 *         CF_ACCOUNT_ID  (tipo Text)    = seu Account ID
 *         CF_API_TOKEN   (tipo Secret)  = o token criado
 *       e clique em Deploy.
 *
 *  Depois: copie a URL do Worker (ex.: https://convite-ia.seu-usuario.workers.dev)
 *  e cole em  var IA_WORKER=''  no index.html.
 */
// Modelos liberados no plano Free (se um deixar de existir, o próximo é tentado)
const MODELOS = ["@cf/google/gemma-4-26b-a4b-it", "@cf/zai-org/glm-4.7-flash", "@cf/nvidia/nemotron-3-120b-a12b"];
const PROJECT_ID = "meucasamento-8ffbd";
const ALLOWED_ORIGINS = ["https://martinswillians.github.io"];
const JWKS_URL = "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com";
const LIMITE_POR_HORA = 8;

const ESTILOS = {
  classico: "clássico, elegante e acolhedor",
  romantico: "romântico, carinhoso e poético",
  divertido: "divertido, leve e bem-humorado (sem exageros)",
  religioso: "religioso, com referência a Deus e à bênção das famílias",
  moderno: "moderno, minimalista e direto",
};
const TEMAS = ["dourado", "rose", "sage", "azul", "vinho"];

let jwks = { keys: null, exp: 0 };
const usos = new Map(); // uid -> [timestamps]  (limite simples, por instância)

function cors(origin) {
  return {
    "Access-Control-Allow-Origin": ALLOWED_ORIGINS.includes(origin) ? origin : ALLOWED_ORIGINS[0],
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Vary": "Origin",
  };
}
const json = (obj, status, origin) =>
  new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json", ...cors(origin) } });

function b64u(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  s += "=".repeat((4 - (s.length % 4)) % 4);
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}
const dec = (s) => JSON.parse(new TextDecoder().decode(b64u(s)));

async function getKeys() {
  if (jwks.keys && jwks.exp > Date.now()) return jwks.keys;
  const r = await fetch(JWKS_URL);
  if (!r.ok) throw new Error("jwks");
  jwks = { keys: (await r.json()).keys, exp: Date.now() + 3600 * 1000 };
  return jwks.keys;
}

// Confere a assinatura do token do Firebase (quem chama está mesmo logado no seu projeto)
async function verificaToken(token) {
  const [h, p, s] = String(token || "").split(".");
  if (!h || !p || !s) throw new Error("token");
  const head = dec(h), pay = dec(p);
  if (head.alg !== "RS256") throw new Error("alg");
  if (pay.iss !== "https://securetoken.google.com/" + PROJECT_ID || pay.aud !== PROJECT_ID) throw new Error("projeto");
  if (!pay.sub || pay.exp * 1000 < Date.now()) throw new Error("expirado");
  const jwk = (await getKeys()).find((k) => k.kid === head.kid);
  if (!jwk) throw new Error("kid");
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64u(s), new TextEncoder().encode(h + "." + p));
  if (!ok) throw new Error("assinatura");
  return pay;
}

function limitou(uid) {
  const agora = Date.now(), lista = (usos.get(uid) || []).filter((t) => agora - t < 3600 * 1000);
  if (lista.length >= LIMITE_POR_HORA) return true;
  lista.push(agora); usos.set(uid, lista);
  return false;
}

const str = (x, n) => String(x == null ? "" : x).trim().slice(0, n);

function limpa(r) {
  const prog = (Array.isArray(r.programacao) ? r.programacao : [])
    .filter((x) => x && /^\d{2}:\d{2}$/.test(x.h) && str(x.t, 60)).slice(0, 8).map((x) => ({ h: x.h, t: str(x.t, 60) }));
  const dicas = (Array.isArray(r.dicas) ? r.dicas : [])
    .filter((x) => x && str(x.t, 40)).slice(0, 6).map((x) => ({ e: str(x.e, 4) || "💡", t: str(x.t, 40), x: str(x.x, 240) }));
  return {
    abertura: str(r.abertura, 120), convite: str(r.convite, 200), frase: str(r.frase, 220),
    tema: TEMAS.includes(r.tema) ? r.tema : "dourado", programacao: prog, dicas,
  };
}

// Lê a resposta do modelo (formatos diferentes conforme o modelo)
function textoDaResposta(out) {
  if (!out) return "";
  if (typeof out === "string") return out;
  if (typeof out.response === "string") return out.response;
  if (out.choices && out.choices[0]) {
    const c = out.choices[0];
    if (c.message && typeof c.message.content === "string") return c.message.content;
    if (typeof c.text === "string") return c.text;
  }
  if (out.result && typeof out.result.response === "string") return out.result.response;
  return "";
}

// Chama o modelo pelo binding (jeito A) ou pela API REST da Cloudflare (jeito B)
// Acha o binding do Workers AI mesmo que tenha outro nome (ex.: My_binding)
const achaBindingIA = (env) => (env.AI && typeof env.AI.run === "function") ? env.AI : Object.values(env).find((v) => v && typeof v.run === "function");

async function rodaIA(env, modelo, corpo) {
  const ia = achaBindingIA(env);
  if (ia) return ia.run(modelo, corpo);   // binding do tipo Workers AI
  const r = await fetch(`https://api.cloudflare.com/client/v4/accounts/${env.CF_ACCOUNT_ID}/ai/run/${modelo}`, {
    method: "POST",
    headers: { "Authorization": "Bearer " + env.CF_API_TOKEN, "Content-Type": "application/json" },
    body: JSON.stringify(corpo),
  });
  if (!r.ok) throw new Error("rest " + r.status);
  const j = await r.json();
  if (j.success === false) throw new Error("rest erro");
  return j.result;
}

export default {
  async fetch(req, env) {
    const origin = req.headers.get("Origin") || "";
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors(origin) });
    if (!ALLOWED_ORIGINS.includes(origin)) return json({ erro: "origem" }, 403, origin);
    const url = new URL(req.url);
    if (req.method !== "POST" || url.pathname !== "/convite") return json({ erro: "rota" }, 404, origin);
    if (!achaBindingIA(env) && !(env.CF_ACCOUNT_ID && env.CF_API_TOKEN)) return json({ erro: "ia não configurada", detalhe: "falta um binding do tipo Workers AI ou CF_ACCOUNT_ID + CF_API_TOKEN" }, 500, origin);

    let uid;
    try {
      const auth = req.headers.get("Authorization") || "";
      uid = (await verificaToken(auth.replace(/^Bearer\s+/i, ""))).sub;
    } catch (e) { return json({ erro: "não autorizado" }, 401, origin); }
    if (limitou(uid)) return json({ erro: "limite" }, 429, origin);

    let d;
    try { d = await req.json(); } catch (e) { return json({ erro: "json" }, 400, origin); }
    const estilo = ESTILOS[d.estilo] ? d.estilo : "classico";

    const sistema =
      "Você escreve convites de casamento em português do Brasil. Responda SOMENTE com um objeto JSON válido, sem texto antes ou depois, sem markdown. " +
      'Formato: {"abertura": string (até 110 caracteres), "convite": string (até 180 caracteres, pode ter \\n), "frase": string (até 200 caracteres), ' +
      '"tema": um de ["dourado","rose","sage","azul","vinho"], "programacao": [{"h":"HH:MM","t":string}] (4 a 6 itens em ordem, a partir da hora da cerimônia), ' +
      '"dicas": [{"e": um emoji, "t": título curto, "x": texto de até 200 caracteres}] (4 a 5 itens: traje, chegada, transporte, crianças, fotos)}. ' +
      "Não invente endereços, preços nem dados que não foram fornecidos.";
    const usuario =
      `Estilo: ${ESTILOS[estilo]}.\nNoiva: ${str(d.noiva, 40)}\nNoivo: ${str(d.noivo, 40)}\nData: ${str(d.data, 10)}\nHora da cerimônia: ${str(d.hora, 5)}\nLocal: ${str(d.local, 80) || "(não informado)"}`;

    let ultimoErro = "";
    for (const modelo of MODELOS) {
      try {
        const out = await rodaIA(env, modelo, {
          messages: [{ role: "system", content: sistema }, { role: "user", content: usuario }],
          max_tokens: 900,
        });
        const m = textoDaResposta(out).match(/\{[\s\S]*\}/);
        if (!m) { ultimoErro = modelo + ": resposta sem JSON"; continue; }
        const res = limpa(JSON.parse(m[0]));
        if (res.convite && res.programacao.length) return json(res, 200, origin);
      } catch (e) { ultimoErro = modelo + ": " + String((e && e.message) || e).slice(0, 120); /* tenta o próximo modelo */ }
    }
    return json({ erro: "ia indisponível", detalhe: ultimoErro }, 502, origin);
  },
};

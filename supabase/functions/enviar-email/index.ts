// =====================================================================
// FUNÇÃO ENVIAR-EMAIL (Supabase Edge Function)
// Dispara o e-mail de verdade pelo Gmail. Cole este arquivo inteiro no
// editor do Supabase (Edge Functions > Deploy a new function > Via Editor).
// =====================================================================
import nodemailer from "npm:nodemailer@6.9.4";

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

function json(obj: unknown, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { ...CORS, "Content-Type": "application/json" },
  });
}

async function rpc(base: string, anonKey: string, fn: string, args: Record<string, unknown>) {
  const r = await fetch(base + "/rest/v1/rpc/" + fn, {
    method: "POST",
    headers: { "Content-Type": "application/json", apikey: anonKey, Authorization: "Bearer " + anonKey },
    body: JSON.stringify(args),
  });
  try {
    return await r.json();
  } catch {
    return { ok: false, erro: "rede" };
  }
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: CORS });
  if (req.method !== "POST") return json({ ok: false, erro: "metodo" }, 405);

  let corpo: any;
  try {
    corpo = await req.json();
  } catch {
    return json({ ok: false, erro: "invalido" }, 400);
  }

  const token = String(corpo?.token || "");
  const cliente_id = Number(corpo?.cliente_id);
  const etapa = Number(corpo?.etapa);
  const origem = String(corpo?.origem || "").replace(/\/+$/, "");
  if (!token || !cliente_id || ![1, 2, 3].includes(etapa) || !/^https:\/\//.test(origem)) {
    return json({ ok: false, erro: "invalido" }, 400);
  }

  const SUPABASE_URL = Deno.env.get("SUPABASE_URL");
  const ANON_KEY = Deno.env.get("SUPABASE_ANON_KEY");
  const GMAIL_USER = Deno.env.get("GMAIL_USER");
  const GMAIL_APP_PASSWORD = Deno.env.get("GMAIL_APP_PASSWORD");
  if (!SUPABASE_URL || !ANON_KEY || !GMAIL_USER || !GMAIL_APP_PASSWORD) {
    return json({ ok: false, erro: "config_servidor" });
  }

  // 1) confere a permissão da pessoa e gera/retoma o código de rastreio (mesma regra do site)
  const marcado = await rpc(SUPABASE_URL, ANON_KEY, "saam_envio_marcar", {
    p_token: token,
    p_cliente_id: cliente_id,
    p_etapa: etapa,
  });
  if (!marcado?.ok) return json(marcado ?? { ok: false, erro: "falha" });

  // 2) busca o modelo da etapa e os dados do cliente
  const [modelosR, enviosR] = await Promise.all([
    rpc(SUPABASE_URL, ANON_KEY, "saam_modelos_listar", { p_token: token }),
    rpc(SUPABASE_URL, ANON_KEY, "saam_envios_listar", { p_token: token }),
  ]);
  if (!modelosR?.ok) return json(modelosR);
  if (!enviosR?.ok) return json(enviosR);

  const modelo = (modelosR.modelos || []).find((m: any) => m.etapa === etapa);
  const cliente = (enviosR.clientes || []).find((c: any) => c.id === cliente_id);
  if (!modelo || !modelo.assunto) return json({ ok: false, erro: "sem_modelo" });
  if (!cliente || !cliente.email) return json({ ok: false, erro: "sem_email" });

  // 3) monta o e-mail, com o link de rastreio por trás da foto (ou de um botão)
  const link = origem + "/?r=" + marcado.codigo;
  const corpoHtml = String(modelo.corpo || "").replace(/</g, "&lt;").replace(/\n/g, "<br>");
  const blocoClicavel = modelo.imagem_url
    ? `<p style="margin:18px 0"><a href="${link}"><img src="${modelo.imagem_url}" alt="" style="max-width:100%;border-radius:12px;display:block"></a></p>`
    : `<p style="margin:18px 0"><a href="${link}" style="display:inline-block;background:#0e4a7b;color:#ffffff;padding:12px 22px;border-radius:10px;text-decoration:none;font-weight:700">Conferir</a></p>`;
  const html = `<div style="font-family:Arial,Helvetica,sans-serif;font-size:15px;line-height:1.5;color:#13233b;max-width:560px;margin:auto">${corpoHtml}${blocoClicavel}</div>`;

  // 4) envia de verdade, pelo Gmail
  try {
    const transporte = nodemailer.createTransport({
      service: "gmail",
      auth: { user: GMAIL_USER, pass: GMAIL_APP_PASSWORD },
    });
    await transporte.sendMail({
      from: `Grupo SAAM <${GMAIL_USER}>`,
      to: cliente.email,
      subject: modelo.assunto,
      html,
    });
  } catch (e) {
    console.error("falha ao enviar:", e);
    return json({ ok: false, erro: "falha_envio" });
  }

  return json({ ok: true });
});

// Lista os grupos da conta Z-API (nome e código) para você copiar o código do grupo certo.
const {WPP_URL, WPP_CLIENT_TOKEN} = process.env;
if (!WPP_URL) { console.log('Crie primeiro o segredo WPP_URL.'); process.exit(1); }
const _u = WPP_URL.trim().replace(/\/+$/, ''), _m = _u.match(/^(https?:\/\/[^/]+\/instances\/[^/]+\/token\/[^/?#]+)/);
const base = _m ? _m[1] : _u; // ignora qualquer coisa colada depois do token (ex.: /send-text)
console.log('Diagnóstico do WPP_URL -> começa com https://(api|zapi.omni).z-api.io/instances/:', /^https:\/\/(api|zapi\.omni)\.z-api\.io\/instances\//.test(base), '| tem /token/:', base.includes('/token/'), '| tamanho do ID:', (base.match(/\/instances\/([^/]+)/) || [])[1]?.length ?? 'não achou', '| tamanho do token:', (base.match(/\/token\/([^/?#]+)/) || [])[1]?.length ?? 'não achou', '| tem espaço:', /\s/.test(WPP_URL.trim()), '| partes depois do token:', (base.split('/token/')[1] || '').split('/').length - 1);
const omni = base.includes('.omni.z-api.io');
const h = WPP_CLIENT_TOKEN ? (omni ? {Authorization: 'Bearer ' + WPP_CLIENT_TOKEN.trim()} : {'Client-Token': WPP_CLIENT_TOKEN.trim()}) : {};
{const k = WPP_CLIENT_TOKEN || ''; console.log('Diagnóstico da chave -> tamanho:', k.length, '| só minúsculas/números/_ :', /^[a-z0-9_]+$/.test(k.trim()), '| tem espaço ou quebra de linha:', /\s/.test(k), '| começa com sk_ :', k.trim().startsWith('sk_'), '| só maiúsculas hex (parece token do canal):', /^[A-F0-9]+$/.test(k.trim()), '| tem aspas:', /["']/.test(k));}
console.log('Modo:', omni ? 'Z-API Omni (Authorization Bearer)' : 'Z-API clássica (Client-Token)', '| chave configurada:', !!WPP_CLIENT_TOKEN);
const get = async (caminho) => {
  const r = await fetch(base + caminho, {headers: h});
  const txt = await r.text();
  console.log(caminho.split('?')[0], '->', r.status);
  if (!r.ok) { console.log('  ', txt.slice(0, 200)); return null; }
  try { return JSON.parse(txt); } catch { console.log('  resposta inesperada:', txt.slice(0, 200)); return null; }
};
const mostra = (lista) => { let n = 0; for (const c of lista || []) if (c.isGroup !== false) { n++; console.log('GRUPO:', c.name || c.subject, ' | CÓDIGO:', c.phone || c.id); } return n; };
let achou = 0;
for (const caminho of ['/groups?page=1&pageSize=100', '/groups', '/chats?page=1&pageSize=100']) {
  const j = await get(caminho);
  if (Array.isArray(j)) { achou = mostra(caminho.startsWith('/chats') ? j.filter(c => c.isGroup) : j); if (achou) break; }
}
console.log(achou ? 'Total de grupos: ' + achou : 'Nenhum grupo encontrado. Mande uma mensagem no grupo pelo celular conectado e rode de novo.');

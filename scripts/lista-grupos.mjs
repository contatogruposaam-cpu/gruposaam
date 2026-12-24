// Lista os grupos da conta Z-API (nome e código) para você copiar o código do grupo certo.
const {WPP_URL, WPP_CLIENT_TOKEN} = process.env;
if (!WPP_URL) { console.log('Crie primeiro o segredo WPP_URL.'); process.exit(1); }
const h = WPP_CLIENT_TOKEN ? {'Client-Token': WPP_CLIENT_TOKEN} : {};
let pagina = 1, achou = 0;
for (; pagina <= 10; pagina++) {
  const r = await fetch(WPP_URL.replace(/\/+$/, '') + '/chats?page=' + pagina + '&pageSize=100', {headers: h});
  if (!r.ok) { console.log('Erro', r.status, (await r.text()).slice(0, 300)); process.exit(1); }
  const lista = await r.json();
  if (!Array.isArray(lista) || !lista.length) break;
  for (const c of lista) if (c.isGroup) { achou++; console.log('GRUPO:', c.name, ' | CÓDIGO:', c.phone); }
}
console.log(achou ? 'Total de grupos: ' + achou : 'Nenhum grupo encontrado. Mande uma mensagem no grupo pelo celular conectado e rode de novo.');

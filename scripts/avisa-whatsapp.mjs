// Envia ao grupo do WhatsApp o aviso da atualização mais recente (primeira entrada de ATUALIZACOES no index.html).
// Só envia quando a versão mudou em relação ao commit anterior (ou quando FORCAR=1).
import {readFileSync} from 'node:fs';
import {execSync} from 'node:child_process';

const ler = txt => {
  const m = txt.match(/const ATUALIZACOES=\[\s*\{v:'([^']+)',d:'([^']+)',t:\[((?:'(?:[^'\\]|\\.)*'\s*,?\s*)+)\]\}/);
  if (!m) return null;
  const itens = [...m[3].matchAll(/'((?:[^'\\]|\\.)*)'/g)].map(x => x[1].replace(/\\'/g, "'"));
  return {v: m[1], d: m[2], t: itens};
};
const atual = ler(readFileSync('index.html', 'utf8'));
if (!atual) { console.log('Nenhuma atualização encontrada no index.html.'); process.exit(0); }

if (process.env.FORCAR !== '1') {
  const antes = process.env.COMMIT_ANTES;
  if (antes && !/^0+$/.test(antes)) {
    try {
      const velho = ler(execSync(`git show ${antes}:index.html`, {encoding: 'utf8', maxBuffer: 1 << 28}));
      if (velho && velho.v === atual.v) { console.log('Versão não mudou (' + atual.v + '). Nada a enviar.'); process.exit(0); }
    } catch { /* commit anterior indisponível: segue e envia */ }
  }
}

const texto = '📢 *Atualização do Painel Grupo SAAM*\nVersão ' + atual.v + ' · ' + atual.d + '\n\n' + atual.t.map(x => '• ' + x).join('\n');
const {WPP_PROVEDOR = 'zapi', WPP_URL, WPP_TOKEN, WPP_GRUPO, WPP_CLIENT_TOKEN, WPP_INSTANCIA} = process.env;
if (!WPP_URL || !WPP_GRUPO) { console.log('Segredos do WhatsApp ainda não configurados. Nada enviado.'); process.exit(0); }

let url, headers = {'Content-Type': 'application/json'}, corpo;
const _u = WPP_URL.trim().replace(/\/+$/, ''), _m = _u.match(/^(https?:\/\/[^/]+\/instances\/[^/]+\/token\/[^/?#]+)/);
const base = _m ? _m[1] : _u; // ignora qualquer coisa colada depois do token (ex.: /send-text)
if (WPP_PROVEDOR === 'evolution') {
  url = base + '/message/sendText/' + encodeURIComponent(WPP_INSTANCIA || '');
  headers.apikey = WPP_TOKEN || '';
  corpo = {number: WPP_GRUPO, text: texto};
} else { // zapi (WPP_URL = https://api.z-api.io/instances/ID/token/TOKEN)
  url = base + '/send-text';
  if (WPP_CLIENT_TOKEN) {
    if (base.includes(".omni.z-api.io")) headers.Authorization = 'Bearer ' + WPP_CLIENT_TOKEN.trim(); // Z-API Omni: chave secreta
    else headers['Client-Token'] = WPP_CLIENT_TOKEN.trim();
  }
  corpo = {phone: WPP_GRUPO, message: texto};
}
const r = await fetch(url, {method: 'POST', headers, body: JSON.stringify(corpo)});
console.log('Resposta do serviço:', r.status);
if (!r.ok) { console.log((await r.text()).slice(0, 300)); process.exit(1); }
console.log('Aviso da versão ' + atual.v + ' enviado ao grupo.');

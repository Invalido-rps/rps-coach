// Verschlüsselt app.html mit einem Passwort -> index.html (für GitHub Pages).
//   node protect.mjs            (fragt das Passwort verdeckt ab)
// app.html bleibt nur lokal (.gitignore). Auf GitHub liegt nur die verschlüsselte index.html.
// Verfahren: PBKDF2-SHA256 (ITER Runden, 16 Byte Salt) -> AES-256-GCM (12 Byte IV).
// Der Browser entschlüsselt mit WebCrypto; ohne Passwort ist der Inhalt nicht lesbar.
import { readFileSync, writeFileSync } from 'node:fs';
import { pbkdf2Sync, randomBytes, createCipheriv } from 'node:crypto';
import { createInterface } from 'node:readline';

const ITER = 300000;
const dir = new URL('.', import.meta.url).pathname;

function askHidden(q) {
  return new Promise(res => {
    const rl = createInterface({ input: process.stdin, output: process.stdout, terminal: true });
    rl._writeToOutput = s => { if (s.startsWith(q)) rl.output.write(q); };
    rl.question(q, a => { rl.close(); process.stdout.write('\n'); res(a); });
  });
}

let pw = process.env.RPS_PW;
if (!pw) {
  pw = await askHidden('Passwort: ');
  const pw2 = await askHidden('Wiederholen: ');
  if (pw !== pw2) { console.error('Passwörter stimmen nicht überein.'); process.exit(1); }
}
if (!pw || pw.length < 4) { console.error('Passwort zu kurz (mind. 4 Zeichen).'); process.exit(1); }

const html = readFileSync(dir + 'app.html', 'utf8');
const salt = randomBytes(16), iv = randomBytes(12);
const key = pbkdf2Sync(pw, salt, ITER, 32, 'sha256');
const c = createCipheriv('aes-256-gcm', key, iv);
const ct = Buffer.concat([c.update(html, 'utf8'), c.final(), c.getAuthTag()]); // = WebCrypto-Format
const b64 = b => b.toString('base64');

const page = `<!DOCTYPE html>
<html lang="de"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,user-scalable=no">
<meta name="robots" content="noindex,nofollow">
<title>Login</title>
<style>
*{box-sizing:border-box;margin:0;padding:0;font-family:system-ui,sans-serif}
body{background:#111;color:#eee;padding:14px;max-width:480px;margin:auto}
.card{background:#1d1d1d;border-radius:12px;padding:14px;margin:40px 0 12px}
input{width:100%;border:0;border-radius:10px;padding:14px;font-size:17px;background:#2c2c2c;color:#eee;margin:10px 0}
button{width:100%;border:0;border-radius:10px;padding:16px 6px;font-size:18px;background:#2f6fde;color:#eee}
label{font-size:14px;color:#bbb;display:flex;gap:8px;align-items:center;margin-bottom:12px}
#err{color:#e66;font-size:14px;min-height:20px;margin-top:10px}
</style></head><body>
<form class="card" id="f">
 <div>Passwort</div>
 <input type="password" id="pw" autocomplete="current-password" autofocus>
 <label><input type="checkbox" id="keep" style="width:auto;margin:0" checked> auf diesem Gerät merken</label>
 <button>Öffnen</button>
 <div id="err"></div>
</form>
<script>
const D={i:${ITER},s:"${b64(salt)}",v:"${b64(iv)}",c:"${b64(ct)}"};
const KEY='rps_pw';
const u=s=>Uint8Array.from(atob(s),ch=>ch.charCodeAt(0));
async function open_(pw){
 const base=await crypto.subtle.importKey('raw',new TextEncoder().encode(pw),'PBKDF2',false,['deriveKey']);
 const k=await crypto.subtle.deriveKey({name:'PBKDF2',salt:u(D.s),iterations:D.i,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['decrypt']);
 const pt=await crypto.subtle.decrypt({name:'AES-GCM',iv:u(D.v)},k,u(D.c));
 const html=new TextDecoder().decode(pt);
 document.open();document.write(html);document.close();
}
document.getElementById('f').onsubmit=async e=>{
 e.preventDefault();const pw=document.getElementById('pw').value,keep=document.getElementById('keep').checked;
 document.getElementById('err').textContent='…';
 try{await open_(pw);if(keep)localStorage.setItem(KEY,pw)}
 catch(x){const el=document.getElementById('err');if(el)el.textContent='Falsches Passwort.'}
};
const saved=localStorage.getItem(KEY);
if(saved)open_(saved).catch(()=>localStorage.removeItem(KEY));
</script></body></html>
`;
writeFileSync(dir + 'index.html', page);
console.log('OK: index.html verschlüsselt (' + html.length + ' Zeichen).');

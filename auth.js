/* Acesso local do aparelho (v1.6.1). Não há servidor: a conta e a senha ficam só neste aparelho.
   Senha guardada como PBKDF2-SHA256 com sal aleatório. Não é trava de licença. */
(function(root){
const ACC='tt-account',SES='tt-session',ITER=120000;
const ls=()=>root.localStorage,ss=()=>{try{return root.sessionStorage||null}catch(e){return null}};
const enc=new TextEncoder();
const b64=u=>btoa(String.fromCharCode(...new Uint8Array(u)));
const EMAIL_RX=/^[^\s@<>"']{1,64}@[^\s@<>"']{1,190}\.[^\s@<>"']{2,}$/;
function read(store,k){try{return JSON.parse(store?.getItem(k)||'null')}catch(e){return null}}
function account(){const a=read(ls(),ACC);return a&&typeof a.email==='string'&&typeof a.hash==='string'&&typeof a.salt==='string'?a:null}
function session(){const a=account();if(!a)return null;const s=read(ls(),SES)||read(ss(),SES);return s&&s.email===a.email?s:null}
function ok(){return !!session()}
async function hash(pass,salt){const key=await crypto.subtle.importKey('raw',enc.encode(pass),'PBKDF2',false,['deriveBits']);return b64(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:enc.encode(salt),iterations:ITER},key,256))}
function norm(email){return String(email||'').trim().toLowerCase()}
function phoneDigits(p){return String(p||'').replace(/\D/g,'')}
function start(email,remember){const s=JSON.stringify({email,at:Date.now()});ls().setItem(SES,remember?s:'null');if(!remember){const x=ss();if(x)x.setItem(SES,s);else ls().setItem(SES,s)}else ss()?.setItem?.(SES,'null')}
async function register(o){const name=String(o.name||'').trim().replace(/\s+/g,' '),email=norm(o.email),phone=phoneDigits(o.phone),pass=String(o.pass||'');
 if(name.length<2||name.length>70)throw Error('Digite seu nome.');
 if(!EMAIL_RX.test(email)||email.length>254)throw Error('Digite um e-mail válido.');
 if(phone.length<10||phone.length>13)throw Error('Digite o telefone com DDD.');
 if(pass.length<6||pass.length>128)throw Error('A senha precisa ter pelo menos 6 caracteres.');
 if(pass!==String(o.pass2||''))throw Error('As duas senhas não são iguais.');
 const salt=b64(crypto.getRandomValues(new Uint8Array(16)));
 ls().setItem(ACC,JSON.stringify({name,email,phone,salt,hash:await hash(pass,salt),created:Date.now()}));start(email,!!o.remember);return account()}
async function login(o){const a=account();if(!a)throw Error('Crie sua conta primeiro.');const email=norm(o.email),pass=String(o.pass||'');
 if(email!==a.email||(await hash(pass,a.salt))!==a.hash)throw Error('E-mail ou senha incorretos.');start(email,!!o.remember);return a}
function logout(){ls().setItem(SES,'null');ss()?.setItem?.(SES,'null')}
function forget(){logout();ls().setItem(ACC,'null')}
root.TTAuth={account,session,ok,register,login,logout,forget,EMAIL_RX};
})(globalThis);

'use strict';
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),crypto=require('node:crypto'),{execFileSync}=require('node:child_process');
const sha=b=>crypto.createHash('sha3-256').update(b).digest('hex');
const profile='B27-PQC-128',version=1,alphabet='0123456789ABCDEFGHIJKLMNOPQ';
const json=x=>Buffer.from(JSON.stringify(x),'utf8');
const fail=()=>{throw new Error('Gói không hợp lệ hoặc xác thực thất bại');};
const check=v=>{if(!v)fail();};
function converter(){const p=process.env.CVNSS_CONVERTER||path.join(__dirname,'../vendor/converter.cjs');if(!fs.existsSync(p))throw new Error('Cần converter 5.0 Audit-Safe được cấp quyền');const cvn=require(p);check(cvn.VERSION==='5.0.0-audit-safe'&&typeof cvn.fromCqn==='function');return {cvn,codec:cvn.VERSION,codecHash:sha(fs.readFileSync(p))};}
function encode27(buf){let s='';for(let i=0;i<buf.length;i+=4){const n=Math.min(4,buf.length-i),w=[0,2,4,6,7][n];let v=buf.readUIntBE(i,n),a='';for(let j=0;j<w;j++){a=alphabet[v%27]+a;v=Math.floor(v/27);}s+=a;}return s;}
function decode27(s){check(typeof s==='string'&&s.length<=3000000&&/^[0-9A-Q]*$/.test(s));let r=s.length%7;check([0,2,4,6].includes(r));let out=Buffer.alloc(Math.floor(s.length/7)*4+({0:0,2:1,4:2,6:3}[r]));let p=0;for(let i=0;i<s.length;i+=7){let part=s.slice(i,i+7),v=0,n=({2:1,4:2,6:3,7:4}[part.length]);for(const c of part)v=v*27+alphabet.indexOf(c);check(v<2**(8*n));out.writeUIntBE(v,p,n);p+=n;}return out;}
const toTrit=s=>Array.from(s,c=>{let v=alphabet.indexOf(c);check(v>=0);return [Math.floor(v/9)-1,Math.floor(v/3)%3-1,v%3-1];});
function dna(text){check(typeof text==='string'&&Buffer.byteLength(text)<=65536&&Buffer.from(text).toString()===text);const {cvn,codec,codecHash}=converter();const cvss=cvn.fromCqn(text.normalize('NFC')).cvss;const b27=encode27(Buffer.from(cvss));return {original:text,cvss,b27,originalHash:sha(Buffer.from(text)),dnaHash:sha(json(['CVNSS-DNA-v1',codec,codecHash,b27]))};}
function openssl(args){return execFileSync(process.env.OPENSSL_BIN||'openssl',args,{stdio:['ignore','pipe','pipe'],timeout:10000,maxBuffer:1024*1024});}
function temp(fn){const d=fs.mkdtempSync(path.join(os.tmpdir(),'b27-'));try{return fn(d);}finally{fs.rmSync(d,{recursive:true,force:true});}}
const wr=(d,n,b)=>{const p=path.join(d,n);fs.writeFileSync(p,b,{mode:0o600});return p;};
function keypair(alg){return temp(d=>{const sk=path.join(d,'sk.pem');openssl(['genpkey','-algorithm',alg,'-out',sk]);const pub=openssl(['pkey','-in',sk,'-pubout']);return {private:fs.readFileSync(sk),public:pub,id:sha(pub)};});}
function encaps(pub){return temp(d=>{const p=wr(d,'pub',pub),ct=path.join(d,'ct'),ss=path.join(d,'ss');openssl(['pkeyutl','-encap','-pubin','-inkey',p,'-out',ct,'-secret',ss]);return {ct:fs.readFileSync(ct),ss:fs.readFileSync(ss)};});}
function decaps(priv,ct){return temp(d=>{const sk=wr(d,'sk',priv),c=wr(d,'ct',ct),ss=path.join(d,'ss');openssl(['pkeyutl','-decap','-inkey',sk,'-in',c,'-secret',ss]);return fs.readFileSync(ss);});}
function sign(priv,msg){return temp(d=>{const sk=wr(d,'sk',priv),m=wr(d,'msg',msg);return openssl(['pkeyutl','-sign','-rawin','-inkey',sk,'-in',m]);});}
function verify(pub,msg,sig){return temp(d=>{try{openssl(['pkeyutl','-verify','-rawin','-pubin','-inkey',wr(d,'pk',pub),'-in',wr(d,'msg',msg),'-sigfile',wr(d,'sig',sig)]);return true;}catch{return false;}});}
const keygen=()=>({kem:keypair('ML-KEM-512'),sig:keypair('ML-DSA-44')});
const b64=b=>b.toString('base64');
function un64(s,n){check(typeof s==='string'&&s.length<=2000000);let b=Buffer.from(s,'base64');check(b64(b)===s&&(n===undefined||b.length===n));return b;}
const fields=['version','profile','codec','codecHash','recipient','sender','kem','nonce','ciphertext','tag','signature'];
const header=e=>json(['B27-PQC-128/header/v1',e.version,e.profile,e.codec,e.codecHash,e.recipient,e.sender,e.kem,e.nonce]);
const transcript=e=>json(['B27-PQC-128/sign/v1',header(e).toString('base64'),e.ciphertext,e.tag]);
const derive=(ss,e)=>Buffer.from(crypto.hkdfSync('sha256',ss,crypto.createHash('sha256').update(header(e)).digest(),Buffer.from('B27-PQC-128/AES-256-GCM/v1'),32));
function seal(text,recipient,sender){const p=dna(text),{codec,codecHash}=converter(),{ct,ss}=encaps(recipient.public);const e={version,profile,codec,codecHash,recipient:recipient.id,sender:sender.id,kem:b64(ct),nonce:b64(crypto.randomBytes(12))};let key;try{key=derive(ss,e);const cipher=crypto.createCipheriv('aes-256-gcm',key,un64(e.nonce,12));cipher.setAAD(header(e));e.ciphertext=b64(Buffer.concat([cipher.update(json(p)),cipher.final()]));e.tag=b64(cipher.getAuthTag());e.signature=b64(sign(sender.private,transcript(e)));return e;}finally{ss.fill(0);key?.fill(0);}}
function open(e,recipient,sender){let ss,key;try{const {codec,codecHash}=converter();check(e&&Object.keys(e).length===fields.length&&fields.every(k=>Object.hasOwn(e,k)));check(e.version===version&&e.profile===profile&&e.codec===codec&&e.codecHash===codecHash&&e.recipient===recipient.id&&e.sender===sender.id);let ct=un64(e.kem,768),nonce=un64(e.nonce,12),cipher=un64(e.ciphertext),tag=un64(e.tag,16),sig=un64(e.signature,2420);check(verify(sender.public,transcript(e),sig));ss=decaps(recipient.private,ct);key=derive(ss,e);const d=crypto.createDecipheriv('aes-256-gcm',key,nonce);d.setAAD(header(e));d.setAuthTag(tag);const p=JSON.parse(Buffer.concat([d.update(cipher),d.final()]));const expected=dna(p.original);check(json(p).equals(json(expected)));return expected;}catch{fail();}finally{ss?.fill(0);key?.fill(0);}}
function wire(e){return encode27(json(fields.map(k=>e[k])));}
function unwire(s){const arr=JSON.parse(decode27(s).toString('utf8'));check(Array.isArray(arr)&&arr.length===fields.length);const e=Object.fromEntries(fields.map((k,i)=>[k,arr[i]]));check(wire(e)===s);return e;}
module.exports={encode27,decode27,toTrit,dna,keygen,keypair,encaps,decaps,sign,verify,seal,open,wire,unwire,transcript,sha,converter,openssl};

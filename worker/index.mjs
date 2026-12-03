import { ml_kem512 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import cvn from './generated-converter.cjs';
import codec from './generated-meta.mjs';
const te=new TextEncoder(),td=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}),A='0123456789ABCDEFGHIJKLMNOPQ';
const bytes=x=>te.encode(JSON.stringify(x)),hex=b=>Array.from(b,x=>x.toString(16).padStart(2,'0')).join(''),hash=b=>hex(sha3_256(b));
const equal=(a,b)=>a.length===b.length&&a.every((v,i)=>v===b[i]);
const b64=b=>{let s='';for(let i=0;i<b.length;i+=4096)s+=String.fromCharCode(...b.subarray(i,i+4096));return btoa(s);};
const check=x=>{if(!x)throw Error('verification failed');};
function encode27(b){let s='';for(let i=0;i<b.length;i+=4){let n=Math.min(4,b.length-i),v=0,t='';for(let j=0;j<n;j++)v=v*256+b[i+j];for(let j=0;j<[0,2,4,6,7][n];j++){t=A[v%27]+t;v=Math.floor(v/27);}s+=t;}return s;}
function record(text){let raw=te.encode(text);check(raw.length<=4096&&td.decode(raw)===text);const out={original:text,originalHash:hash(raw)};if(codec&&cvn){const cvss=cvn.fromCqn(text.normalize('NFC')).cvss;check(typeof cvss==='string'&&te.encode(cvss).length<=16384);const b27=encode27(te.encode(cvss));Object.assign(out,{cvss,b27,dnaHash:hash(bytes(['CVNSS-DNA-v1',codec.version,codec.sha3,b27]))});}return out;}
async function derive(ss,header){const k=await crypto.subtle.importKey('raw',ss,'HKDF',false,['deriveKey']);const salt=await crypto.subtle.digest('SHA-256',header);return crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt,info:te.encode('B27-PQC-128/cloud-lab-v1/AES-256-GCM')},k,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);}
export async function demo(text){
 let kem,sig,ss,recovered,wrong,changedSecret;
 try{
  const p=record(text);kem=ml_kem512.keygen();sig=ml_dsa44.keygen();const enc=ml_kem512.encapsulate(kem.publicKey);ss=enc.sharedSecret;recovered=ml_kem512.decapsulate(enc.cipherText,kem.secretKey);
  check(kem.publicKey.length===800&&kem.secretKey.length===1632&&enc.cipherText.length===768&&ss.length===32&&sig.publicKey.length===1312&&sig.secretKey.length===2560&&equal(ss,recovered));
  const nonce=crypto.getRandomValues(new Uint8Array(12));const header=bytes(['B27-PQC-128/cloud-lab-v1',codec,hash(kem.publicKey),hash(sig.publicKey),b64(enc.cipherText),b64(nonce)]);
  const params={name:'AES-GCM',iv:nonce,additionalData:header,tagLength:128};
  const key=await derive(ss,header),openingKey=await derive(recovered,header);
  const encrypted=new Uint8Array(await crypto.subtle.encrypt(params,key,bytes(p)));
  const transcript=ct=>bytes(['B27-PQC-128/cloud-lab-v1/sign',b64(header),b64(ct)]);
  const signed=ml_dsa44.sign(transcript(encrypted),sig.secretKey);
  check(signed.length===2420&&ml_dsa44.verify(signed,transcript(encrypted),sig.publicKey));
  const plain=new Uint8Array(await crypto.subtle.decrypt(params,openingKey,encrypted));const restored=JSON.parse(td.decode(plain));
  check(equal(plain,bytes(record(restored.original)))&&restored.original===text);
  const changed=encrypted.slice();changed[0]^=1;
  const rejectsSignature=!ml_dsa44.verify(signed,transcript(changed),sig.publicKey);let rejectsAead=false;
  try{await crypto.subtle.decrypt(params,openingKey,changed);}catch{rejectsAead=true;}
  const changedCt=enc.cipherText.slice();changedCt[0]^=1;changedSecret=ml_kem512.decapsulate(changedCt,kem.secretKey);check(changedSecret.length===32);const rejectsKem=!equal(ss,changedSecret);
  wrong=ml_kem512.keygen();const wrongSecret=ml_kem512.decapsulate(enc.cipherText,wrong.secretKey);const rejectsWrongKey=!equal(ss,wrongSecret);wrongSecret.fill(0);
  check(rejectsSignature&&rejectsAead&&rejectsKem&&rejectsWrongKey);
  const envelope={profile:'B27-PQC-128',format:'cloud-lab-v1',header:b64(header),kemCiphertext:b64(enc.cipherText),nonce:b64(nonce),ciphertext:b64(encrypted.subarray(0,-16)),tag:b64(encrypted.subarray(-16)),signature:b64(signed),recipientPublicKey:b64(kem.publicKey),signerPublicKey:b64(sig.publicKey)};
  return {ok:true,provider:'@noble/post-quantum@0.7.1 + Web Crypto',format:'cloud-lab-v1',codec:codec||null,checks:{kem:true,signature:true,aead:true,roundTrip:true,dna:codec?true:null,tamperedSignature:rejectsSignature,tamperedAEAD:rejectsAead,tamperedKEM:rejectsKem,wrongRecipient:rejectsWrongKey},sizes:{kemCiphertext:768,signature:2420,nonce:12,tag:16,wireSymbols:encode27(bytes(envelope)).length},restored:restored.original,dna:codec?{cvss:p.cvss,b27:p.b27,dnaHash:p.dnaHash,originalHash:p.originalHash}:null,envelope,base27:encode27(bytes(envelope)),keyRetention:'none; demo only'};
 }finally{for(const v of [kem?.secretKey,sig?.secretKey,ss,recovered,changedSecret,wrong?.secretKey])v?.fill(0);}
}
const reply=(value,status=200)=>Response.json(value,{status,headers:{'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'"}});
async function readBody(req){const rd=req.body?.getReader();if(!rd)throw Error('empty');const parts=[];let size=0;try{while(true){const {done,value}=await rd.read();if(done)break;size+=value.length;if(size>32768){await rd.cancel();throw Error('limit');}parts.push(value);}}finally{rd.releaseLock();}const buf=new Uint8Array(size);let pos=0;for(const part of parts){buf.set(part,pos);pos+=part.length;}return JSON.parse(td.decode(buf));}
export default {async fetch(req,env){
 const url=new URL(req.url);if(!url.pathname.startsWith('/api/cloud/'))return env.ASSETS.fetch(req);
 if(req.method==='GET'&&url.pathname==='/api/cloud/health')return reply({service:'B27-PQC-128',format:'cloud-lab-v1',provider:'@noble/post-quantum@0.7.1',codec:codec||null,mode:codec?'cvnss-enabled':'primitive-only',status:'reachable (run demo to test cryptography)'});
 if(req.method!=='POST'||url.pathname!=='/api/cloud/demo')return reply({error:'Not found'},404);
 if(req.headers.get('origin')!==url.origin||req.headers.get('content-type')?.split(';')[0].trim()!=='application/json')return reply({error:'Same-origin JSON only'},403);
 if(!env.DEMO_LIMIT)return reply({error:'Rate limiter missing'},503);
 try{const {success}=await env.DEMO_LIMIT.limit({key:'public-demo'});if(!success)return reply({error:'Giới hạn lượt thử nghiệm; thử lại sau'},429);const input=await readBody(req);if(typeof input.text!=='string'||input.consent!==true||te.encode(input.text).length>4096)return reply({error:'Chỉ dữ liệu mẫu, tối đa 4096 byte và có xác nhận'},400);return reply(await demo(input.text));}catch{return reply({error:'Dữ liệu sai hoặc kiểm thử mật mã không thành công'},400);}
}};

'use strict';
const fs=require('node:fs'),path=require('node:path'),{createHash}=require('node:crypto');
const root=path.resolve(__dirname,'..'),worker=path.join(root,'worker'),dist=path.join(root,'dist-cloud');
const input=process.env.CVNSS_CONVERTER?path.resolve(process.env.CVNSS_CONVERTER):path.join(root,'vendor/converter.cjs');
fs.mkdirSync(worker,{recursive:true});fs.rmSync(dist,{recursive:true,force:true});fs.mkdirSync(dist,{recursive:true});
for(const name of ['index.html','cloud-studio.html'])fs.copyFileSync(path.join(root,name),path.join(dist,name));
fs.writeFileSync(path.join(dist,'_headers'),"/*\n  X-Content-Type-Options: nosniff\n  Referrer-Policy: no-referrer\n  X-Frame-Options: DENY\n  Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'\n");
let metadata=null;
if(fs.existsSync(input)){
 const bytes=fs.readFileSync(input);const target=path.join(worker,'generated-converter.cjs');fs.writeFileSync(target,bytes,{mode:0o600});
 const cvn=require(target);if(cvn.VERSION!=='5.0.0-audit-safe'||typeof cvn.fromCqn!=='function')throw Error('Converter không hợp lệ');
 metadata={version:cvn.VERSION,sha3:createHash('sha3-256').update(bytes).digest('hex')};
}else{if(process.env.REQUIRE_CVNSS==='1')throw Error('Cần converter được cấp quyền');fs.writeFileSync(path.join(worker,'generated-converter.cjs'),'module.exports = null;\n');}
fs.writeFileSync(path.join(worker,'generated-meta.mjs'),'export default '+JSON.stringify(metadata)+';\n');
console.log('Cloud build: '+(metadata?'private CVNSS backend enabled':'primitive-only; no CVNSS converter')+'; assets allowlist: 2 HTML files.');

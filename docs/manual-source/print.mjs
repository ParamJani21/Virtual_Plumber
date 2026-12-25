import {spawn} from 'node:child_process'; import fs from 'node:fs';
const D=process.argv[2]; // work folder with manual.html
 const c=spawn(process.env.CHROME||'google-chrome-stable',['--headless=new','--remote-debugging-port=9378',`--user-data-dir=${D}/chrome`,'--no-first-run','about:blank'],{stdio:'ignore'});
const sleep=ms=>new Promise(r=>setTimeout(r,ms)); let t; for(let i=0;i<40&&!t;i++){await sleep(250);t=await fetch('http://127.0.0.1:9378/json').then(r=>r.json()).then(l=>l.find(x=>x.type==='page')).catch(()=>null)}
const ws=new WebSocket(t.webSocketDebuggerUrl); await new Promise(r=>ws.onopen=r); let n=0; const p=new Map(); ws.onmessage=m=>{const d=JSON.parse(m.data); if(d.id)p.get(d.id)(d.result||d.error)}; const cmd=(method,params={})=>new Promise(r=>{p.set(++n,r);ws.send(JSON.stringify({id:n,method,params}))});
await cmd('Page.enable'); await cmd('Page.navigate',{url:'file://'+D+'/manual.html'}); await sleep(1800);
const r=await cmd('Page.printToPDF',{printBackground:true,preferCSSPageSize:true,displayHeaderFooter:true,headerTemplate:'<span></span>',footerTemplate:'<div style="font:8px Arial;color:#5b6472;width:100%;padding:0 16mm;display:flex;justify-content:space-between"><span>Virtual Plumber manual</span><span class="pageNumber"></span></div>',generateTaggedPDF:true,generateDocumentOutline:true});
fs.writeFileSync(D+'/manual.pdf',Buffer.from(r.data,'base64')); ws.close(); c.kill(); await new Promise(r=>c.once("exit",r)); await sleep(500); process.exit(0);

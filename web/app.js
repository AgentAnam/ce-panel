const $=s=>document.querySelector(s);
const pages={dashboard:'Dashboard',websites:'Websites',databases:'Databases',emails:'Email (not live)',dns:'DNS (not live)',files:'File Manager',services:'Services',settings:'Settings',audit:'Audit Log'};
const fields={emails:['address','quota_mb'],dns:['name','type','value','ttl']};
function fmtTime(s){const d=new Date(s);return isNaN(d)?String(s??''):d.toLocaleString(undefined,{dateStyle:'medium',timeStyle:'short'})}
function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
async function api(p,m='GET',b){const r=await fetch(p,{method:m,headers:{'Content-Type':'application/json'},body:b?JSON.stringify(b):undefined});const d=await r.json().catch(()=>({}));if(!r.ok)throw new Error(d.error||('HTTP '+r.status));return d}
function togglePw(show){['#p','#sp1','#sp2'].forEach(s=>{const el=$(s);if(el)el.type=show?'text':'password'})}
async function login(){$('#err').textContent='';try{await api('/api/login','POST',{User:$('#u').value.trim(),Password:$('#p').value});$('#p').value='';show()}catch(e){$('#err').textContent=e.message==='invalid credentials'?'Wrong username or password. Clear the password box and type it manually, or use Show password to check.':e.message}}
async function setup(){const user=$('#su').value.trim(),p1=$('#sp1').value,p2=$('#sp2').value;
 if(!/^[A-Za-z0-9._-]{1,64}$/.test(user)){$('#err').textContent='Username must be 1-64 characters: letters, digits, dot, underscore or hyphen';return}
 if(p1.length<12){$('#err').textContent='Password must be 12+ characters';return}
 if(p1!==p2){$('#err').textContent='Passwords do not match';return}
 try{await api('/api/setup','POST',{User:user,Password:p1,Confirm:p2});
  $('#sp1').value='';$('#sp2').value='';$('#p').value='';show()}catch(e){$('#err').textContent=e.message}}
async function checkSetup(){try{const s=await api('/api/setup');
 if(s.setup_required){$('#loginform').classList.add('hidden');$('#setupform').classList.remove('hidden')}else if(s.user){$('#u').value=s.user}}catch(e){}}
async function logout(){await api('/api/logout','POST');location.reload()}
function show(){const sl=$('.slogo');if(sl&&!sl.src)sl.src=$('.logo').src;$('#login').classList.add('hidden');$('#app').classList.remove('hidden');
 $('#nav').innerHTML=Object.entries(pages).map(([k,v])=>`<button data-k="${k}" onclick="go('${k}')">${v}</button>`).join('');go('dashboard')}
function bind(sel,fn){document.querySelectorAll(sel).forEach(el=>el.addEventListener('click',()=>fn(el)))}

async function go(k){$('#title').textContent=pages[k];document.querySelectorAll('nav button').forEach(b=>b.classList.toggle('on',b.dataset.k==k));
 const act=document.querySelector('nav button.on');if(act)act.scrollIntoView({block:'nearest',inline:'center',behavior:'smooth'});
 const v=$('#view');
 try{
  if(k=='dashboard'){const s=await api('/api/stats');v.innerHTML='<div class="grid">'+
   [['CPUs',s.cpus],['RAM total MB',s.memtotal_mb],['RAM free MB',s.memavailable_mb],['Panel RSS MB',s.panel_rss_mb],
    ['Disk total GB',s.disk_total_gb],['Disk free GB',s.disk_free_gb],['Load',s.loadavg],['Uptime h',Math.round(s.system_uptime_sec/3600)]]
   .map(x=>`<div class="tile"><div class="muted">${x[0]}</div><b>${x[1]??'-'}</b></div>`).join('')+'</div>'}
  else if(k=='websites')await viewWebsites(v);
  else if(k=='databases')await viewDatabases(v);
  else if(k=='files')await viewFiles(v);
  else if(k=='services')await viewServices(v);
  else if(fields[k]){const items=[];/* Email/DNS API is 501 (not live): never list legacy records */
   const what=k=='emails'?'Email':'DNS';
   const detail=k=='emails'
    ?'No mailbox is created and mail is not live yet.'
    :'No DNS record is published and DNS is not live yet.';
   v.innerHTML=`<div class="panel">
   <div class="notice" role="note"><b>Not live yet — records only.</b>
   ${what} provisioning is not available in CE Panel yet, so adding is disabled.
   ${detail}</div>
   <div class="form">${fields[k].map(f=>`<label class="field">${f}<input id="f_${f}" placeholder="${f}" disabled aria-disabled="true"></label>`).join('')}
   <button disabled aria-disabled="true" class="notlive" title="Disabled until ${what.toLowerCase()} provisioning is available">Add (not live yet)</button></div>
   <table><tr>${fields[k].map(f=>`<th>${f}</th>`).join('')}<th>Status</th><th></th></tr>
   ${items.length?items.map(i=>`<tr>${fields[k].map(f=>`<td data-label="${f}">${esc(i[f])}</td>`).join('')}<td data-label="Status">Pending — not live</td>
   <td class="actions"><button class="small danger" data-del="${esc(i.id)}">Delete record</button></td></tr>`).join('')
    :`<tr><td colspan="${fields[k].length+2}" class="muted">No records. Adding opens when ${what.toLowerCase()} provisioning is live.</td></tr>`}
   </table></div>`;
   bind('[data-del]',el=>del(k,el.dataset.del,items.find(i=>i.id==el.dataset.del)))}
  else if(k=='settings'){const s=await api('/api/settings');
   v.innerHTML=`<div class="panel"><label class="field">Panel name<input id="sn" value="${esc(s.panel_name)}"></label><label class="field">Panel port<input id="sp" type="number" value="${esc(s.panel_port)}"></label>
   <button onclick="saveSettings()">Save</button><p class="muted">Port change applies on restart.</p></div>`}
  else if(k=='audit'){const s=await api('/api/audit');
   v.innerHTML='<div class="panel"><table><tr><th>Time</th><th>Action</th><th>Details</th></tr>'+(s.length?s.map(x=>`<tr><td data-label="Time">${esc(fmtTime(x.time))}</td><td data-label="Action">${esc(x.action)}</td><td data-label="Details" class="wrap">${esc(x.detail)}</td></tr>`).join(''):'<tr><td colspan="3" class="muted">No audit entries yet.</td></tr>')+'</table></div>'}
 }catch(e){v.innerHTML='<p class="err">'+esc(e.message)+'</p>'}}
async function add(k){if(fields[k]){alert('Not live yet: email and DNS are records only and adding is disabled until provisioning is available.');return}
 const b={};fields[k].forEach(f=>b[f]=$('#f_'+f).value);
 try{await api('/api/'+k,'POST',b);go(k)}catch(e){alert(e.message)}}
async function del(k,id,i){const label=k=='emails'?('email record '+(i&&i.address||'')):('DNS record '+((i&&i.name||'')+' '+(i&&i.type||'')+' '+(i&&i.value||'')));
 if(!confirm('Delete '+label.trim()+'?\n\nThis removes only the panel record. '+(k=='emails'?'No mailbox exists (email is not live), so no mail is deleted.':'No DNS record is published (DNS is not live), so nothing changes on the internet.')))return;
 try{await api('/api/'+k+'?id='+encodeURIComponent(id),'DELETE');go(k)}catch(e){alert(e.message)}}
async function saveSettings(){await api('/api/settings','POST',{panel_name:$('#sn').value,panel_port:+$('#sp').value});alert('Saved')}

/* Websites */
async function viewWebsites(v){const items=await api('/api/websites');window._sites=items;
 v.innerHTML=`<div class="panel"><div class="form">
  <label class="field">Domain<input id="w_domain" placeholder="e.g. example.com"></label>
  <label class="field">SSL email (optional)<input id="w_email" type="email" placeholder="you@example.com"></label>
  <button id="w_create">Create website</button></div>
  <p class="muted">Document root is created automatically. Give an SSL email to issue a certificate at creation, or use the SSL button later. SSL shows Yes only after a certificate is really issued; a site the agent did not apply (dry-run) stays Pending (dry-run) with SSL No.</p>
  <table><tr><th>Domain</th><th>Root</th><th>SSL</th><th>Status</th><th></th></tr>
  ${items.map((i,n)=>`<tr><td data-label="Domain">${esc(i.domain)}</td><td data-label="Root" class="wrap">${esc(i.root)}</td>
   <td data-label="SSL">${i.ssl===true&&i.provisioned!==false?'Yes':'No'}</td><td data-label="Status">${esc(i.status||'pending (dry-run)')}${i.agent_detail?`<div class="muted wrap">${esc(i.agent_detail)}</div>`:''}${i.ssl_error?`<div class="muted wrap">${esc(i.ssl_error)}</div>`:''}</td>
   <td class="actions"><button class="small" data-ssl="${n}">SSL</button>
   <button class="small danger" data-wdel="${n}">Delete</button></td></tr>`).join('')}
  </table></div>`;
 $('#w_create').addEventListener('click',async e=>{e.target.disabled=true;
  try{const r=await api('/api/websites','POST',{domain:$('#w_domain').value.trim(),email:$('#w_email').value.trim()});
   alert((r.provisioned?'Website created: ':'Website saved as pending (dry-run), not applied yet: ')+r.domain+'\nStatus: '+r.status+', SSL: '+(r.ssl?'Yes':'No')+(r.agent_detail?'\n'+r.agent_detail:'')+(r.ssl_error?'\n'+r.ssl_error:''));go('websites')}
  catch(err){alert(err.message);e.target.disabled=false}});
 bind('[data-ssl]',async el=>{const i=window._sites[+el.dataset.ssl];
  const email=prompt('SSL email for '+i.domain,i.email||'');if(email===null)return;
  el.disabled=true;
  try{const r=await api('/api/websites/ssl','POST',{id:i.id,email:email.trim()});
   alert(r.ssl?'SSL issued for '+r.domain+(r.agent_detail?'\n'+r.agent_detail:''):'SSL not issued for '+r.domain+' (still No)'+(r.agent_detail?'\n'+r.agent_detail:''));go('websites')}
  catch(err){alert(err.message);el.disabled=false}});
 bind('[data-wdel]',async el=>{const i=window._sites[+el.dataset.wdel];
  if(!confirm('Delete website '+i.domain+'?\n\nThis removes its Nginx vhost and PHP-FPM pool and the panel record. Its files are kept on disk and its database (if any) is not deleted.'))return;
  try{await api('/api/websites?id='+encodeURIComponent(i.id),'DELETE');go('websites')}
  catch(err){alert(err.message)}})}

/* Databases */
async function viewDatabases(v){const items=await api('/api/databases');
 const pw=window._dbPw;window._dbPw=null;
 v.innerHTML=`<div class="panel"><div class="form">
  <label class="field">Database name<input id="d_name" placeholder="e.g. wordpress"></label>
  <label class="field">Database user<input id="d_user" placeholder="e.g. wp_user"></label>
  <label class="field">Password (optional, blank = generate)<input id="d_pw" type="password" autocomplete="new-password" placeholder="Leave blank to generate"></label>
  <button id="d_create">Create database</button></div>
  ${pw?`<div class="pwbox"><b>Database password (shown once, save it now):</b>
   <code>${esc(pw)}</code><button class="small" onclick="this.parentElement.remove()">Dismiss</button></div>`:''}
  <table><tr><th>Name</th><th>User</th><th>Status</th><th></th></tr>
  ${items.map(i=>`<tr><td data-label="Name">${esc(i.name)}</td><td data-label="User">${esc(i.user)}</td><td data-label="Status">${esc(i.status||'pending (dry-run)')}${i.agent_detail?`<div class="muted wrap">${esc(i.agent_detail)}</div>`:''}</td>
   <td class="actions"><button class="small danger" data-ddel="${esc(i.id)}" data-name="${esc(i.name)}">Delete</button></td></tr>`).join('')}
  </table></div>`;
 $('#d_create').addEventListener('click',async e=>{e.target.disabled=true;
  try{const r=await api('/api/databases','POST',{name:$('#d_name').value.trim(),
    user:$('#d_user').value.trim(),password:$('#d_pw').value});
   window._dbPw=r.db_password||'';
   if(!r.provisioned)alert('Database saved as pending (dry-run), not created yet: '+r.name+'\nStatus: '+r.status+(r.agent_detail?'\n'+r.agent_detail:''));
   go('databases')}
  catch(err){alert(err.message);e.target.disabled=false}});
 bind('[data-ddel]',async el=>{if(!confirm('Delete database '+el.dataset.name+' and its user?\n\nAll data in this database will be permanently deleted. This cannot be undone.'))return;
  try{await api('/api/databases?id='+encodeURIComponent(el.dataset.ddel),'DELETE');go('databases')}
  catch(err){alert(err.message)}})}

/* Services */
async function viewServices(v){const s=await api('/api/services');window._svcs=s;
 v.innerHTML='<div class="panel"><table><tr><th>Service</th><th>Status</th><th></th></tr>'+
  s.map((x,n)=>`<tr><td data-label="Service">${esc(x.name)}</td><td data-label="Status">${esc(x.status)}</td>
   <td class="actions">${x.provisioned===false?'<span class="muted">not live</span>':`<button class="small" data-op="restart" data-n="${n}">Restart</button>
   <button class="small" data-op="reload" data-n="${n}">Reload</button>`}</td></tr>`).join('')+
  '</table></div>';
 bind('[data-op]',async el=>{const name=window._svcs[+el.dataset.n].name,op=el.dataset.op;
  if(!confirm(op+' '+name+'?'))return;el.disabled=true;
  try{const r=await api('/api/services','POST',{name,op});
   alert(name+' '+op+' done'+(r.detail?': '+r.detail:''));go('services')}
  catch(err){alert(err.message);el.disabled=false}})}

/* File manager */
function joinPath(base,name){return base?base.replace(/\/$/,'')+'/'+name:name}
async function viewFiles(v){const cur=(window._fp||'').replace(/^\//,'');
 const d=await api('/api/files?path='+encodeURIComponent(cur));window._files=d.items;window._fp=cur;
 const parent=cur.includes('/')?cur.slice(0,cur.lastIndexOf('/')):'';
 v.innerHTML=`<div class="panel">
  <div class="toolbar"><b class="wrap">${esc(d.path)}</b>
   ${cur?`<button class="small" id="f_up">Up</button>`:''}
   <button class="small" id="f_root">Root</button>
   <button class="small" id="f_mkdir">New folder</button>
   <button class="small" id="f_newfile">New file</button>
   <label class="upload">Upload<input id="f_upload" type="file" class="hidden"></label>
  </div><div id="editor"></div>
  <table><tr><th>Name</th><th>Size</th><th>Modified</th><th></th></tr>
  ${d.items.map((i,n)=>`<tr><td data-label="Name" class="wrap">${i.dir?'[folder]':'[file]'} ${esc(i.name)}${i.symlink?' (link)':''}</td>
   <td data-label="Size">${i.dir?'':esc(i.size)}</td><td data-label="Modified">${esc(fmtTime(i.modified))}</td>
   <td class="actions">${i.dir?`<button class="small" data-open="${n}">Open</button>`
     :`<button class="small" data-edit="${n}">Edit</button>`}
   <button class="small" data-rename="${n}">Rename</button>
   <button class="small danger" data-fdel="${n}">Delete</button></td></tr>`).join('')}
  </table></div>`;
 const up=$('#f_up');if(up)up.addEventListener('click',()=>{window._fp=parent;go('files')});
 $('#f_root').addEventListener('click',()=>{window._fp='';go('files')});
 $('#f_mkdir').addEventListener('click',async()=>{const name=prompt('New folder name');if(!name)return;
  try{await api('/api/files/mkdir','POST',{path:joinPath(cur,name.trim())});go('files')}catch(e){alert(e.message)}});
 $('#f_newfile').addEventListener('click',async()=>{const name=prompt('New file name');if(!name)return;
  const p=joinPath(cur,name.trim());
  try{await api('/api/files/write','POST',{path:p,content:''});await go('files');editFile(p)}catch(e){alert(e.message)}});
 $('#f_upload').addEventListener('change',async e=>{const f=e.target.files[0];if(!f)return;
  const fd=new FormData();fd.append('path',cur);fd.append('file',f);
  try{const r=await fetch('/api/files/upload',{method:'POST',body:fd});
   const out=await r.json().catch(()=>({}));if(!r.ok)throw new Error(out.error||('HTTP '+r.status));
   go('files')}catch(err){alert(err.message)}});
 bind('[data-open]',el=>{window._fp=joinPath(cur,window._files[+el.dataset.open].name);go('files')});
 bind('[data-edit]',el=>editFile(joinPath(cur,window._files[+el.dataset.edit].name)));
 bind('[data-rename]',async el=>{const i=window._files[+el.dataset.rename];
  const name=prompt('Rename to',i.name);if(!name||name.trim()===i.name)return;
  try{await api('/api/files/rename','POST',{from:joinPath(cur,i.name),to:joinPath(cur,name.trim())});go('files')}
  catch(e){alert(e.message)}});
 bind('[data-fdel]',async el=>{const i=window._files[+el.dataset.fdel];
  const p=joinPath(cur,i.name);
  if(!confirm('Delete '+(i.dir?'folder ':'file ')+p+'?'+(i.dir?'':'\n\nThis permanently deletes the file.')))return;
  try{await api('/api/files?path='+encodeURIComponent(p),'DELETE');go('files')}
  catch(e){if(i.dir&&confirm(e.message+'\n\nDelete the folder and everything inside it?')){
    try{await api('/api/files?path='+encodeURIComponent(p)+'&recursive=1','DELETE');go('files')}
    catch(e2){alert(e2.message)}}else alert(e.message)}})}
async function editFile(p){try{const d=await api('/api/files/read?path='+encodeURIComponent(p));
  const ed=$('#editor');if(!ed)return;
  ed.innerHTML=`<div class="editor"><b class="wrap">${esc(d.path)}</b>
   <textarea id="f_content" rows="18" spellcheck="false"></textarea>
   <div class="toolbar"><button class="small" id="f_save">Save</button>
   <button class="small ghost2" id="f_close">Close</button></div></div>`;
  $('#f_content').value=d.content;
  $('#f_save').addEventListener('click',async e=>{e.target.disabled=true;
   try{await api('/api/files/write','POST',{path:p,content:$('#f_content').value});
    alert('Saved '+d.path);go('files')}catch(err){alert(err.message);e.target.disabled=false}});
  $('#f_close').addEventListener('click',()=>{ed.innerHTML=''});
  ed.scrollIntoView({behavior:'smooth'})}catch(e){alert(e.message)}}

checkSetup();api('/api/stats').then(show).catch(()=>{});

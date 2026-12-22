const $=s=>document.querySelector(s);
const pages={dashboard:'Dashboard',websites:'Websites',databases:'Databases',emails:'Email Accounts',dns:'DNS Records',files:'File Manager',services:'Services',settings:'Settings',audit:'Audit Log'};
const fields={websites:['domain','root','php_version'],databases:['name','user'],emails:['address','quota_mb'],dns:['name','type','value','ttl']};
async function api(p,m='GET',b){const r=await fetch(p,{method:m,headers:{'Content-Type':'application/json'},body:b?JSON.stringify(b):undefined});const d=await r.json().catch(()=>({}));if(!r.ok)throw new Error(d.error||r.status);return d}
function togglePw(show){['#p','#sp1','#sp2'].forEach(s=>{const el=$(s);if(el)el.type=show?'text':'password'})}
async function login(){$('#err').textContent='';try{await api('/api/login','POST',{User:$('#u').value.trim(),Password:$('#p').value});$('#p').value='';show()}catch(e){$('#err').textContent=e.message==='invalid credentials'?'Wrong username or password. Clear the password box and type it manually, or use Show password to check.':e.message}}
async function setup(){const p1=$('#sp1').value,p2=$('#sp2').value;
 if(p1.length<12){$('#err').textContent='Password must be 12+ characters';return}
 if(p1!==p2){$('#err').textContent='Passwords do not match';return}
 try{await api('/api/setup','POST',{User:'Agent',Password:p1,Confirm:p2});
  $('#sp1').value='';$('#sp2').value='';$('#p').value='';show()}catch(e){$('#err').textContent=e.message}}
async function checkSetup(){try{const s=await api('/api/setup');
 if(s.setup_required){$('#loginform').classList.add('hidden');$('#setupform').classList.remove('hidden')}}catch(e){}}
async function logout(){await api('/api/logout','POST');location.reload()}
function show(){const sl=$('.slogo');if(sl&&!sl.src)sl.src=$('.logo').src;$('#login').classList.add('hidden');$('#app').classList.remove('hidden');
 $('#nav').innerHTML=Object.entries(pages).map(([k,v])=>`<button data-k="${k}" onclick="go('${k}')">${v}</button>`).join('');go('dashboard')}
async function go(k){$('#title').textContent=pages[k];document.querySelectorAll('nav button').forEach(b=>b.classList.toggle('on',b.dataset.k==k));
 const v=$('#view');
 try{
  if(k=='dashboard'){const s=await api('/api/stats');v.innerHTML='<div class="grid">'+
   [['CPUs',s.cpus],['RAM total MB',s.memtotal_mb],['RAM free MB',s.memavailable_mb],['Panel RSS MB',s.panel_rss_mb],
    ['Disk total GB',s.disk_total_gb],['Disk free GB',s.disk_free_gb],['Load',s.loadavg],['Uptime h',Math.round(s.system_uptime_sec/3600)]]
   .map(x=>`<div class="tile"><div class="muted">${x[0]}</div><b>${x[1]??'-'}</b></div>`).join('')+'</div>'}
  else if(fields[k]){const items=await api('/api/'+k);
   v.innerHTML=`<div class="panel"><div class="form">${fields[k].map(f=>`<input id="f_${f}" placeholder="${f}">`).join('')}
   <button onclick="add('${k}')">Add</button></div><table><tr>${fields[k].map(f=>`<th>${f}</th>`).join('')}<th>Status</th><th></th></tr>
   ${items.map(i=>`<tr>${fields[k].map(f=>`<td>${i[f]??''}</td>`).join('')}<td>${i.status}</td>
   <td><button onclick="del('${k}','${i.id}')">Delete</button></td></tr>`).join('')}</table></div>`}
  else if(k=='files'){const d=await api('/api/files?path='+encodeURIComponent(window._fp||''));
   v.innerHTML=`<div class="panel"><p>Path: ${d.path} <button onclick="window._fp='';go('files')">Root</button></p><table>`+
   d.items.map(i=>`<tr><td>${i.dir?'📁':'📄'} ${i.name}</td><td>${i.size}</td>
   <td>${i.dir?`<button onclick="window._fp='${d.path}/${i.name}';go('files')">Open</button>`:''}</td></tr>`).join('')+'</table></div>'}
  else if(k=='services'){const s=await api('/api/services');
   v.innerHTML='<div class="panel"><table>'+s.map(x=>`<tr><td>${x.name}</td><td>${x.status}</td></tr>`).join('')+'</table></div>'}
  else if(k=='settings'){const s=await api('/api/settings');
   v.innerHTML=`<div class="panel"><input id="sn" value="${s.panel_name}"><input id="sp" value="${s.panel_port}">
   <button onclick="saveSettings()">Save</button><p class="muted">Port change applies on restart.</p></div>`}
  else if(k=='audit'){const s=await api('/api/audit');
   v.innerHTML='<div class="panel"><table>'+s.map(x=>`<tr><td>${x.time}</td><td>${x.action}</td><td>${x.detail}</td></tr>`).join('')+'</table></div>'}
 }catch(e){v.innerHTML='<p class="err">'+e.message+'</p>'}}
async function add(k){const b={};fields[k].forEach(f=>b[f]=$('#f_'+f).value);
 try{await api('/api/'+k,'POST',b);go(k)}catch(e){alert(e.message)}}
async function del(k,id){await api('/api/'+k+'?id='+id,'DELETE');go(k)}
async function saveSettings(){await api('/api/settings','POST',{panel_name:$('#sn').value,panel_port:+$('#sp').value});alert('Saved')}
checkSetup();api('/api/stats').then(show).catch(()=>{});

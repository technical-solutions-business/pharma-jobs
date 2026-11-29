const http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto');
const PORT=process.env.PORT||3000;
const DATA_DIR=process.env.DATA_DIR||path.join(__dirname,'data');
fs.mkdirSync(DATA_DIR,{recursive:true});
const DB_FILE=path.join(DATA_DIR,'db.json');
const SECRET=process.env.SESSION_SECRET||crypto.randomBytes(16).toString('hex');
let db={users:[],profiles:{},jobs:[],apps:[],settings:{commissionPct:25,commissionBasis:'مرتب أول شهر',platformPhone:'201299958776'},seq:1};
try{db=Object.assign(db,JSON.parse(fs.readFileSync(DB_FILE,'utf8')))}catch(e){}
let saveT=null;function save(){if(saveT)return;saveT=setTimeout(()=>{saveT=null;try{fs.writeFileSync(DB_FILE+'.tmp',JSON.stringify(db));fs.renameSync(DB_FILE+'.tmp',DB_FILE)}catch(e){console.error(e)}},100)}
const id=()=>String(db.seq++);
const hash=(p,s)=>crypto.scryptSync(p,s,32).toString('hex');
const normPhone=p=>String(p||'').replace(/[٠-٩]/g,d=>'٠١٢٣٤٥٦٧٨٩'.indexOf(d)).replace(/\D/g,'');
// admin bootstrap
const AP=normPhone(process.env.ADMIN_PHONE||'01000000000'),APW=process.env.ADMIN_PASSWORD;
if(APW&&!db.users.find(u=>u.type==='admin')){const s=crypto.randomBytes(8).toString('hex');db.users.push({id:id(),type:'admin',name:'الإدارة',phone:AP,salt:s,hash:hash(APW,s),created:Date.now()});save()}
const sessions=new Map();
function sign(v){return crypto.createHmac('sha256',SECRET).update(v).digest('hex')}
function getUser(req){const c=(req.headers.cookie||'').split(/;\s*/).find(x=>x.startsWith('sid='));if(!c)return null;const [t,sg]=c.slice(4).split('.');if(sign(t)!==sg)return null;const uid=sessions.get(t);return db.users.find(u=>u.id===uid)||null}
const ROLES={pharmacist:'صيدلي',assistant:'مساعد صيدلي',manager:'مدير صيدلية',partner:'صاحب / شريك'};
const rl={};function limited(ip,k,n,ms){const key=ip+k,now=Date.now();(rl[key]=(rl[key]||[]).filter(t=>now-t<ms)).push(now);return rl[key].length>n}
const send=(res,code,obj,h={})=>{res.writeHead(code,Object.assign({'content-type':'application/json; charset=utf-8'},h));res.end(JSON.stringify(obj))};
const body=req=>new Promise(r=>{let b='';req.on('data',c=>{b+=c;if(b.length>1e5)req.destroy()});req.on('end',()=>{try{r(JSON.parse(b||'{}'))}catch(e){r({})}})});
const s=(v,n=300)=>String(v==null?'':v).slice(0,n).trim();
const first=n=>s(n).split(' ')[0];
function pubProfile(u){const p=db.profiles[u.id]||{};return {id:u.id,first:first(u.name),role:p.role,gov:p.gov,exp:p.exp,salary:p.salary,shift:p.shift,about:p.about,available:p.available!==false}}
function pubJob(j){return {id:j.id,role:j.role,gov:j.gov,area:j.area,salary:j.salary,shift:j.shift,desc:j.desc,open:j.open,created:j.created}}
const routes={};
routes['POST /api/register']=async(req,res,u,b)=>{
 const phone=normPhone(b.phone),name=s(b.name,60),pw=s(b.password,100),type=b.type==='employer'?'employer':'seeker';
 if(name.length<2||phone.length<10||pw.length<6)return send(res,400,{error:'اكتب الاسم ورقم موبايل صحيح وكلمة سر 6 حروف على الأقل'});
 if(db.users.find(x=>x.phone===phone))return send(res,400,{error:'الرقم ده مسجل قبل كده، سجل دخول'});
 if(!b.terms)return send(res,400,{error:'لازم توافق على شروط العمولة'});
 const salt=crypto.randomBytes(8).toString('hex');const nu={id:id(),type,name,phone,salt,hash:hash(pw,salt),pharmacy:s(b.pharmacy,80),created:Date.now(),termsAt:Date.now()};
 db.users.push(nu);save();const t=crypto.randomBytes(16).toString('hex');sessions.set(t,nu.id);
 send(res,200,{ok:true},{'set-cookie':`sid=${t}.${sign(t)}; HttpOnly; Path=/; Max-Age=2592000; SameSite=Lax`})};
routes['POST /api/login']=async(req,res,u,b,ip)=>{
 if(limited(ip,'login',10,600000))return send(res,429,{error:'محاولات كتير، استنى شوية'});
 const x=db.users.find(v=>v.phone===normPhone(b.phone));
 if(!x||hash(s(b.password,100),x.salt)!==x.hash)return send(res,401,{error:'الرقم أو كلمة السر غلط'});
 const t=crypto.randomBytes(16).toString('hex');sessions.set(t,x.id);
 send(res,200,{ok:true},{'set-cookie':`sid=${t}.${sign(t)}; HttpOnly; Path=/; Max-Age=2592000; SameSite=Lax`})};
routes['POST /api/logout']=async(req,res)=>send(res,200,{ok:true},{'set-cookie':'sid=; Path=/; Max-Age=0'});
routes['GET /api/me']=async(req,res,u)=>{if(!u)return send(res,200,{user:null});
 send(res,200,{user:{type:u.type,name:u.name,phone:u.phone,pharmacy:u.pharmacy},profile:db.profiles[u.id]||null,roles:ROLES,settings:db.settings})};
routes['PUT /api/profile']=async(req,res,u,b)=>{if(!u||u.type!=='seeker')return send(res,403,{error:'للباحثين عن عمل فقط'});
 if(!ROLES[b.role]||b.role==='partner'&&false)return send(res,400,{error:'اختار الوظيفة'});
 db.profiles[u.id]={role:b.role,gov:s(b.gov,40),exp:Math.max(0,Math.min(50,+b.exp||0)),salary:s(b.salary,30),shift:s(b.shift,30),about:s(b.about,500),available:b.available!==false};save();send(res,200,{ok:true})};
routes['POST /api/jobs']=async(req,res,u,b)=>{if(!u||u.type!=='employer')return send(res,403,{error:'لأصحاب الصيدليات فقط'});
 if(!ROLES[b.role])return send(res,400,{error:'اختار الوظيفة المطلوبة'});
 const j={id:id(),owner:u.id,role:b.role,gov:s(b.gov,40),area:s(b.area,60),salary:s(b.salary,30),shift:s(b.shift,30),desc:s(b.desc,500),open:true,created:Date.now()};db.jobs.push(j);save();send(res,200,{ok:true,job:pubJob(j)})};
routes['GET /api/jobs']=async(req,res,u)=>{
 let list=db.jobs.filter(j=>j.open).sort((a,b)=>b.created-a.created).map(pubJob);
 if(u&&u.type==='seeker')list=list.map(j=>Object.assign(j,{applied:!!db.apps.find(a=>a.job===j.id&&a.seeker===u.id)}));
 send(res,200,{jobs:list})};
routes['GET /api/myjobs']=async(req,res,u)=>{if(!u||u.type!=='employer')return send(res,403,{error:'ممنوع'});
 const out=db.jobs.filter(j=>j.owner===u.id).map(j=>Object.assign(pubJob(j),{apps:db.apps.filter(a=>a.job===j.id).map(a=>appView(a,'employer'))}));send(res,200,{jobs:out})};
function appView(a,side){const su=db.users.find(x=>x.id===a.seeker);const v={id:a.id,ref:'JOB'+a.job+'-'+a.id,status:a.status,source:a.source,requested:!!a.requested,seekerConfirmed:!!a.seekerConfirmed,seeker:pubProfile(su)};
 if(side==='employer'&&a.revealed){v.contact={name:su.name,phone:su.phone}}
 if(side==='seeker'&&a.revealed){const j=db.jobs.find(x=>x.id===a.job),o=db.users.find(x=>x.id===j.owner);v.contact={name:o.name,pharmacy:o.pharmacy,phone:o.phone}}
 return v}
routes['POST /api/apply']=async(req,res,u,b)=>{if(!u||u.type!=='seeker')return send(res,403,{error:'سجل كباحث عن عمل'});
 if(!db.profiles[u.id])return send(res,400,{error:'كمّل ملفك الأول'});const j=db.jobs.find(x=>x.id===b.job&&x.open);if(!j)return send(res,404,{error:'الوظيفة مش موجودة'});
 if(db.apps.find(a=>a.job===j.id&&a.seeker===u.id))return send(res,400,{error:'قدمت قبل كده'});
 db.apps.push({id:id(),job:j.id,seeker:u.id,source:'seeker',status:'new',created:Date.now(),revealed:false});save();send(res,200,{ok:true})};
routes['GET /api/candidates']=async(req,res,u)=>{if(!u||u.type!=='employer')return send(res,403,{error:'ممنوع'});
 send(res,200,{candidates:db.users.filter(x=>x.type==='seeker'&&db.profiles[x.id]&&db.profiles[x.id].available!==false).map(pubProfile)})};
routes['POST /api/invite']=async(req,res,u,b)=>{if(!u||u.type!=='employer')return send(res,403,{error:'ممنوع'});
 const j=db.jobs.find(x=>x.id===b.job&&x.owner===u.id),su=db.users.find(x=>x.id===b.seeker&&x.type==='seeker');if(!j||!su)return send(res,404,{error:'غير موجود'});
 if(db.apps.find(a=>a.job===j.id&&a.seeker===su.id))return send(res,400,{error:'موجود قبل كده'});
 db.apps.push({id:id(),job:j.id,seeker:su.id,source:'employer',status:'new',created:Date.now(),revealed:false});save();send(res,200,{ok:true})};
routes['POST /api/reveal']=async(req,res,u,b)=>{if(!u||u.type!=='employer')return send(res,403,{error:'ممنوع'});
 const a=db.apps.find(x=>x.id===b.app),j=a&&db.jobs.find(x=>x.id===a.job&&x.owner===u.id);if(!j)return send(res,404,{error:'غير موجود'});
 if(!b.agree)return send(res,400,{error:'لازم توافق على العمولة'});
 if(!a.requested){a.requested=true;a.requestedAt=Date.now();if(a.status==='new')a.status='requested'}save();send(res,200,{ok:true})};
routes['POST /api/confirmhire']=async(req,res,u,b)=>{if(!u||u.type!=='seeker')return send(res,403,{error:'ممنوع'});const a=db.apps.find(x=>x.id===b.app&&x.seeker===u.id);if(!a)return send(res,404,{error:'غير موجود'});a.seekerConfirmed=Date.now();save();send(res,200,{ok:true})};
routes['GET /api/myapps']=async(req,res,u)=>{if(!u||u.type!=='seeker')return send(res,403,{error:'ممنوع'});
 send(res,200,{apps:db.apps.filter(a=>a.seeker===u.id).map(a=>Object.assign(appView(a,'seeker'),{job:pubJob(db.jobs.find(j=>j.id===a.job))}))})};
// admin
function admin(u,res){if(!u||u.type!=='admin'){send(res,403,{error:'للإدارة فقط'});return false}return true}
routes['GET /api/admin']=async(req,res,u)=>{if(!admin(u,res))return;
 const apps=db.apps.map(a=>{const j=db.jobs.find(x=>x.id===a.job),o=db.users.find(x=>x.id===j.owner),su=db.users.find(x=>x.id===a.seeker);
  return {id:a.id,ref:'JOB'+a.job+'-'+a.id,requested:!!a.requested,seekerConfirmed:!!a.seekerConfirmed,status:a.status,source:a.source,revealed:a.revealed,created:a.created,hired:a.hired||null,role:ROLES[j.role],employer:{name:o.name,pharmacy:o.pharmacy,phone:o.phone},seeker:{name:su.name,phone:su.phone}}});
 send(res,200,{stats:{seekers:db.users.filter(x=>x.type==='seeker').length,employers:db.users.filter(x=>x.type==='employer').length,jobs:db.jobs.length,apps:db.apps.length,hires:db.apps.filter(a=>a.hired).length,commission:db.apps.reduce((t,a)=>t+(a.hired?a.hired.commission:0),0)},settings:db.settings,apps:apps.reverse(),
  users:db.users.filter(x=>x.type!=='admin').map(x=>({name:x.name,phone:x.phone,type:x.type,pharmacy:x.pharmacy,created:x.created}))})};
routes['POST /api/admin/hire']=async(req,res,u,b)=>{if(!admin(u,res))return;const a=db.apps.find(x=>x.id===b.app);if(!a)return send(res,404,{error:'غير موجود'});
 const sal=+b.salary;if(!(sal>0))return send(res,400,{error:'اكتب المرتب'});const c=Math.round(sal*db.settings.commissionPct/100);
 a.revealed=true;a.status='hired';a.hired={salary:sal,commission:c,pct:db.settings.commissionPct,at:Date.now(),paid:false};db.jobs.forEach(j=>{});save();send(res,200,{ok:true,commission:c})};
routes['POST /api/admin/introduce']=async(req,res,u,b)=>{if(!admin(u,res))return;const a=db.apps.find(x=>x.id===b.app);if(!a)return send(res,404,{error:'غير موجود'});a.revealed=true;a.status=a.status==='hired'?'hired':'introduced';save();send(res,200,{ok:true})};
routes['POST /api/admin/paid']=async(req,res,u,b)=>{if(!admin(u,res))return;const a=db.apps.find(x=>x.id===b.app);if(!a||!a.hired)return send(res,404,{error:'غير موجود'});a.hired.paid=true;save();send(res,200,{ok:true})};
routes['POST /api/admin/settings']=async(req,res,u,b)=>{if(!admin(u,res))return;const p=+b.commissionPct;if(!(p>=0&&p<=100))return send(res,400,{error:'نسبة غلط'});db.settings.commissionPct=p;save();send(res,200,{ok:true})};
const MIME={'.html':'text/html; charset=utf-8','.js':'text/javascript','.css':'text/css','.svg':'image/svg+xml','.json':'application/json','.png':'image/png'};
http.createServer(async(req,res)=>{
 const ip=(req.headers['x-forwarded-for']||req.socket.remoteAddress||'').split(',')[0];
 const url=req.url.split('?')[0];
 if(url==='/health')return send(res,200,{ok:true});
 const r=routes[req.method+' '+url];
 if(r){try{const u=getUser(req);const b=req.method==='GET'?{}:await body(req);await r(req,res,u,b,ip)}catch(e){console.error(e);send(res,500,{error:'حصل خطأ'})}return}
 const fp=path.join(__dirname,'index.html');
 fs.readFile(fp,(e,d)=>{if(e){res.writeHead(500);return res.end('error')}res.writeHead(200,{'content-type':MIME['.html'],'cache-control':'no-cache'});res.end(d)})
}).listen(PORT,()=>console.log('up',PORT));
